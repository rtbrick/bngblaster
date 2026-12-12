/*
 * BNG Blaster (BBL) - IO Diagnostics
 *
 * Log the placement of the IO (threads, NIC interrupts and IO memory
 * with their NUMA nodes) and once per second the IO drop counters
 * along the receive path (NIC, kernel and sockets), if logging of
 * IO (-l io) is enabled.
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "io.h"
#include <dirent.h>
#include <inttypes.h>
#include <sched.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <linux/if_packet.h>
#ifdef BNGBLASTER_AF_XDP
#include <linux/if_xdp.h>
#endif
#ifdef BNGBLASTER_DPDK
#include <rte_ethdev.h>
#endif

#define IO_DIAG_INTERVAL_SEC    1
#define IO_DIAG_MEM_PAGES_MAX   65536
#define IO_DIAG_NODES_MAX       64
/* Log lines are limited to LOG_BUF_STR_LEN, longer lines are split. */
#define IO_DIAG_LINE_LEN        896
#define IO_DIAG_LINE_SPLIT      (IO_DIAG_LINE_LEN - 128)

typedef struct io_diag_irq_ {
    unsigned int irq;
    int queue; /* NIC queue from the interrupt name or -1 */
    int cpu; /* pinned or effective CPU or -1 if not a single CPU */
    char name[64];
    char cpus[64]; /* pinned CPU or effective affinity */
} io_diag_irq_s;

/* Selected ethtool counters (drops and errors) of a kernel interface. */
typedef struct io_diag_ethtool_ {
    char ifname[IFNAMSIZ];
    uint32_t count; /* all counters of the interface */
    uint32_t selected;
    uint32_t *index;
    char (*names)[ETH_GSTRING_LEN];
    uint64_t *prev;
    struct ethtool_stats *stats;
} io_diag_ethtool_s;

typedef struct io_diag_interface_ {
    bbl_interface_s *interface;
    io_diag_irq_s *irqs;
    uint16_t irq_count;
    bool no_device; /* virtual interface without hardware interrupts */
    io_diag_ethtool_s *nic;
    io_diag_ethtool_s *pf; /* physical function of an SR-IOV VF */
#ifdef BNGBLASTER_DPDK
    struct rte_eth_stats dpdk;
#endif
    struct io_diag_interface_ *next;
} io_diag_interface_s;

static io_diag_interface_s *g_io_diag = NULL;
static timer_s *g_io_diag_timer = NULL;
static int g_io_diag_fd = -1;
static uint32_t g_io_diag_softnet[CPU_SETSIZE][3];

static const char *g_io_diag_ethtool_match[] = {
    "drop", "discard", "miss", "nobuf", "no_buf", "no_desc",
    "alloc_fail", "busy", "full", "err", "fail", "timeout", NULL
};

static int
diag_append(char *buf, size_t len, int pos, const char *fmt, ...)
{
    va_list ap;
    int ret;

    if(pos < 0 || (size_t)pos >= len) {
        return pos;
    }
    va_start(ap, fmt);
    ret = vsnprintf(buf + pos, len - pos, fmt, ap);
    va_end(ap);
    if(ret < 0) {
        return pos;
    }
    pos += ret;
    return (size_t)pos >= len ? (int)len - 1 : pos;
}

static bool
diag_read_line(const char *path, char *buf, size_t len)
{
    FILE *fp = fopen(path, "r");
    if(!fp) {
        return false;
    }
    if(!fgets(buf, len, fp)) {
        fclose(fp);
        return false;
    }
    fclose(fp);
    buf[strcspn(buf, "\n")] = 0;
    return true;
}

static int
diag_cpu_node(int cpu)
{
    char path[256];
    struct dirent *entry;
    DIR *dir;
    int node = -1;

    if(cpu < 0) {
        return -1;
    }
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d", cpu);
    dir = opendir(path);
    if(!dir) {
        return -1;
    }
    while((entry = readdir(dir))) {
        if(strncmp(entry->d_name, "node", 4) == 0 && isdigit((unsigned char)entry->d_name[4])) {
            node = atoi(entry->d_name + 4);
            break;
        }
    }
    closedir(dir);
    return node;
}

/* Relation of the CPU processing the interrupts of a
 * NIC queue (NAPI) to the CPU of the thread of this queue. */
static const char *
diag_cpu_relation(int irq_cpu, int cpu)
{
    int node;

    if(irq_cpu < 0 || cpu < 0) {
        return "unknown";
    }
    if(irq_cpu == cpu) {
        return "same CPU";
    }
    if(io_irq_cpu_shares(cpu, "topology/thread_siblings_list", irq_cpu)) {
        return "SMT sibling";
    }
    if(io_irq_cpu_shares(cpu, "cache/index3/shared_cpu_list", irq_cpu)) {
        return "same L3 cache";
    }
    node = diag_cpu_node(cpu);
    if(node >= 0 && node == diag_cpu_node(irq_cpu)) {
        return "same NUMA node";
    }
    return "other NUMA node";
}

/* NUMA nodes of the (present) pages of a memory area. */
static void
diag_mem_nodes(void *addr, uint64_t len, char *out, size_t out_len)
{
    long page_size = sysconf(_SC_PAGESIZE);
    uint32_t nodes[IO_DIAG_NODES_MAX] = {0};
    uint32_t absent = 0;
    uint64_t pages, step, i;
    unsigned long count = 0;
    void **page_list = NULL;
    int *status = NULL;
    int pos = 0;
    int node;

    out[0] = 0;
    if(!addr || !len || page_size <= 0) {
        snprintf(out, out_len, "unknown");
        return;
    }
    pages = (len + page_size - 1) / page_size;
    step = (pages + IO_DIAG_MEM_PAGES_MAX - 1) / IO_DIAG_MEM_PAGES_MAX;
    page_list = calloc(IO_DIAG_MEM_PAGES_MAX, sizeof(void *));
    status = calloc(IO_DIAG_MEM_PAGES_MAX, sizeof(int));
    if(!page_list || !status) {
        snprintf(out, out_len, "unknown");
        goto EXIT;
    }
    for(i = 0; i < pages && count < IO_DIAG_MEM_PAGES_MAX; i += step) {
        page_list[count++] = (uint8_t *)addr + i * page_size;
    }
    /* Without target nodes, move_pages() only returns the current node. */
    if(syscall(SYS_move_pages, 0, count, page_list, NULL, status, 0) != 0) {
        snprintf(out, out_len, "unknown (%s)", strerror(errno));
        goto EXIT;
    }
    for(i = 0; i < count; i++) {
        if(status[i] >= 0 && status[i] < IO_DIAG_NODES_MAX) {
            nodes[status[i]]++;
        } else {
            absent++;
        }
    }
    for(node = 0; node < IO_DIAG_NODES_MAX; node++) {
        if(nodes[node]) {
            pos = diag_append(out, out_len, pos, "%snode %d: %u pages", pos ? ", " : "", node, nodes[node]);
        }
    }
    if(absent) {
        pos = diag_append(out, out_len, pos, "%s%u pages not present", pos ? ", " : "", absent);
    }
    if(step > 1) {
        diag_append(out, out_len, pos, " (every %" PRIu64 ". page)", step);
    }
EXIT:
    free(page_list);
    free(status);
}

/* CPUs handling an interrupt. The effective affinity changes only with the
 * next occurrence of the interrupt, so the CPU of interrupts pinned by this
 * instance is used, which are pinned again if moved (see io_irq.c). */
static void
diag_irq_affinity(io_diag_irq_s *irq, char *cpus, size_t len)
{
    char path[64];
    int cpu = io_irq_pinned_cpu(irq->irq);

    if(cpu >= 0) {
        snprintf(cpus, len, "%d", cpu);
        return;
    }
    snprintf(path, sizeof(path), "/proc/irq/%u/effective_affinity_list", irq->irq);
    if(!diag_read_line(path, cpus, len)) {
        snprintf(cpus, len, "?");
    }
}

static void
diag_irq_update(io_diag_irq_s *irq)
{
    diag_irq_affinity(irq, irq->cpus, sizeof(irq->cpus));
    if(isdigit((unsigned char)irq->cpus[0]) && !strpbrk(irq->cpus, ",-")) {
        irq->cpu = atoi(irq->cpus);
    } else {
        irq->cpu = -1;
    }
}

/* Interrupts of the interface with their current CPUs. */
static void
diag_irq_discover(io_diag_interface_s *diag)
{
    io_irq_info_s *info = NULL;
    uint16_t count, i;

    if(!io_irq_has_device(diag->interface)) {
        diag->no_device = true;
        return;
    }
    count = io_irq_discover(diag->interface, &info);
    diag->irqs = count ? calloc(count, sizeof(io_diag_irq_s)) : NULL;
    if(diag->irqs) {
        for(i = 0; i < count; i++) {
            diag->irqs[i].irq = info[i].irq;
            diag->irqs[i].queue = info[i].queue;
            snprintf(diag->irqs[i].name, sizeof(diag->irqs[i].name), "%s", info[i].name);
            diag_irq_update(&diag->irqs[i]);
        }
        diag->irq_count = count;
    }
    free(info);
}

static uint32_t
diag_ethtool_count(const char *ifname)
{
    uint8_t buf[sizeof(struct ethtool_sset_info) + sizeof(uint32_t)] __attribute__((aligned(8))) = {0};
    struct ethtool_sset_info *sset = (struct ethtool_sset_info *)buf;
    struct ifreq ifr = {0};

    sset->cmd = ETHTOOL_GSSET_INFO;
    sset->sset_mask = 1ULL << ETH_SS_STATS;
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ifr.ifr_data = (void *)sset;
    if(ioctl(g_io_diag_fd, SIOCETHTOOL, &ifr) != 0 ||
       !(sset->sset_mask & (1ULL << ETH_SS_STATS))) {
        return 0;
    }
    return sset->data[0];
}

static void
diag_ethtool_free(io_diag_ethtool_s *ethtool)
{
    if(!ethtool) {
        return;
    }
    free(ethtool->index);
    free(ethtool->names);
    free(ethtool->prev);
    free(ethtool->stats);
    free(ethtool);
}

static bool
diag_ethtool_read(io_diag_ethtool_s *ethtool)
{
    struct ifreq ifr = {0};

    /* The kernel writes as many counters as it currently has,
     * which change with the number of queues (channels). */
    if(diag_ethtool_count(ethtool->ifname) != ethtool->count) {
        return false;
    }
    ethtool->stats->cmd = ETHTOOL_GSTATS;
    ethtool->stats->n_stats = ethtool->count;
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ethtool->ifname);
    ifr.ifr_data = (void *)ethtool->stats;
    return ioctl(g_io_diag_fd, SIOCETHTOOL, &ifr) == 0;
}

static io_diag_ethtool_s *
diag_ethtool_init(const char *ifname)
{
    io_diag_ethtool_s *ethtool = NULL;
    struct ethtool_gstrings *strings = NULL;
    struct ifreq ifr = {0};
    uint32_t count, i, m;
    char *name;

    count = diag_ethtool_count(ifname);
    if(!count) {
        return NULL;
    }
    strings = calloc(1, sizeof(struct ethtool_gstrings) + (size_t)count * ETH_GSTRING_LEN);
    ethtool = calloc(1, sizeof(io_diag_ethtool_s));
    if(!strings || !ethtool) {
        goto ERROR;
    }
    strings->cmd = ETHTOOL_GSTRINGS;
    strings->string_set = ETH_SS_STATS;
    strings->len = count;
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ifr.ifr_data = (void *)strings;
    if(ioctl(g_io_diag_fd, SIOCETHTOOL, &ifr) != 0) {
        goto ERROR;
    }
    snprintf(ethtool->ifname, sizeof(ethtool->ifname), "%s", ifname);
    ethtool->count = count;
    ethtool->index = calloc(count, sizeof(uint32_t));
    ethtool->names = calloc(count, ETH_GSTRING_LEN);
    ethtool->prev = calloc(count, sizeof(uint64_t));
    ethtool->stats = calloc(1, sizeof(struct ethtool_stats) + (size_t)count * sizeof(uint64_t));
    if(!(ethtool->index && ethtool->names && ethtool->prev && ethtool->stats)) {
        goto ERROR;
    }
    for(i = 0; i < count; i++) {
        name = (char *)strings->data + (size_t)i * ETH_GSTRING_LEN;
        name[ETH_GSTRING_LEN-1] = 0;
        for(m = 0; g_io_diag_ethtool_match[m]; m++) {
            if(strstr(name, g_io_diag_ethtool_match[m])) {
                ethtool->index[ethtool->selected] = i;
                memcpy(ethtool->names[ethtool->selected], name, ETH_GSTRING_LEN);
                ethtool->selected++;
                break;
            }
        }
    }
    if(!ethtool->selected || !diag_ethtool_read(ethtool)) {
        goto ERROR;
    }
    for(i = 0; i < ethtool->selected; i++) {
        ethtool->prev[i] = ethtool->stats->data[ethtool->index[i]];
    }
    free(strings);
    return ethtool;
ERROR:
    free(strings);
    diag_ethtool_free(ethtool);
    return NULL;
}

static void
diag_ethtool_job(bbl_interface_s *interface, io_diag_ethtool_s **ethtool_ptr, const char *what)
{
    io_diag_ethtool_s *ethtool = *ethtool_ptr;
    char ifname[IFNAMSIZ];
    char line[IO_DIAG_LINE_LEN];
    uint64_t value;
    uint32_t i;
    int pos = 0;

    if(!ethtool) {
        return;
    }
    if(!diag_ethtool_read(ethtool)) {
        snprintf(ifname, sizeof(ifname), "%s", ethtool->ifname);
        diag_ethtool_free(ethtool);
        *ethtool_ptr = diag_ethtool_init(ifname);
        LOG(IO, "IO diag interface %s: %s counters of %s changed, restart counting\n",
            interface->name, what, ifname);
        return;
    }
    for(i = 0; i < ethtool->selected; i++) {
        value = ethtool->stats->data[ethtool->index[i]];
        if(value != ethtool->prev[i]) {
            pos = diag_append(line, sizeof(line), pos, " %s +%" PRIu64,
                              ethtool->names[i], value - ethtool->prev[i]);
            ethtool->prev[i] = value;
            if(pos > IO_DIAG_LINE_SPLIT) {
                LOG(IO, "IO diag interface %s %s %s:%s\n", interface->name, what, ethtool->ifname, line);
                pos = 0;
            }
        }
    }
    if(pos) {
        LOG(IO, "IO diag interface %s %s %s:%s\n", interface->name, what, ethtool->ifname, line);
    }
}

/* Physical function of an SR-IOV virtual function. */
static bool
diag_pf_name(bbl_interface_s *interface, char *name, size_t len)
{
    char path[512];
    struct dirent *entry;
    DIR *dir;
    bool found = false;

    snprintf(path, sizeof(path), "/sys/class/net/%s/device/physfn/net", interface->name);
    dir = opendir(path);
    if(!dir) {
        return false;
    }
    while((entry = readdir(dir))) {
        if(entry->d_name[0] != '.') {
            snprintf(name, len, "%s", entry->d_name);
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

/* NIC queue of an IO handle or -1 if not bound to a queue. */
static int
diag_io_queue(io_handle_s *io)
{
    switch(io->mode) {
#ifdef BNGBLASTER_AF_XDP
        case IO_MODE_AF_XDP:
            return io->af_xdp_queue_id;
#endif
#ifdef BNGBLASTER_DPDK
        case IO_MODE_DPDK:
            return io->queue;
#endif
        default:
            return -1;
    }
}

static int
diag_io_cpu(io_handle_s *io, int main_cpu)
{
    if(io->thread) {
        return io->thread->set_cpu_affinity ? io->thread->selected_cpu : -1;
    }
    return main_cpu;
}

static void
diag_io_memory(io_handle_s *io, const char *dir)
{
    bbl_interface_s *interface = io->interface;
    char nodes[256];
    void *addr = NULL;
    uint64_t len = 0;
    const char *what = NULL;

#ifdef BNGBLASTER_AF_XDP
    bool copy_mode = false;
    if(io_af_xdp_umem(io, &addr, &len, &copy_mode)) {
        what = copy_mode ? "UMEM (copy mode)" : "UMEM (zero-copy mode)";
    }
#endif
#ifdef BNGBLASTER_DPDK
    if(io->mode == IO_MODE_DPDK) {
        if(io->mbuf_pool) {
            LOG(IO, "IO diag interface %s %s %d: mbuf pool on socket %d, port on socket %d\n",
                interface->name, dir, io->id, io->mbuf_pool->socket_id,
                rte_eth_dev_socket_id(interface->port_id));
        }
        return;
    }
#endif
    if(!what && io->ring) {
        addr = io->ring;
        len = (uint64_t)io->req.tp_block_size * io->req.tp_block_nr;
        what = "packet ring";
    }
    if(!what) {
        return;
    }
    diag_mem_nodes(addr, len, nodes, sizeof(nodes));
    LOG(IO, "IO diag interface %s %s %d: %s of %" PRIu64 " KB on %s (interface NUMA node %d)\n",
        interface->name, dir, io->id, what, len / 1024, nodes, interface->numa_node);
}

static void
diag_io_placement(io_diag_interface_s *diag, io_handle_s *io, int main_cpu)
{
    bbl_interface_s *interface = diag->interface;
    const char *dir = io->direction == IO_INGRESS ? "RX" : "TX";
    io_diag_irq_s *irq;
    int queue = diag_io_queue(io);
    int cpu = diag_io_cpu(io, main_cpu);
    uint16_t i;

    LOG(IO, "IO diag interface %s %s %d: queue %d, %s CPU %d (NUMA node %d)\n",
        interface->name, dir, io->id, queue, io->thread ? "thread" : "main thread",
        cpu, diag_cpu_node(cpu));
    /* Interrupts of the queues processed (NAPI) for this IO handle. */
    for(i = 0; i < diag->irq_count; i++) {
        irq = &diag->irqs[i];
        if(io_irq_io_queue(io, irq->queue)) {
            LOG(IO, "IO diag interface %s %s %d: IRQ %u (queue %d) on CPU %s (%s on CPU %d: %s)\n",
                interface->name, dir, io->id, irq->irq, irq->queue, irq->cpus,
                io->thread ? "thread" : "main thread", cpu, diag_cpu_relation(irq->cpu, cpu));
        }
    }
    diag_io_memory(io, dir);
}

static const char *
diag_io_mode(io_mode_t mode)
{
    switch(mode) {
        case IO_MODE_PACKET_MMAP_RAW: return "packet_mmap_raw";
        case IO_MODE_PACKET_MMAP: return "packet_mmap";
        case IO_MODE_RAW: return "raw";
        case IO_MODE_DPDK: return "dpdk";
        case IO_MODE_AF_XDP: return "af_xdp";
        default: return "unknown";
    }
}

static void
diag_log_placement(io_diag_interface_s *diag, int main_cpu)
{
    bbl_interface_s *interface = diag->interface;
    io_handle_s *io;
    uint16_t i;

    if(diag->no_device) {
        LOG(IO, "IO diag interface %s: io-mode %s, NUMA node %d, no device with interrupts, "
            "main thread on CPU %d\n", interface->name, diag_io_mode(interface->config->io_mode),
            interface->numa_node, main_cpu);
    } else {
        LOG(IO, "IO diag interface %s: io-mode %s, NUMA node %d, %u interrupts, main thread on CPU %d\n",
            interface->name, diag_io_mode(interface->config->io_mode),
            interface->numa_node, diag->irq_count, main_cpu);
    }
    for(i = 0; i < diag->irq_count; i++) {
        LOG(IO, "IO diag interface %s IRQ %u (%s): queue %d on CPU %s (NUMA node %d)\n",
            interface->name, diag->irqs[i].irq, diag->irqs[i].name, diag->irqs[i].queue,
            diag->irqs[i].cpus, diag_cpu_node(diag->irqs[i].cpu));
    }
    for(io = interface->io.rx; io; io = io->next) {
        diag_io_placement(diag, io, main_cpu);
    }
    for(io = interface->io.tx; io; io = io->next) {
        diag_io_placement(diag, io, main_cpu);
    }
    if(diag->nic) {
        LOG(IO, "IO diag interface %s: %u of %u NIC counters of %s are tracked\n",
            interface->name, diag->nic->selected, diag->nic->count, diag->nic->ifname);
    }
    if(diag->pf) {
        LOG(IO, "IO diag interface %s: %u of %u NIC counters of physical function %s are tracked\n",
            interface->name, diag->pf->selected, diag->pf->count, diag->pf->ifname);
    }
}

/* Kernel drop counters of the socket of an IO handle. */
static void
diag_io_kernel(io_handle_s *io, bool rx)
{
    bbl_interface_s *interface = io->interface;

#ifdef BNGBLASTER_AF_XDP
    if(io->mode == IO_MODE_AF_XDP) {
        struct xdp_statistics xdp = {0};
        socklen_t optlen = sizeof(xdp);
        uint64_t cur[4] = {0};
        if(getsockopt(io->fd, SOL_XDP, XDP_STATISTICS, &xdp, &optlen) != 0) {
            return;
        }
        if(rx) {
            cur[0] = xdp.rx_dropped;
            cur[1] = xdp.rx_ring_full;
            cur[2] = xdp.rx_fill_ring_empty_descs;
            cur[3] = xdp.rx_invalid_descs;
        } else {
            cur[0] = xdp.tx_invalid_descs;
        }
        if(memcmp(cur, io->diag.kernel, sizeof(cur)) == 0) {
            return;
        }
        if(rx) {
            LOG(IO, "IO diag interface %s RX %d AF_XDP queue %u: rx_dropped +%" PRIu64
                " rx_ring_full +%" PRIu64 " fill_ring_empty +%" PRIu64 " invalid_descs +%" PRIu64 "\n",
                interface->name, io->id, io->af_xdp_queue_id,
                cur[0] - io->diag.kernel[0], cur[1] - io->diag.kernel[1],
                cur[2] - io->diag.kernel[2], cur[3] - io->diag.kernel[3]);
        } else {
            LOG(IO, "IO diag interface %s TX %d AF_XDP queue %u: tx_invalid_descs +%" PRIu64 "\n",
                interface->name, io->id, io->af_xdp_queue_id, cur[0] - io->diag.kernel[0]);
        }
        memcpy(io->diag.kernel, cur, sizeof(cur));
        return;
    }
#endif
    /* PACKET_STATISTICS resets the counters, which are not read elsewhere. */
    if(rx && (io->mode == IO_MODE_PACKET_MMAP || io->mode == IO_MODE_RAW) && io->fd >= 0) {
        struct tpacket_stats packet = {0};
        socklen_t optlen = sizeof(packet);
        if(getsockopt(io->fd, SOL_PACKET, PACKET_STATISTICS, &packet, &optlen) == 0 && packet.tp_drops) {
            io->diag.kernel[0] += packet.tp_drops;
            LOG(IO, "IO diag interface %s RX %d packet socket: drops +%u of %u packets (total %" PRIu64 ")\n",
                interface->name, io->id, packet.tp_drops, packet.tp_packets, io->diag.kernel[0]);
        }
    }
}

static void
diag_io_job(io_diag_interface_s *diag, io_handle_s *io, bool rx)
{
    char line[IO_DIAG_LINE_LEN];
    uint64_t packets;
    uint64_t total = 0;
    int pos = 0;

    for(; io; io = io->next) {
        packets = io->stats.packets;
        pos = diag_append(line, sizeof(line), pos, " %d:%" PRIu64, io->id, packets - io->diag.packets);
        total += packets - io->diag.packets;
        io->diag.packets = packets;
        diag_io_kernel(io, rx);
    }
    if(total) {
        LOG(IO, "IO diag interface %s %s packets (handle:packets) total %" PRIu64 ":%s\n",
            diag->interface->name, rx ? "RX" : "TX", total, line);
    }
}

/* Per CPU softirq counters (processed, dropped from backlog and
 * time_squeeze, the NAPI budget or time limit was exceeded). */
static void
diag_softnet(bool *cpus, bool log)
{
    FILE *fp = fopen("/proc/net/softnet_stat", "r");
    char buf[512];
    char line[IO_DIAG_LINE_LEN];
    unsigned int v[13];
    int index = 0;
    int pos = 0;
    int cpu;
    int n;

    if(!fp) {
        return;
    }
    while(fgets(buf, sizeof(buf), fp)) {
        memset(v, 0x0, sizeof(v));
        n = sscanf(buf, "%x %x %x %x %x %x %x %x %x %x %x %x %x",
                   &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6],
                   &v[7], &v[8], &v[9], &v[10], &v[11], &v[12]);
        /* The CPU is listed in the 13th column (Linux 5.10+),
         * otherwise there is one line per online CPU. */
        cpu = n >= 13 ? (int)v[12] : index;
        index++;
        if(cpu < 0 || cpu >= CPU_SETSIZE) {
            continue;
        }
        if(log && cpus && cpus[cpu]) {
            pos = diag_append(line, sizeof(line), pos, " cpu%d processed +%u dropped +%u squeezed +%u",
                              cpu, v[0] - g_io_diag_softnet[cpu][0], v[1] - g_io_diag_softnet[cpu][1],
                              v[2] - g_io_diag_softnet[cpu][2]);
            if(pos > IO_DIAG_LINE_SPLIT) {
                LOG(IO, "IO diag softnet of interrupt CPUs:%s\n", line);
                pos = 0;
            }
        }
        g_io_diag_softnet[cpu][0] = v[0];
        g_io_diag_softnet[cpu][1] = v[1];
        g_io_diag_softnet[cpu][2] = v[2];
    }
    fclose(fp);
    if(pos) {
        LOG(IO, "IO diag softnet of interrupt CPUs:%s\n", line);
    }
}

static void
io_diag_job(timer_s *timer __attribute__((unused)))
{
    io_diag_interface_s *diag;
    io_diag_irq_s *irq;
    bool cpus[CPU_SETSIZE] = {0};
    char affinity[64];
    uint16_t i;

    for(diag = g_io_diag; diag; diag = diag->next) {
        for(i = 0; i < diag->irq_count; i++) {
            irq = &diag->irqs[i];
            diag_irq_affinity(irq, affinity, sizeof(affinity));
            if(strcmp(affinity, irq->cpus) != 0) {
                LOG(IO, "IO diag interface %s IRQ %u (%s) moved from CPU %s to %s\n",
                    diag->interface->name, irq->irq, irq->name, irq->cpus, affinity);
                diag_irq_update(irq);
            }
            if(irq->cpu >= 0 && irq->cpu < CPU_SETSIZE) {
                cpus[irq->cpu] = true;
            }
        }
        diag_io_job(diag, diag->interface->io.rx, true);
        diag_io_job(diag, diag->interface->io.tx, false);
        diag_ethtool_job(diag->interface, &diag->nic, "NIC");
        diag_ethtool_job(diag->interface, &diag->pf, "PF");
#ifdef BNGBLASTER_DPDK
        if(diag->interface->config->io_mode == IO_MODE_DPDK) {
            struct rte_eth_stats s;
            if(rte_eth_stats_get(diag->interface->port_id, &s) == 0) {
                if(s.imissed != diag->dpdk.imissed || s.rx_nombuf != diag->dpdk.rx_nombuf ||
                   s.ierrors != diag->dpdk.ierrors || s.oerrors != diag->dpdk.oerrors) {
                    LOG(IO, "IO diag interface %s DPDK: imissed +%" PRIu64 " rx_nombuf +%" PRIu64
                        " ierrors +%" PRIu64 " oerrors +%" PRIu64 "\n", diag->interface->name,
                        s.imissed - diag->dpdk.imissed, s.rx_nombuf - diag->dpdk.rx_nombuf,
                        s.ierrors - diag->dpdk.ierrors, s.oerrors - diag->dpdk.oerrors);
                }
                diag->dpdk = s;
            }
        }
#endif
    }
    diag_softnet(cpus, true);
}

/**
 * Start the IO diagnostics after all IO threads are started,
 * if logging of IO is enabled.
 */
void
io_diag_start()
{
    bbl_interface_s *interface;
    io_diag_interface_s *diag;
    io_handle_s *io;
    char pf[IFNAMSIZ];
    int main_cpu;

    if(!log_id[IO].enable || g_io_diag_timer) {
        return;
    }
    g_io_diag_fd = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0);
    main_cpu = sched_getcpu();

    CIRCLEQ_FOREACH(interface, &g_ctx->interface_qhead, interface_qnode) {
        /* LAG interfaces have no IO of their own. */
        if(!interface->config || interface->config->io_mode == IO_MODE_LOOPBACK) {
            continue;
        }
        diag = calloc(1, sizeof(io_diag_interface_s));
        if(!diag) {
            return;
        }
        diag->interface = interface;
        if(interface->config->io_mode == IO_MODE_DPDK) {
#ifdef BNGBLASTER_DPDK
            rte_eth_stats_get(interface->port_id, &diag->dpdk);
#endif
        } else if(g_io_diag_fd >= 0) {
            diag_irq_discover(diag);
            diag->nic = diag_ethtool_init(interface->name);
            if(diag_pf_name(interface, pf, sizeof(pf))) {
                diag->pf = diag_ethtool_init(pf);
            }
        }
        for(io = interface->io.rx; io; io = io->next) {
            io->diag.packets = io->stats.packets;
        }
        for(io = interface->io.tx; io; io = io->next) {
            io->diag.packets = io->stats.packets;
        }
        diag_log_placement(diag, main_cpu);
        diag->next = g_io_diag;
        g_io_diag = diag;
    }
    diag_softnet(NULL, false);
    timer_add_periodic(&g_ctx->timer_root, &g_io_diag_timer, "IO Diag",
                       IO_DIAG_INTERVAL_SEC, 0, NULL, &io_diag_job);
}

/**
 * Stop the IO diagnostics.
 */
void
io_diag_stop()
{
    io_diag_interface_s *diag;

    timer_del(g_io_diag_timer);
    while(g_io_diag) {
        diag = g_io_diag;
        g_io_diag = diag->next;
        diag_ethtool_free(diag->nic);
        diag_ethtool_free(diag->pf);
        free(diag->irqs);
        free(diag);
    }
    if(g_io_diag_fd >= 0) {
        close(g_io_diag_fd);
        g_io_diag_fd = -1;
    }
}
