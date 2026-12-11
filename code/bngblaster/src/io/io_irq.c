/*
 * BNG Blaster (BBL) - IO Interrupt Affinity
 *
 * The kernel driver processes the received packets of a NIC queue (NAPI)
 * on the CPU handling the interrupt of this queue, which also copies the
 * packets for AF_XDP in copy mode and for packet_mmap. The throughput of
 * a queue depends on the placement of this CPU relative to the CPU of the
 * RX thread reading the queue. A CPU sharing the L3 cache with the RX
 * thread, but not its core (SMT sibling), performed best in our tests,
 * because the packets and ring indices are exchanged via this cache. With
 * irq-auto-affinity, the interrupts of the queues of each RX thread and
 * of each AF_XDP TX thread (TX completions) are pinned to such a CPU,
 * which is reserved like the CPU of a thread.
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "io.h"
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>

#define IO_IRQ_CHECK_SEC        1
#define IO_IRQ_IRQBALANCE_DIR   "/run/irqbalance"
/* irqbalance reads a command with a single recv() of up to 500 bytes. */
#define IO_IRQ_IRQBALANCE_CMD   500
#define IO_IRQ_IRQBALANCE_MAX   256

/* Interrupt pinned by this instance. */
typedef struct io_irq_ {
    bbl_interface_s *interface;
    io_irq_info_s info;
    int cpu;
    int thread_cpu;
    bool tx; /* queue of a TX thread */
    bool pinned;
    bool banned; /* banned in irqbalance by this instance */
    uint32_t moved;
    char saved[256]; /* smp_affinity_list before pinning */
    struct io_irq_ *next;
} io_irq_s;

static io_irq_s *g_io_irqs = NULL;
static timer_s *g_io_irq_timer = NULL;

static bool
irq_read_line(const char *path, char *buf, size_t len)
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

/* Read a CPU list (e.g. 0-3,64-67) of a CPU from sysfs. */
static bool
irq_cpu_list(int cpu, const char *leaf, bool *cpus)
{
    char path[256];
    char buf[1024];
    char *p = buf;
    char *end;
    long first, last, c;

    memset(cpus, 0x0, CPU_SETSIZE * sizeof(bool));
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/%s", cpu, leaf);
    if(!irq_read_line(path, buf, sizeof(buf))) {
        return false;
    }
    while(*p) {
        first = strtol(p, &end, 10);
        if(end == p) {
            return false;
        }
        last = first;
        if(*end == '-') {
            p = end + 1;
            last = strtol(p, &end, 10);
            if(end == p) {
                return false;
            }
        }
        for(c = first < 0 ? 0 : first; c <= last && c < CPU_SETSIZE; c++) {
            cpus[c] = true;
        }
        if(*end != ',') {
            break;
        }
        p = end + 1;
    }
    return true;
}

/**
 * Check if a CPU shares a topology level with another CPU.
 *
 * @param cpu CPU
 * @param leaf CPU list relative to /sys/devices/system/cpu/cpu<N>/
 *        (e.g. topology/thread_siblings_list)
 * @param other other CPU
 * @return true if the other CPU is part of the CPU list
 */
bool
io_irq_cpu_shares(int cpu, const char *leaf, int other)
{
    bool cpus[CPU_SETSIZE];

    if(cpu < 0 || other < 0 || other >= CPU_SETSIZE) {
        return false;
    }
    return irq_cpu_list(cpu, leaf, cpus) && cpus[other];
}

/**
 * NIC queue from the interrupt name (e.g. iavf-eth1-TxRx-3).
 *
 * @param name interrupt name
 * @return queue or -1 if the name ends without a number
 */
int
io_irq_queue(const char *name)
{
    const char *p = strrchr(name, '-');
    const char *c;

    if(!p || !p[1]) {
        return -1;
    }
    for(c = p + 1; *c; c++) {
        if(!isdigit((unsigned char)*c)) {
            return -1;
        }
    }
    return atoi(p + 1);
}

/* Action (name) of a requested interrupt, optionally matching a filter. */
static bool
irq_action(const char *irq, const char *filter, char *name, size_t len)
{
    char path[256];
    struct dirent *entry;
    DIR *dir;
    bool found = false;

    snprintf(path, sizeof(path), "/proc/irq/%s", irq);
    dir = opendir(path);
    if(!dir) {
        return false;
    }
    while((entry = readdir(dir))) {
        if(entry->d_type == DT_DIR && entry->d_name[0] != '.' &&
           (!filter || strstr(entry->d_name, filter))) {
            snprintf(name, len, "%s", entry->d_name);
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

/**
 * Interrupts requested by the driver of the interface (NIC), like
 * io_interface_irq_cpus(). If the names of those interrupts contain the
 * interface name (e.g. iavf-eth1-TxRx-0), only those are returned.
 *
 * @param interface interface
 * @param irqs returns an array of interrupts, which must be freed
 * @return number of interrupts
 */
uint16_t
io_irq_discover(bbl_interface_s *interface, io_irq_info_s **irqs)
{
    char path[512];
    char name[64];
    const char *filter = NULL;
    io_irq_info_s *list = NULL;
    io_irq_info_s *info;
    uint16_t count = 0;
    struct dirent *entry;
    DIR *dir;

    *irqs = NULL;
    snprintf(path, sizeof(path), "/sys/class/net/%s/device/msi_irqs", interface->name);
    dir = opendir(path);
    if(!dir) {
        return 0;
    }
    while((entry = readdir(dir))) {
        if(isdigit((unsigned char)entry->d_name[0]) &&
           irq_action(entry->d_name, interface->name, name, sizeof(name))) {
            filter = interface->name;
            break;
        }
    }
    rewinddir(dir);
    while((entry = readdir(dir))) {
        if(!isdigit((unsigned char)entry->d_name[0]) ||
           !irq_action(entry->d_name, filter, name, sizeof(name))) {
            continue;
        }
        info = realloc(list, (count + 1) * sizeof(io_irq_info_s));
        if(!info) {
            break;
        }
        list = info;
        info = &list[count++];
        info->irq = atoi(entry->d_name);
        snprintf(info->name, sizeof(info->name), "%s", name);
        info->queue = io_irq_queue(name);
    }
    closedir(dir);
    *irqs = list;
    return count;
}

/**
 * Check if a NIC queue is assigned to the IO handle.
 *
 * @param io IO handle
 * @param queue NIC queue
 * @return true if the IO handle reads (RX) or writes (AF_XDP TX) the queue
 */
bool
io_irq_io_queue(io_handle_s *io, int queue)
{
    bbl_link_config_s *config = io->interface->config;

    if(queue < 0 || !config) {
        return false;
    }
    switch(io->mode) {
#ifdef BNGBLASTER_AF_XDP
        case IO_MODE_AF_XDP:
            return queue == io->af_xdp_queue_id;
#endif
        case IO_MODE_PACKET_MMAP:
        case IO_MODE_PACKET_MMAP_RAW:
        case IO_MODE_RAW:
            /* The packets of all queues are distributed over the RX threads
             * (fanout), so the queues are distributed over the threads. */
            return io->direction == IO_INGRESS && config->rx_threads && io->id >= 0 &&
                   queue % config->rx_threads == io->id;
        default:
            return false;
    }
}

/* Check if no thread or interrupt of this or another instance uses the core. */
static bool
irq_core_free(int cpu)
{
    bool core[CPU_SETSIZE];
    int c;

    if(!irq_cpu_list(cpu, "topology/thread_siblings_list", core)) {
        return true;
    }
    for(c = 0; c < CPU_SETSIZE; c++) {
        if(core[c] && c != cpu && !io_thread_cpu_free(c)) {
            return false;
        }
    }
    return true;
}

/**
 * Select a free CPU local to the interface for the interrupts of the
 * queues of a thread, which is neither the CPU of the thread nor one
 * of its SMT siblings, preferring CPUs of unused cores and CPUs sharing
 * the L3 cache with the thread.
 *
 * @param interface interface
 * @param thread_cpu CPU of the thread
 * @return selected CPU or -1
 */
static int
irq_select_cpu(bbl_interface_s *interface, int thread_cpu)
{
    bool l3[CPU_SETSIZE];
    bool siblings[CPU_SETSIZE];
    bool have_l3;
    uint16_t i;
    int pass;
    int cpu;

    have_l3 = irq_cpu_list(thread_cpu, "cache/index3/shared_cpu_list", l3);
    irq_cpu_list(thread_cpu, "topology/thread_siblings_list", siblings);
    siblings[thread_cpu] = true;

    /* Pass 0 and 2 select CPUs sharing the L3 cache and pass 0 and 1
     * select CPUs of cores without other threads. A free core of another
     * L3 cache is preferred to the SMT sibling of a busy polling thread
     * (950k pps same L3, 900k pps other L3, 815k pps SMT sibling). */
    for(pass = 0; pass < 4; pass++) {
        if(!(pass & 1) && !have_l3) {
            continue;
        }
        for(i = 0; i < interface->local_cpuset_count; i++) {
            cpu = interface->local_cpuset[i];
            if(cpu >= CPU_SETSIZE || siblings[cpu] || !io_thread_cpu_free(cpu)) {
                continue;
            }
            if(!(pass & 1) && !l3[cpu]) {
                continue;
            }
            if(pass < 2 && !irq_core_free(cpu)) {
                continue;
            }
            return cpu;
        }
    }
    return -1;
}

/**
 * Select the CPU for the interrupts of the NIC queues of a thread with a
 * CPU affinity, if irq-auto-affinity is enabled or not set and the thread
 * is placed automatically (rx-auto-cpuset or tx-auto-cpuset). These are the queues read
 * by an RX thread and the queue of an AF_XDP TX thread, whose interrupt
 * processes the TX completions. With packet_mmap and raw, the kernel
 * selects the TX queue per packet and all queues are already assigned to
 * the RX threads. The selected CPU is reserved, so that it is skipped by
 * the CPU placement of the following threads. The interrupts are pinned
 * by io_irq_apply().
 *
 * @param thread RX or TX thread
 */
void
io_irq_auto_affinity(io_thread_s *thread)
{
    io_handle_s *io = thread->io;
    bbl_interface_s *interface = io->interface;
    io_irq_info_s *irqs = NULL;
    io_irq_s *irq;
    uint16_t count, i;
    bool tx = io->direction != IO_INGRESS;
    const char *dir = tx ? "TX" : "RX";
    bool found = false;
    int cpu = -1;

    if(!interface->config || interface->config->irq_auto_affinity == IRQ_AFFINITY_DISABLED) {
        return;
    }
    if(interface->config->irq_auto_affinity == IRQ_AFFINITY_DEFAULT && !thread->cpu_auto) {
        /* Only threads placed by rx-auto-cpuset or tx-auto-cpuset by default. */
        return;
    }
    if(interface->config->io_mode == IO_MODE_DPDK ||
       interface->config->io_mode == IO_MODE_LOOPBACK) {
        /* DPDK polls the queues without interrupts. */
        return;
    }
    if(tx && interface->config->io_mode != IO_MODE_AF_XDP) {
        return;
    }
    if(!thread->set_cpu_affinity || thread->selected_cpu < 0 || thread->selected_cpu >= CPU_SETSIZE) {
        LOG(INFO, "Warning: Interrupts of %s thread %d of interface %s not pinned, "
            "because the thread has no CPU (%s-cpuset or %s-auto-cpuset)\n",
            dir, io->id, interface->name, tx ? "tx" : "rx", tx ? "tx" : "rx");
        return;
    }
    count = io_irq_discover(interface, &irqs);
    for(i = 0; i < count; i++) {
        if(!io_irq_io_queue(io, irqs[i].queue)) {
            continue;
        }
        found = true;
        if(cpu < 0) {
            cpu = irq_select_cpu(interface, thread->selected_cpu);
            if(cpu < 0) {
                LOG(INFO, "Warning: No free CPU for the interrupts of %s thread %d of interface %s\n",
                    dir, io->id, interface->name);
                break;
            }
            io_thread_cpu_reserve(cpu);
        }
        irq = calloc(1, sizeof(io_irq_s));
        if(!irq) {
            break;
        }
        irq->interface = interface;
        irq->info = irqs[i];
        irq->cpu = cpu;
        irq->thread_cpu = thread->selected_cpu;
        irq->tx = tx;
        irq->next = g_io_irqs;
        g_io_irqs = irq;
    }
    if(!found) {
        LOG(INFO, "Warning: No interrupt found for the queues of %s thread %d of interface %s\n",
            dir, io->id, interface->name);
    }
    free(irqs);
}

/* Find the socket of a running irqbalance (/run/irqbalance/irqbalance<PID>.sock). */
static bool
irqbalance_socket(char *path, size_t len)
{
    struct dirent *entry;
    DIR *dir;
    bool found = false;
    int pid;
    int n;

    dir = opendir(IO_IRQ_IRQBALANCE_DIR);
    if(!dir) {
        return false;
    }
    while((entry = readdir(dir))) {
        n = 0;
        if(sscanf(entry->d_name, "irqbalance%d.sock%n", &pid, &n) != 1 ||
           !n || entry->d_name[n] != '\0') {
            continue;
        }
        if(kill(pid, 0) == 0 || errno == EPERM) {
            snprintf(path, len, IO_IRQ_IRQBALANCE_DIR "/%s", entry->d_name);
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

/**
 * Send a command to irqbalance and wait for the reply. irqbalance
 * accepts commands only from root, verified with the credentials the
 * kernel attaches to the message.
 */
static bool
irqbalance_cmd(const char *path, const char *cmd, char *reply, size_t len)
{
    struct sockaddr_un addr = {0};
    struct timeval timeout = {.tv_sec = 1};
    size_t pos = 0;
    ssize_t ret;
    int fd;

    fd = socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0);
    if(fd < 0) {
        return false;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    if(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
       send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) != (ssize_t)strlen(cmd)) {
        close(fd);
        return false;
    }
    /* irqbalance closes the connection after processing the command. */
    while(true) {
        if(reply && pos + 1 < len) {
            ret = recv(fd, reply + pos, len - pos - 1, 0);
        } else {
            char discard[256];
            ret = recv(fd, discard, sizeof(discard), 0);
        }
        if(ret <= 0) {
            break;
        }
        if(reply && pos + 1 < len) {
            pos += ret;
        }
    }
    close(fd);
    if(reply) {
        reply[pos] = 0;
        return ret == 0 && pos > 0;
    }
    return ret == 0;
}

static bool
irq_banned_by_us(unsigned int number)
{
    io_irq_s *irq;

    for(irq = g_io_irqs; irq; irq = irq->next) {
        if(irq->info.irq == number && irq->banned) {
            return true;
        }
    }
    return false;
}

/**
 * Ban (or unban) the pinned interrupts in irqbalance, which would move
 * them otherwise. The ban list of irqbalance is replaced by the command,
 * so it is merged with the interrupts already banned (e.g. by other
 * instances or the command line of irqbalance).
 *
 * @param ban true to ban, false to remove the bans of this instance
 */
static void
irq_irqbalance(bool ban)
{
    io_irq_s *irq;
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    char reply[8192];
    char cmd[IO_IRQ_IRQBALANCE_CMD];
    unsigned int banned[IO_IRQ_IRQBALANCE_MAX];
    uint16_t banned_count = 0;
    uint16_t i;
    unsigned int number;
    char *token, *save = NULL;
    bool next = false;
    bool found;
    int pos;

    if(!irqbalance_socket(path, sizeof(path))) {
        return;
    }
    if(!irqbalance_cmd(path, "setup", reply, sizeof(reply))) {
        LOG(INFO, "Warning: Failed to read the banned interrupts of irqbalance (%s), "
            "which may move the pinned interrupts (stop irqbalance or run as root)\n", path);
        return;
    }
    /* Reply: SLEEP <n> [IRQ <n> LOAD <n> DIFF <n> CLASS <n> ...] BANNED <mask> */
    for(token = strtok_r(reply, " ", &save); token; token = strtok_r(NULL, " ", &save)) {
        if(next && banned_count < IO_IRQ_IRQBALANCE_MAX) {
            number = strtoul(token, NULL, 10);
            if(number && !(!ban && irq_banned_by_us(number))) {
                banned[banned_count++] = number;
            }
        }
        next = strcmp(token, "IRQ") == 0;
    }
    if(ban) {
        for(irq = g_io_irqs; irq; irq = irq->next) {
            found = false;
            for(i = 0; i < banned_count; i++) {
                if(banned[i] == irq->info.irq) {
                    found = true;
                    break;
                }
            }
            if(!found && irq->info.irq && banned_count < IO_IRQ_IRQBALANCE_MAX) {
                banned[banned_count++] = irq->info.irq;
                irq->banned = true;
            }
        }
    }
    pos = snprintf(cmd, sizeof(cmd), "settings ban irqs");
    for(i = 0; i < banned_count && pos < (int)sizeof(cmd); i++) {
        pos += snprintf(cmd + pos, sizeof(cmd) - pos, " %u", banned[i]);
    }
    if(!banned_count) {
        pos += snprintf(cmd + pos, sizeof(cmd) - pos, " NONE");
    }
    if(pos >= (int)sizeof(cmd)) {
        LOG(INFO, "Warning: Too many interrupts to ban in irqbalance (%s)\n", path);
        return;
    }
    if(!irqbalance_cmd(path, cmd, NULL, 0)) {
        LOG(INFO, "Warning: Failed to %s the pinned interrupts in irqbalance (%s)\n",
            ban ? "ban" : "unban", path);
        return;
    }
    LOG(INFO, "%s pinned interrupts in irqbalance (%s), banned interrupts:%s\n",
        ban ? "Banned" : "Unbanned", path, cmd + strlen("settings ban irqs"));
    if(!ban) {
        for(irq = g_io_irqs; irq; irq = irq->next) {
            irq->banned = false;
        }
    }
}

static bool
irq_write_affinity(unsigned int irq, const char *list)
{
    char path[64];
    ssize_t ret;
    int err;
    int fd;

    snprintf(path, sizeof(path), "/proc/irq/%u/smp_affinity_list", irq);
    fd = open(path, O_WRONLY|O_CLOEXEC);
    if(fd < 0) {
        return false;
    }
    ret = write(fd, list, strlen(list));
    err = errno;
    close(fd);
    errno = err;
    return ret == (ssize_t)strlen(list);
}

static bool
irq_read_affinity(unsigned int irq, char *buf, size_t len)
{
    char path[64];

    snprintf(path, sizeof(path), "/proc/irq/%u/smp_affinity_list", irq);
    return irq_read_line(path, buf, len);
}

/* Pin the interrupts again, if moved by someone else (e.g. irqbalance). */
static void
irq_check_job(timer_s *timer __attribute__((unused)))
{
    io_irq_s *irq;
    char cpus[256];
    char cpu[16];

    for(irq = g_io_irqs; irq; irq = irq->next) {
        if(!irq->pinned || !irq_read_affinity(irq->info.irq, cpus, sizeof(cpus))) {
            continue;
        }
        snprintf(cpu, sizeof(cpu), "%d", irq->cpu);
        if(strcmp(cpus, cpu) == 0) {
            continue;
        }
        irq->moved++;
        if(irq_write_affinity(irq->info.irq, cpu)) {
            LOG(INFO, "Warning: Interrupt %u (%s) of interface %s moved to CPU %s, "
                "pinned again to CPU %d (moved %u times, see irqbalance)\n",
                irq->info.irq, irq->info.name, irq->interface->name, cpus, irq->cpu, irq->moved);
        } else {
            LOG(INFO, "Warning: Interrupt %u (%s) of interface %s moved to CPU %s, "
                "failed to pin it again to CPU %d (%s)\n",
                irq->info.irq, irq->info.name, irq->interface->name, cpus, irq->cpu, strerror(errno));
        }
    }
}

/**
 * Pin the interrupts selected with io_irq_auto_affinity() before the
 * IO threads are started and check them periodically.
 */
void
io_irq_apply()
{
    io_irq_s *irq;
    char cpu[16];

    if(!g_io_irqs) {
        return;
    }
    irq_irqbalance(true);
    for(irq = g_io_irqs; irq; irq = irq->next) {
        if(!irq_read_affinity(irq->info.irq, irq->saved, sizeof(irq->saved))) {
            irq->saved[0] = 0;
        }
        snprintf(cpu, sizeof(cpu), "%d", irq->cpu);
        if(!irq_write_affinity(irq->info.irq, cpu)) {
            LOG(INFO, "Warning: Failed to pin interrupt %u (%s) of interface %s to CPU %d (%s)\n",
                irq->info.irq, irq->info.name, irq->interface->name, irq->cpu, strerror(errno));
            continue;
        }
        irq->pinned = true;
        LOG(INFO, "Interrupt %u (%s) of interface %s pinned to CPU %d (before %s) "
            "for the %s thread on CPU %d\n",
            irq->info.irq, irq->info.name, irq->interface->name, irq->cpu,
            irq->saved[0] ? irq->saved : "unknown", irq->tx ? "TX" : "RX", irq->thread_cpu);
    }
    timer_add_periodic(&g_ctx->timer_root, &g_io_irq_timer, "IRQ Affinity",
                       IO_IRQ_CHECK_SEC, 0, NULL, &irq_check_job);
}

/**
 * Restore the interrupt affinity changed by io_irq_apply().
 */
void
io_irq_restore()
{
    io_irq_s *irq;

    if(g_io_irq_timer) {
        timer_del(g_io_irq_timer);
    }
    for(irq = g_io_irqs; irq; irq = irq->next) {
        if(irq->pinned && irq->saved[0]) {
            if(!irq_write_affinity(irq->info.irq, irq->saved)) {
                LOG(INFO, "Warning: Failed to restore the affinity %s of interrupt %u (%s)\n",
                    irq->saved, irq->info.irq, strerror(errno));
            }
        }
        irq->pinned = false;
    }
    for(irq = g_io_irqs; irq; irq = irq->next) {
        if(irq->banned) {
            irq_irqbalance(false);
            break;
        }
    }
    while(g_io_irqs) {
        irq = g_io_irqs;
        g_io_irqs = irq->next;
        free(irq);
    }
}
