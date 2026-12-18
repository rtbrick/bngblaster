/*
 * BNG BLaster (BBL) - Main File
 *
 * The BNG Blaster is a test tool to simulate thousands
 * of PPPoE or IPoE subscribers including IPTV, L2TPv2,
 * traffic verification and convergence testing capabilities.
 *
 * Hannes Gredler, July 2020
 * Christian Giese, October 2020
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <linux/capability.h>
#include "bbl.h"
#include "bbl_pcap.h"
#include "bbl_interactive.h"
#include "bbl_ctrl.h"
#include "bbl_stream.h"
#include "bbl_dhcp.h"
#include "bbl_dhcpv6.h"
#include "bbl_l2tp.h"

static unsigned int ctrl_job_period_ns = MSEC100;

/* Global Context */
bbl_ctx_s *g_ctx = NULL;

/* Global Variables */
bool g_interactive = false; /* interactive mode using ncurses */
bool g_init_phase = true;
bool g_traffic = true;
bool g_banner = true;
bool g_monkey = true;

uint8_t g_log_buf_cur = 0;
char *g_log_buf = NULL;

extern char *g_log_file;
extern bool g_decode_bfd;
volatile bool g_teardown = false;
volatile bool g_teardown_request = false;
volatile uint8_t g_teardown_request_count = 0;

const char banner[] = "\n"
"      ____   __   ____         _        __                                  ,/\n"
"     / __ \\ / /_ / __ ) _____ (_)_____ / /__                              ,'/\n"
"    / /_/ // __// __  |/ ___// // ___// //_/                            ,' /\n"
"   / _, _// /_ / /_/ // /   / // /__ / ,<                             ,'  /_____,    \n"
"  /_/ |_| \\__//_____//_/   /_/ \\___//_/|_|                          .'____    ,'   \n"
"      ____   _   _  ______   ____   _               _                    /  ,'\n"
"     / __ ) / | / // ____/  / __ ) / /____ _ _____ / /_ ___   ____      / ,'\n"
"    / __  |/  |/ // / __   / __  |/ // __ `// ___// __// _ \\ / ___/    /,'\n"
"   / /_/ // /|  // /_/ /  / /_/ // // /_/ /(__  )/ /_ /  __// /       / \n"
"  /_____//_/ |_/ \\____/  /_____//_/ \\__,_//____/ \\__/ \\___//_/\n\n";


void
teardown_request()
{
    g_teardown = true;
    g_teardown_request = true;
    g_teardown_request_count++;
    LOG(INFO, "Teardown request (%u)\n", g_teardown_request_count);
}

static volatile sig_atomic_t g_teardown_signal = 0;

/* Only async-signal-safe operations are allowed in the signal
 * handler, the signal is logged later by teardown_log_signal. */
void
teardown_handler(int sig)
{
    int saved_errno = errno;
    g_teardown_signal = sig;
    g_teardown = true;
    g_teardown_request = true;
    if(sig == SIGHUP || sig == SIGTERM) {
        g_teardown_request_count = BBL_TEARDOWN_REQUSTS_MAX;
    } else if(g_teardown_request_count < BBL_TEARDOWN_REQUSTS_MAX) {
        g_teardown_request_count++;
    }
    errno = saved_errno;
}

/* Teardown signals are handled by the main thread only,
 * all other threads must block them. */
void
teardown_signals_block(void)
{
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGHUP);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
}

static void
teardown_log_signal(void)
{
    int sig = g_teardown_signal;
    if(sig) {
        g_teardown_signal = 0;
        LOG(INFO, "Received signal %s (%d), initiating teardown (%u)\n",
            strsignal(sig), sig, g_teardown_request_count);
    }
}

/* Status and current task of the instance, reported via test-info so
 * that a controller can follow the startup and shutdown. The task is
 * changed by the main thread and read by the control socket thread. */
typedef enum {
    BBL_STATUS_STARTING = 0,
    BBL_STATUS_RUNNING,
    BBL_STATUS_STOPPING,
} bbl_status_t;

static volatile bbl_status_t g_status = BBL_STATUS_STARTING;
static const char *volatile g_task = "load-config";
static volatile int g_startup_lock_pid = 0;

static void
bbl_task(bbl_status_t status, const char *task)
{
    g_status = status;
    g_task = task;
}

const char*
test_status()
{
    switch(g_status) {
        case BBL_STATUS_STARTING: return "starting";
        case BBL_STATUS_RUNNING: return g_teardown ? "stopping" : "running";
        default: return "stopping";
    }
}

const char*
test_task()
{
    if(g_status == BBL_STATUS_RUNNING) {
        if(g_teardown) {
            return "teardown";
        } else if(g_init_phase) {
            return "resolve-gateways";
        }
        return "running";
    }
    return g_task;
}

/**
 * @return PID of the instance holding the startup lock
 * while waiting for it, otherwise 0
 */
int
test_startup_lock_pid()
{
    return g_startup_lock_pid;
}

/**
 * @return true if the main loop executes commands
 */
bool
test_main_loop()
{
    return g_status == BBL_STATUS_RUNNING;
}

const char*
test_state()
{
    if(g_teardown) {
        return "teardown";
    } else if(g_init_phase) {
        return "init";
    } else {
        return "active";
    }
}

time_t
test_duration()
{
    struct timespec now;
    struct timespec time_diff = {0};
    if(g_ctx && g_ctx->timestamp_start.tv_sec) {
        if(g_ctx->timestamp_stop.tv_sec) {
            timespec_sub(&time_diff, 
                         &g_ctx->timestamp_stop, 
                         &g_ctx->timestamp_start);
        } else {
            clock_gettime(CLOCK_MONOTONIC, &now);
            timespec_sub(&time_diff, &now, 
                         &g_ctx->timestamp_start);
        }
    }
    return time_diff.tv_sec;
}

void
global_traffic_enable(bool status)
{
    g_traffic = status;
}

/*
 * Command line options.
 */
const char *optstring = "vhC:T:l:L:u:p:P:j:J:c:g:s:r:z:S:Ibf";
static struct option long_options[] = {
    { "version",                no_argument,        NULL, 'v' },
    { "help",                   no_argument,        NULL, 'h' },
    { "config",                 required_argument,  NULL, 'C' },
    { "stream-config",          required_argument,  NULL, 'T' },
    { "logging",                required_argument,  NULL, 'l' },
    { "log-file",               required_argument,  NULL, 'L' },
    { "username",               required_argument,  NULL, 'u' },
    { "password",               required_argument,  NULL, 'p' },
    { "pcap-capture",           required_argument,  NULL, 'P' },
    { "json-report-content",    required_argument,  NULL, 'j' },
    { "json-report-file",       required_argument,  NULL, 'J' },
    { "session-count",          required_argument,  NULL, 'c' },
    { "mc-group",               required_argument,  NULL, 'g' },
    { "mc-source",              required_argument,  NULL, 's' },
    { "mc-group-count",         required_argument,  NULL, 'r' },
    { "mc-zapping-interval",    required_argument,  NULL, 'z' },
    { "control-socket",         required_argument,  NULL, 'S' },
    { "interactive",            no_argument,        NULL, 'I' },
    { "hide-banner",            no_argument,        NULL, 'b' },
    { "force",                  no_argument,        NULL, 'f' },
    { NULL,                     0,                  NULL,  0 }
};

struct keyval_ log_names[] = {
    { DEBUG,         "debug" },
    { ERROR,         "error" },
    { IGMP,          "igmp" },
    { IO,            "io" },
    { PPPOE,         "pppoe" },
    { INFO,          "info" },
    { PCAP,          "pcap" },
    { IP,            "ip" },
    { ICMP,          "icmp" },
    { LOSS,          "loss" },
    { L2TP,          "l2tp" },
    { DHCP,          "dhcp" },
    { ISIS,          "isis" },
    { OSPF,          "ospf" },
    { LDP,           "ldp" },
    { BGP,           "bgp" },
    { BFD,           "bfd" },
    { TCP,           "tcp" },
    { LAG,           "lag" },
    { DPDK,          "dpdk" },
    { AFXDP,         "af_xdp" },
    { PACKET,        "packet" },
    { HTTP,          "http" },
#ifdef BNGBLASTER_TIMER_LOGGING
    { TIMER,         "timer" },
    { TIMER_DETAIL,  "timer-detail" },
#endif
    { 0, NULL}
};

static char *
bbl_print_usage_arg(struct option *option)
{
    if(option->has_arg == 1) {
        if(strcmp(option->name, "logging") == 0) {
            return log_usage();
        }
        if(strcmp(option->name, "json-report-content") == 0) {
            return " sessions|streams";
        }
        return " <args>";
    }
    return "";
}

static void
bbl_print_version (void)
{
    if(sizeof(BNGBLASTER_VERSION)-1) {
        printf("Version: %s\n", BNGBLASTER_VERSION);
    } else {
        printf("Version: DEV\n");
    }
    if(sizeof(BUILD_OS)-1) {
        printf("Build OS: %s\n", BUILD_OS);
    } 
    if(sizeof(COMPILER_ID)-1 + sizeof(COMPILER_VERSION)-1) {
        printf("Compiler: %s (%s)\n", COMPILER_ID, COMPILER_VERSION);
    }
    if(sizeof(GIT_REF)-1 + sizeof(GIT_SHA)-1) {
        printf("GIT:\n");
        printf("  REF: %s\n", GIT_REF);
        printf("  SHA: %s\n", GIT_SHA);
    }
    printf("IO Modes: packet_mmap_raw (default), packet_mmap, raw, loopback");
#ifdef BNGBLASTER_DPDK
    printf(", dpdk");
#endif
#ifdef BNGBLASTER_AF_XDP
    printf(", af_xdp");
#endif
    printf("\n");
}

static void
bbl_print_usage(void)
{
    printf("%s", banner);
    printf("Usage: bngblaster [OPTIONS]\n\n");
    for(int idx = 0; ; idx++) {
        if(long_options[idx].name == NULL) {
            break;
        }
        printf("  -%c --%s%s\n", long_options[idx].val, long_options[idx].name,
               bbl_print_usage_arg(&long_options[idx]));
    }
}

void
bbl_smear_job(timer_s *timer)
{
    UNUSED(timer);
    /* LCP Keepalive Interval */
    if(g_ctx->config.lcp_keepalive_interval) {
        /* Adding 1 nanoseconds to enforce a dedicated timer bucket. */
        timer_smear_bucket(&g_ctx->timer_root, g_ctx->config.lcp_keepalive_interval, 1);
    }
    /* Rate Computation (per-session, per-interface and L2TP tunnel control
     * timers all share the plain 1 second bucket). Sessions in particular
     * are created back-to-back during session setup, which would otherwise
     * cluster their periodic rate timers into a thundering herd. */
    timer_smear_bucket(&g_ctx->timer_root, 1, 0);
}

void
bbl_ctrl_job(timer_s *timer)
{
    UNUSED(timer);
    bbl_session_s *session;
    bbl_interface_s *interface;
    bbl_network_interface_s *network_interface;
    bbl_l2tp_tunnel_s *l2tp_tunnel;

    uint32_t i;

    struct timespec timestamp;
    struct timespec time_diff;

    teardown_log_signal();

    /* Setup phase ...
     * Wait for all network interfaces to be resolved. */
    if(g_init_phase && !g_teardown) {
        LOG_NOARG(INFO, "Resolve network interfaces\n");
        CIRCLEQ_FOREACH(interface, &g_ctx->interface_qhead, interface_qnode) {
            network_interface = interface->network;
            while(network_interface) {
                if(network_interface->gateway_resolve_wait) {
                    if(ipv6_addr_not_zero(&network_interface->gateway6) && !network_interface->icmpv6_nd_resolved) {
                        LOG(DEBUG, "Wait for %s IPv6 gateway %s to be resolved\n",
                            network_interface->name, format_ipv6_address(&network_interface->gateway6));
                        return;
                    }
                    if(network_interface->gateway && !network_interface->arp_resolved) {
                        LOG(DEBUG, "Wait for %s IPv4 gateway %s to be resolved\n",
                            network_interface->name, format_ipv4_address(&network_interface->gateway));
                        return;
                    }
                }
                network_interface = network_interface->next;
            }
        }
        g_init_phase = false;
        LOG_NOARG(INFO, "All network interfaces resolved\n");
        clock_gettime(CLOCK_MONOTONIC, &g_ctx->timestamp_resolved);

    }

    if(g_teardown) {
        if(g_ctx->l2tp_tunnels && g_ctx->sessions_terminated >= g_ctx->sessions) {
            bbl_l2tp_stop_all_tunnel();
        }
        /* Teardown phase ... */
        if(g_teardown_request) {
            /* Put all sessions on the teardown list. */
            for(i = 0; i < g_ctx->sessions; i++) {
                session = &g_ctx->session_list[i];
                if(session) {
                    if(!CIRCLEQ_NEXT(session, session_teardown_qnode)) {
                        /* Add only if not already on teardown list. */
                        CIRCLEQ_INSERT_TAIL(&g_ctx->sessions_teardown_qhead, session, session_teardown_qnode);
                    }
                }
            }
            /* Teardown routing protocols. The IGP withdraw
             * waits for BGP and LDP sessions to be closed. */
            bfd_teardown();
            bgp_teardown();
            ldp_teardown();
            isis_teardown();
            ospf_teardown();
            g_teardown_request = false;
        } else {
            /* Process teardown list in chunks. */
            if(g_ctx->sessions_stop_credits < g_ctx->config.sessions_stop_period_ns)
		        g_ctx->sessions_stop_credits += ctrl_job_period_ns;
            while(!CIRCLEQ_EMPTY(&g_ctx->sessions_teardown_qhead)) {
                session = CIRCLEQ_FIRST(&g_ctx->sessions_teardown_qhead);
                if(g_ctx->sessions_stop_credits >= g_ctx->config.sessions_stop_period_ns) {
                    if(session->session_state != BBL_IDLE)
                        g_ctx->sessions_stop_credits -= g_ctx->config.sessions_stop_period_ns;
                    bbl_session_clear(session);
                    /* Remove from teardown queue. */
                    CIRCLEQ_REMOVE(&g_ctx->sessions_teardown_qhead, session, session_teardown_qnode);
                    CIRCLEQ_NEXT(session, session_teardown_qnode) = NULL;
                    CIRCLEQ_PREV(session, session_teardown_qnode) = NULL;
                } else {
                    break;
                }
            }
        }
    } else {
        /* Wait N seconds (default 0) before we start to setup sessions. */
        if(g_ctx->config.sessions_start_delay) {
            clock_gettime(CLOCK_MONOTONIC, &timestamp);
            timespec_sub(&time_diff, &timestamp, &g_ctx->timestamp_resolved);
            if(time_diff.tv_sec < g_ctx->config.sessions_start_delay) {
                return;
            }
        }
        /* Iterate over all idle session (list of pending sessions)
         * and start as much as permitted per interval based on max
         * outstanding and setup rate. Sessions started will be removed
         * from idle list. */
        bbl_stats_update_cps();
        if(g_ctx->sessions_start_credits < g_ctx->config.sessions_start_period_ns) {
            g_ctx->sessions_start_credits += ctrl_job_period_ns;
        }
        while(!CIRCLEQ_EMPTY(&g_ctx->sessions_idle_qhead)) {
            session = CIRCLEQ_FIRST(&g_ctx->sessions_idle_qhead);
            if(session->session_state != BBL_IDLE) {
                CIRCLEQ_REMOVE(&g_ctx->sessions_idle_qhead, session, session_idle_qnode);
                CIRCLEQ_NEXT(session, session_idle_qnode) = NULL;
                CIRCLEQ_PREV(session, session_idle_qnode) = NULL;
                continue;
            }
            if(g_ctx->sessions_start_credits >= g_ctx->config.sessions_start_period_ns) {
                g_ctx->sessions_start_credits -= g_ctx->config.sessions_start_period_ns;
                if(g_ctx->sessions_outstanding < g_ctx->config.sessions_max_outstanding) {
                    g_ctx->sessions_outstanding++;
                    /* Start session */
                    if(session->cfm) bbl_cfm_cc_start(session->cfm);
                    switch(session->access_type) {
                        case ACCESS_TYPE_PPPOE:
                            /* PPP over Ethernet (PPPoE) */
                            session->session_state = BBL_PPPOE_INIT;
                            session->send_requests = BBL_SEND_DISCOVERY;
                            break;
                        case ACCESS_TYPE_IPOE:
                            /* IP over Ethernet (IPoE) */
                            session->session_state = BBL_IPOE_SETUP;
                            session->send_requests = 0;
                            if(session->access_config->ipv4_enable) {
                                if(session->dhcp_state > BBL_DHCP_DISABLED) {
                                    /* Start IPoE session by sending DHCP discovery if enabled. */
                                    bbl_dhcp_start(session);
                                } else if(session->ip_address && session->peer_ip_address) {
                                    /* Start IPoE session by sending ARP request if local and
                                     * remote IP addresses are already provided. */
                                    session->send_requests |= BBL_SEND_ARP_REQUEST;
                                }
                            }
                            if(session->access_config->ipv6_enable) {
                                if(session->dhcpv6_state > BBL_DHCP_DISABLED) {
                                    /* Start IPoE session by sending DHCPv6 request if enabled. */
                                    bbl_dhcpv6_start(session);
                                } else {
                                    /* Start IPoE session by sending RS. */
                                    if(ipv6_addr_not_zero(&session->access_config->static_gateway6)) {
                                        memcpy(&session->icmpv6_ns_request, &session->access_config->static_gateway6, sizeof(ipv6addr_t));
                                        session->send_requests |= BBL_SEND_ICMPV6_NS;
                                    } else {
                                        session->send_requests |= BBL_SEND_ICMPV6_RS;
                                    }
                                }
                            }
                            break;
                        case ACCESS_TYPE_PPPOL2TP:
                            /* PPP over L2TP (LAC) */
                            session->session_state = BBL_L2TP_WAIT;
                            l2tp_tunnel = bbl_l2tp_client_session_get_tunnel(session);
                            if(l2tp_tunnel) {
                                bbl_l2tp_client_session_connect(l2tp_tunnel, session);
                            }
                            break;
                    }
                    bbl_session_tx_qnode_insert(session);
                    /* Remove from idle queue, a session terminated
                     * on start (e.g. no L2TP tunnel) is already removed. */
                    bbl_session_idle_queue_remove(session);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }
}

void
logfile_fflush_job(timer_s *timer)
{
    UNUSED(timer);
    if(g_log_fp) {
        fflush(g_log_fp);
    }
}

/**
 * Lock all current and future memory pages into RAM for
 * DPDK and AF_XDP I/O modes, where a page fault in a RX/TX
 * thread (e.g. first touch of a newly allocated page while
 * traffic is running) can cause packet loss.
 *
 * With MCL_FUTURE, all allocations beyond RLIMIT_MEMLOCK fail
 * without CAP_IPC_LOCK. Therefore memory is locked only if
 * the limit is unlimited or the process has CAP_IPC_LOCK.
 */
static void
bbl_mlockall(void)
{
    bbl_link_config_s *link_config = g_ctx->config.link_config;
    bool required = false;
    struct rlimit rlim;
    struct __user_cap_header_struct cap_header = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct cap_data[_LINUX_CAPABILITY_U32S_3] = {0};
    bool privileged = false;

    if(g_ctx->config.io_mode == IO_MODE_DPDK || g_ctx->config.io_mode == IO_MODE_AF_XDP) {
        required = true;
    }
    while(link_config && !required) {
        if(link_config->io_mode == IO_MODE_DPDK || link_config->io_mode == IO_MODE_AF_XDP) {
            required = true;
        }
        link_config = link_config->next;
    }
    if(!required) return;

    if(syscall(SYS_capget, &cap_header, cap_data) == 0) {
        privileged = cap_data[CAP_TO_INDEX(CAP_IPC_LOCK)].effective & CAP_TO_MASK(CAP_IPC_LOCK);
    }
    if(!privileged) {
        if(getrlimit(RLIMIT_MEMLOCK, &rlim) != 0 || rlim.rlim_cur != RLIM_INFINITY) {
            LOG_NOARG(INFO, "Skip locking memory pages (requires CAP_IPC_LOCK or unlimited RLIMIT_MEMLOCK)\n");
            return;
        }
    }
    if(mlockall(MCL_CURRENT | MCL_FUTURE) != 0) {
        LOG(ERROR, "Failed to lock memory pages (%s)\n", strerror(errno));
    }
}

/**
 * @brief BNG BLASTER MAIN FUNCTION
 *
 * @param argc number of argument values
 * @param argv argument values
 * @return int return code
 */
/* Instances started at the same time are initialized one after another,
 * which prevents conflicts during the initialization (e.g. AF_XDP socket
 * setup, NIC configuration or CPU selection). The lock is released by the
 * kernel if the instance holding it exits for any reason, so waiting long
 * for many instances does not risk waiting for a stale lock. */
#define BBL_STARTUP_LOCK                "/run/lock/bngblaster_startup.lock"
#define BBL_STARTUP_LOCK_LOG_INTERVAL_MS 30000
#define BBL_STARTUP_LOCK_TIMEOUT_MS     1800000

#define BBL_STARTUP_LOCK_STEP_MS        100

/* Exit status if the startup is aborted by a teardown request, which
 * differs from errors (1) and a failed context allocation (2). */
#define BBL_EXIT_STARTUP_ABORTED        3

static int
bbl_startup_lock()
{
    uint32_t waited = 0;
    int fd;

    fd = lock_file_wait(BBL_STARTUP_LOCK, 0);
    while(fd == -1 && errno == EWOULDBLOCK && waited < BBL_STARTUP_LOCK_TIMEOUT_MS && !g_teardown) {
        if(waited % BBL_STARTUP_LOCK_LOG_INTERVAL_MS == 0) {
            g_startup_lock_pid = lock_file_owner(BBL_STARTUP_LOCK);
            LOG(INFO, "Waiting for the startup of another BNG Blaster instance (process %d)\n",
                g_startup_lock_pid);
        }
        /* Wait in short steps to abort the startup on teardown request. */
        fd = lock_file_wait(BBL_STARTUP_LOCK, BBL_STARTUP_LOCK_STEP_MS);
        waited += BBL_STARTUP_LOCK_STEP_MS;
    }
    g_startup_lock_pid = 0;
    if(fd == -1 && !g_teardown) {
        LOG(INFO, "Warning: Failed to acquire startup lock %s (%s), "
            "starting without coordination with other instances\n",
            BBL_STARTUP_LOCK, strerror(errno));
    }
    return fd;
}

/**
 * A teardown requested during the startup (signal or control socket)
 * aborts the startup, which restores the interface configuration and
 * releases all resources as on a regular exit.
 *
 * @return true if the startup is aborted
 */
static bool
bbl_startup_aborted()
{
    if(g_teardown) {
        LOG_NOARG(INFO, "Startup aborted by teardown request\n");
        return true;
    }
    return false;
}

/* Parse a decimal command line argument, rejecting
 * trailing characters and values out of range. */
static bool
bbl_parse_number_arg(const char *arg, long min, long max, long *value)
{
    char *end;
    long v;

    errno = 0;
    v = strtol(arg, &end, 10);
    if(errno || end == arg || *end || v < min || v > max) {
        return false;
    }
    *value = v;
    return true;
}

/* The JSON report is written at the end of the test, check
 * on start that it can be written without changing the file. */
static bool
bbl_report_file_writable(const char *filename)
{
    int fd = open(filename, O_WRONLY|O_APPEND|O_CLOEXEC);
    if(fd >= 0) {
        close(fd);
        return true;
    }
    if(errno != ENOENT) {
        return false;
    }
    fd = open(filename, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0666);
    if(fd < 0) {
        return false;
    }
    close(fd);
    unlink(filename);
    return true;
}

int
main(int argc, char *argv[])
{
    int long_index = 0;
    int ch = 0;
    long number;
    uint32_t ipv4;
    bbl_stats_s stats = {0};
    int exit_status = 1;
    int startup_lock = -1;

    const char *config_file = NULL;
    const char *config_streams_file = NULL;
    const char *username = NULL;
    const char *password = NULL;
    const char *sessions = NULL;
    const char *igmp_group = NULL;
    const char *igmp_source = NULL;
    const char *igmp_group_count = NULL;
    const char *igmp_zap_interval = NULL;
    bool  interactive = false;

    if(!bbl_ctx_add()) {
        exit(2);
    }
    io_thread_save_allowed_cpus();

    /* Clear logging global array. */
    memset(log_id, 0, sizeof(struct log_id_) * LOG_ID_MAX);
    log_id[INFO].enable = true;
    log_id[ERROR].enable = true;

    /* Seed pseudo random generator. */
    srand(time(0));

    /* Process config options. */
    while (true) {
        ch = getopt_long(argc, argv, optstring, long_options, &long_index);
        if(ch == -1) {
            break;
        }
        switch (ch) {
            case 'v':
                bbl_print_version();
                exit(0);
            case 'h':
                bbl_print_usage();
                exit(0);
            case 'P':
                g_ctx->pcap.filename = optarg;
                g_ctx->pcap.filename_optarg = true;
                break;
            case 'j':
                if(strcmp("sessions", optarg) == 0) {
                    g_ctx->config.json_report_sessions = true;
                } else if(strcmp("streams", optarg) == 0) {
                    g_ctx->config.json_report_streams = true;
                } else {
                    fprintf(stderr, "Error: invalid JSON report content: %s\n", optarg);
                    goto CLEANUP;
                }
                break;
            case 'J':
                g_ctx->config.json_report_filename = optarg;
                break;
            case 'C':
                config_file = optarg;
                break;
            case 'T':
                config_streams_file = optarg;
                break;
            case 'l':
                if(!log_enable(optarg)) {
                    fprintf(stderr, "Error: invalid logging: %s\n", optarg);
                    goto CLEANUP;
                }
                break;
            case 'L':
                g_log_file = optarg;
                break;
            case 'u':
                username = optarg;
                break;
            case 'p':
                password = optarg;
                break;
            case 'c':
                sessions = optarg;
                break;
            case 'g':
                igmp_group = optarg;
                break;
            case 's':
                igmp_source = optarg;
                break;
            case 'r':
                igmp_group_count = optarg;
                break;
            case 'z':
                igmp_zap_interval = optarg;
                break;
            case 'I':
                interactive = true;
                bbl_interactive_log_buf_init();
                break;
            case 'S':
                g_ctx->ctrl_socket_path = optarg;
                break;
            case 'f':
                g_ctx->config.interface_lock_force = true;
                break;
            case 'b':
                g_banner = false;
                break;
            default:
                bbl_print_usage();
                goto CLEANUP;
        }
    }

    if(!config_file) {
        fprintf(stderr, "Error: No configuration specified (-C / --config <file>)\n");
        goto CLEANUP;
    }
    if(g_ctx->ctrl_socket_path &&
       strlen(g_ctx->ctrl_socket_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "Error: Control socket path too long (max %zu characters): %s\n",
                sizeof(((struct sockaddr_un *)0)->sun_path) - 1, g_ctx->ctrl_socket_path);
        goto CLEANUP;
    }
    if(g_ctx->config.json_report_filename &&
       !bbl_report_file_writable(g_ctx->config.json_report_filename)) {
        fprintf(stderr, "Error: Failed to open JSON report file %s (%s)\n",
                g_ctx->config.json_report_filename, strerror(errno));
        goto CLEANUP;
    }

    /* Open logfile. */
    log_open();
    if(g_log_file && !g_log_fp) {
        fprintf(stderr, "Error: Failed to open log file %s (%s)\n", g_log_file, strerror(errno));
        goto CLEANUP;
    }
    if(g_log_fp) {
        timer_add_periodic(&g_ctx->timer_root, &g_ctx->logfile_fflush_timer, 
                    "logfile fflush()", 0, 100 * MSEC, g_ctx, 
                    &logfile_fflush_job);
    }
    LOG(INFO, "Started BNG Blaster (PID %d)\n", getpid());

    /* Teardown requests (signals) abort the startup. */
    signal(SIGINT, teardown_handler);
    signal(SIGHUP, teardown_handler);
    signal(SIGTERM, teardown_handler);

    /* Setup control socket and job, as early as possible
     * to report the startup via test-info. */
    if(g_ctx->ctrl_socket_path) {
        if(!bbl_ctrl_socket_init()) {
            goto CLEANUP;
        }
    }

    /* Init config. */
    bbl_config_init_defaults();
    if(!bbl_config_load_json(config_file)) {
        fprintf(stderr, "Error: Failed to load configuration file %s\n", config_file);
        goto CLEANUP;
    }
    if(config_streams_file) {
        if(!bbl_config_streams_load_json(config_streams_file)) {
            fprintf(stderr, "Error: Failed to load stream configuration file %s\n", config_streams_file);
            goto CLEANUP;
        }
    }
    g_monkey = g_ctx->config.monkey_autostart;

    /* Decode BFD only if configured, otherwise streams
     * to the BFD UDP ports are received as streams. */
    g_decode_bfd = g_ctx->config.bfd_profile_config || g_ctx->config.bfd_session_config;

    /* Lock memory pages for DPDK and AF_XDP. */
    bbl_mlockall();

    if(username) g_ctx->config.username = username;
    if(password) g_ctx->config.password = password;
    if(sessions) {
        if(!bbl_parse_number_arg(sessions, 0, 10000000, &number)) {
            fprintf(stderr, "Error: invalid session count: %s\n", sessions);
            goto CLEANUP;
        }
        g_ctx->config.sessions = number;
    }

    if(igmp_group) {
        if(inet_pton(AF_INET, igmp_group, &ipv4) != 1) {
            fprintf(stderr, "Error: invalid IGMP group: %s\n", igmp_group);
            goto CLEANUP;
        }
        g_ctx->config.igmp_group = ipv4;
    }
    if(igmp_source) {
        if(inet_pton(AF_INET, igmp_source, &ipv4) != 1) {
            fprintf(stderr, "Error: invalid IGMP source: %s\n", igmp_source);
            goto CLEANUP;
        }
        g_ctx->config.igmp_source = ipv4;
    }
    if(igmp_group_count) {
        if(!bbl_parse_number_arg(igmp_group_count, 0, 65535, &number)) {
            fprintf(stderr, "Error: invalid IGMP group count: %s\n", igmp_group_count);
            goto CLEANUP;
        }
        g_ctx->config.igmp_group_count = number;
    }
    if(igmp_zap_interval) {
        if(!bbl_parse_number_arg(igmp_zap_interval, 0, 65535, &number)) {
            fprintf(stderr, "Error: invalid IGMP zapping interval: %s\n", igmp_zap_interval);
            goto CLEANUP;
        }
        g_ctx->config.igmp_zap_interval = number;
    }

    bbl_fragment_init();

    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }
    bbl_task(BBL_STATUS_STARTING, "wait-startup-lock");
    startup_lock = bbl_startup_lock();
    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }

#ifdef BNGBLASTER_DPDK
    /* Init DPDK. */
    bbl_task(BBL_STATUS_STARTING, "init-dpdk");
    if(!io_dpdk_init()) {
        fprintf(stderr, "Error: Failed to init DPDK\n");
        goto CLEANUP;
    }
#endif

    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }

    /* Init IS-IS instances. */
    bbl_task(BBL_STATUS_STARTING, "init-protocols");
    if(!isis_init()) {
        fprintf(stderr, "Error: Failed to init IS-IS\n");
        goto CLEANUP;
    }

    /* Init OSPF instances. */
    if(!ospf_init()) {
        fprintf(stderr, "Error: Failed to init OSPF\n");
        goto CLEANUP;
    }

    /* Init LDP instances. */
    if(!ldp_init()) {
        fprintf(stderr, "Error: Failed to init LDP\n");
        goto CLEANUP;
    }

    /* Init TCP. */
    bbl_tcp_init();

    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }

    /* Init interfaces. */
    bbl_task(BBL_STATUS_STARTING, "init-interfaces");
    if(!bbl_interface_init()) {
        fprintf(stderr, "Error: Failed to init interfaces\n");
        goto CLEANUP;
    }

    if(!bbl_ancp_init()) {
        fprintf(stderr, "Error: Failed to init ANCP sessions\n");
        goto CLEANUP;
    }

    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }

    /* Init BFD and static BFD sessions. */
    if(!bfd_init()) {
        fprintf(stderr, "Error: Failed to init BFD\n");
        goto CLEANUP;
    }

    /* Init LDP targeted neighbors. */
    if(!ldp_targeted_init()) {
        fprintf(stderr, "Error: Failed to init LDP targeted neighbors\n");
        goto CLEANUP;
    }

    /* Init BGP sessions. */
    bbl_task(BBL_STATUS_STARTING, "init-bgp");
    if(!bgp_init()) {
        fprintf(stderr, "Error: Failed to init BGP\n");
        goto CLEANUP;
    }

    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }

    /* Init streams. */
    bbl_task(BBL_STATUS_STARTING, "init-streams");
    if(!bbl_stream_init()) {
        fprintf(stderr, "Error: Failed to add RAW stream traffic\n");
        goto CLEANUP;
    }

    /* Setup resources in case PCAP dumping is desired. */
    pcapng_init();

    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }

    /* Setup test. */
    bbl_task(BBL_STATUS_STARTING, "init-sessions");
    if(bbl_access_interface_get(NULL)) {
        if(!bbl_sessions_init()) {
            fprintf(stderr, "Error: Failed to init sessions\n");
            goto CLEANUP;
        }
    }
    LOG(INFO, "Total PPS of all streams: %.2f\n", g_ctx->total_pps);

    if(!bbl_ancp_sessions_validate()) {
        fprintf(stderr, "Error: Failed to validate ANCP sessions\n");
        goto CLEANUP;
    }

    if(!bbl_stream_index_init()) {
        fprintf(stderr, "Error: Failed to init stream index\n");
        goto CLEANUP;
    }

    /* Setup control job. */
    timer_add_periodic(&g_ctx->timer_root, &g_ctx->control_timer, "Control Timer", 
                       0, ctrl_job_period_ns, g_ctx, &bbl_ctrl_job);

    /* Start smear job. Use a crazy nsec bucket '12345678',
     * such that we do not accidentally smear ourselves. */
    timer_add_periodic(&g_ctx->timer_root, &g_ctx->smear_timer, "Timer Smearing", 
                       45, 12345678, g_ctx, &bbl_smear_job);


    /* Prevent traffic from autostart. */
    global_traffic_enable(g_ctx->config.traffic_autostart);
    if(g_ctx->config.multicast_traffic_autostart == false) {
        g_ctx->multicast_endpoint = ENDPOINT_ENABLED;
    }

    /* Smear all stream buckets. */
    io_stream_smear_all();

    if(bbl_startup_aborted()) {
        exit_status = BBL_EXIT_STARTUP_ABORTED;
        goto CLEANUP;
    }

    /* Start threads. */
    bbl_task(BBL_STATUS_STARTING, "start-threads");
    if(!io_thread_start_all()) {
        goto CLEANUP;
    }
    io_diag_start();
    if(startup_lock >= 0) {
        close(startup_lock);
        startup_lock = -1;
    }

    /* Smear all buckets. */
    timer_smear_all_buckets(&g_ctx->timer_root);

    /* Start curses. */
    if(interactive) {
        bbl_interactive_init();
        bbl_interactive_start();
    }

    /* Start event loop ... */
    clock_gettime(CLOCK_MONOTONIC, &g_ctx->timestamp_start);
    bbl_task(BBL_STATUS_RUNNING, "running");
    while(g_teardown_request_count < BBL_TEARDOWN_REQUSTS_MAX) {
        if(g_teardown) {
            /* Signal AdminDown to all BFD peers first. */
            bfd_teardown();
            /* If teardown has requested, wait for all L2TP 
             * tunnels and routing sessions to be terminated. */
            if(g_ctx->l2tp_tunnels == 0 && g_ctx->routing_sessions == 0) {
                if(g_ctx->sessions) {
                    /* With sessions, wait for all sessions
                     * to be terminated. */
                    if(g_ctx->sessions_terminated >= g_ctx->sessions &&
                       bbl_ancp_teardown_complete() &&
                       !bbl_tcp_deferred_free_pending()) {
                        break;
                    }
                } else {
                    /* Without sessions, we can stop immediately
                     * after protocol shutdown and deferred TCP closes. */
                    if(bbl_ancp_teardown_complete() &&
                       !bbl_tcp_deferred_free_pending()) {
                        break;
                    }
                }
            }
        }
        /* Continue with event loop ... */
        timer_walk(&g_ctx->timer_root);
    }
    clock_gettime(CLOCK_MONOTONIC, &g_ctx->timestamp_stop);

    /* Stop threads. */
    teardown_log_signal();
    bbl_task(BBL_STATUS_STOPPING, "stop-threads");
    io_thread_stop_all();

    /* Stop curses. Do this before the final reports. */
    if(g_interactive) {
        endwin();
        g_interactive = false;
    }

    /* Generate reports. */
    bbl_task(BBL_STATUS_STOPPING, "reports");
    bbl_stream_final();
    bbl_stats_generate(&stats);
    bbl_stats_stdout(&stats);
    bbl_stats_json(&stats);
    exit_status = 0;

    /* Cleanup resources. */
CLEANUP:
    bbl_task(BBL_STATUS_STOPPING, "cleanup");
    if(startup_lock >= 0) {
        close(startup_lock);
    }
    io_diag_stop();
    io_irq_restore();
#ifdef BNGBLASTER_AF_XDP
    if(!io_af_xdp_cleanup()) {
        exit_status = 1;
    }
#endif
#ifdef BNGBLASTER_DPDK
    io_dpdk_cleanup();
#endif
    bbl_interface_unlock_all();
    io_thread_unlock_cpus();
    if(g_ctx->ctrl_socket_path) {
        bbl_ctrl_socket_close();
    }
    log_close();
    bbl_ctx_del();
    return exit_status;
}
