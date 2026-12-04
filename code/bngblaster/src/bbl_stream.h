/*
 * BNG Blaster (BBL) - Traffic Streams
 *
 * Christian Giese, Match 2021
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef __BBL_STREAM_H__
#define __BBL_STREAM_H__

typedef enum {
    STREAM_STATE_ANY         = 0,
    STREAM_STATE_VERIFIED    = 1,
    STREAM_STATE_BIVERIFIED  = 2,
    STREAM_STATE_PENDING     = 3,
} stream_state_t;

typedef struct bbl_stream_config_
{
    char *name;
    uint16_t stream_group_id;

    uint8_t type;
    uint8_t direction;

    bool autostart;
    bool session_traffic;

    double pps;
    double pps_upstream;

    uint64_t max_packets;
    uint32_t start_delay;
    uint32_t setup_interval;

    uint16_t count;
    uint16_t src_port;
    uint16_t src_port_min;
    uint16_t src_port_step;
    uint16_t src_port_max;

    uint16_t dst_port;
    uint16_t dst_port_min;
    uint16_t dst_port_step;
    uint16_t dst_port_max;

    uint16_t length;
    uint8_t  priority; /* IPv4 TOS or IPv6 TC */
    uint8_t  vlan_priority;
    uint8_t  vlan_inner_priority;
    uint8_t  ttl;

    uint32_t ipv4_ldp_lookup_address;
    bool bgp_evpn; /* resolve VPN label from EVPN route */
    bool bgp_evpn_elan; /* EVPN E-LAN, MAC/IP route of destination MAC or IMET route */
    bgp_evpn_key_s bgp_evpn_key;
    bool bgp_l2vpn; /* resolve PW label from BGP L2VPN label block (RFC 6624) */
    uint8_t  bgp_l2vpn_rd[BGP_RD_LEN]; /* route distinguisher of the remote CE */
    uint16_t bgp_l2vpn_ce_id; /* remote CE ID */
    uint16_t bgp_l2vpn_local_ce_id;
    uint16_t vpws_vlan; /* customer VLAN within EVPN VPWS, E-LAN or L2VPN service */
    uint16_t vpws_inner_vlan;
    uint8_t  vpws_vlan_priority;
    uint8_t  vpws_inner_vlan_priority;
    bool     vpws_qinq;
    bool     vpws_arp; /* reply to ARP, ND and ICMP echo within EVPN VPWS or E-LAN service */
    bool     rx_control_word; /* expect PW control word (Ethernet over MPLS) */
    bool     tx_control_word; /* send PW control word (EVPN VPWS and E-LAN) */
    uint32_t ipv4_access_src_address; /* overwrite default IPv4 access address */
    ipv6addr_t ipv6_access_src_address; /* overwrite default IPv6 access address */
    uint32_t ipv4_network_address; /* overwrite default IPv4 network address */
    ipv6addr_t ipv6_ldp_lookup_address;
    ipv6addr_t ipv6_network_address; /* overwrite default IPv6 network address */
    uint32_t ipv4_destination_address; /* overwrite IPv4 destination address */
    ipv6addr_t ipv6_destination_address; /* overwrite IPv6 destination address */
    uint8_t destination_mac[ETH_ADDR_LEN]; /* overwrite destination MAC address */
    bool destination_mac_overwrite;
    char *network_interface;
    char *a10nsp_interface;

    bool     ipv4_df;
    bool     tx_mpls1;
    uint32_t tx_mpls1_label;
    uint8_t  tx_mpls1_exp;
    uint8_t  tx_mpls1_ttl;

    bool     tx_mpls2;
    uint32_t tx_mpls2_label;
    uint8_t  tx_mpls2_exp;
    uint8_t  tx_mpls2_ttl;
    
    bool     rx_mpls1;
    uint32_t rx_mpls1_label;
    
    bool     rx_mpls2;
    uint32_t rx_mpls2_label;

    bool     rx_vxlan; /* expected VXLAN VNI (rx-vni) */
    uint32_t rx_vxlan_vni;
    uint32_t vxlan_source; /* outer IPv4 source of EVPN VXLAN streams (VTEP) */

    bool     nat;
    bool     raw_tcp; /* Pseudo TCP Streams*/

    bbl_stream_config_s *next; /* Next stream config */
} bbl_stream_config_s;

#define BBL_STREAM_GROUP_MAX 256

/* Number of streams prefetched ahead of the current stream. */
#define STREAM_TX_PREFETCH_DISTANCE 8

/* Stream rate limits keeping the TX interval (1/pps) within
 * the nanosecond resolution and range of the timers. */
#define BBL_STREAM_PPS_MIN 0.0001
#define BBL_STREAM_PPS_MAX 1000000000.0

typedef struct bbl_stream_group_
{
    double pps;
    uint32_t count;
    bbl_stream_s *head;
    struct timer_ *timer;
    bbl_stream_group_s *next;
} bbl_stream_group_s;

typedef struct bbl_stream_args_
{
    const char *name;
    const char *interface;
    
    bbl_stream_s *stream;
    bbl_session_s *session;

    json_t *flows;
    uint32_t flow_id;
    uint32_t flow_id_min;
    uint32_t flow_id_max;
    
    stream_state_t state;

    int flows_array_len;
    int session_group_id;
    uint8_t direction;
} bbl_stream_args_s;

#define STREAM_FLAG_UPSTREAM        (1 << 0)
#define STREAM_FLAG_DOWNSTREAM      (1 << 1)
#define STREAM_FLAG_NAT             (1 << 2)
#define STREAM_FLAG_DELAY           (1 << 3)
#define STREAM_FLAG_RATE            (1 << 4)
#define STREAM_FLAG_IPV4            (1 << 5)
#define STREAM_FLAG_UDP             (1 << 6)
#define STREAM_FLAG_TCP             (1 << 7)
#define STREAM_FLAG_THREADED        (1 << 8)
#define STREAM_FLAG_LAG             (1 << 9)
#define STREAM_FLAG_SESSION_TRAFFIC (1 << 10)
#define STREAM_FLAG_LDP             (1 << 11)
#define STREAM_FLAG_ACCESS          (1 << 12)
#define STREAM_FLAG_NETWORK         (1 << 13)
#define STREAM_FLAG_A10NSP          (1 << 14)
#define STREAM_FLAG_EVPN            (1 << 15) /* label resolved from BGP EVPN or L2VPN routes */

/* STREAM_FLAG_SESSION_TRAFFIC is set in rx_flags once session traffic
 * received on an access interface is verified (see rx_session_id). */

/* Flags used in rx_flags only (values shared with TX only flags). */
#define STREAM_FLAG_RX_NAT          (1 << 0) /* upstream NAT stream (RX copy) */
#define STREAM_FLAG_RX_RESET        (1 << 1) /* reset requested by the main thread */
#define STREAM_FLAG_RX_SESSION      (1 << 2) /* RAW or session to session stream received by session rx_session_id */

/* RX interface type flags (rx_flags), exactly one is set if
 * the RX interface union below is valid. The type never changes
 * once set, only the interface. */
#define STREAM_FLAG_RX_INTERFACE    (STREAM_FLAG_ACCESS|STREAM_FLAG_NETWORK|STREAM_FLAG_A10NSP)

/**
 * In the architecture of BNG Blaster, every traffic stream 
 * corresponds to one or two flows, namely upstream and downstream. 
 * Each flow is encapsulated within a bbl_stream_s structure and is 
 * assigned a unique 32-bit flow identifier. The structure is organized 
 * into three distinct sections, each starting on a new cache line.
 * The first section is dedicated to writes
 * by the TX thread, the second section by the RX thread, and the 
 * final section by the main thread. This design was used to allow 
 * lock-free but thread-safe access across different threads.
 */
typedef struct bbl_stream_
{
    /* TX Thread */
    uint64_t expired;
    uint64_t tx_packets;
    uint64_t max_packets;
    io_handle_s *io;
    bbl_stream_s *io_next; /* Next stream of same IO bucket */
    bbl_session_s *session;
    endpoint_state_t *endpoint;
    uint32_t session_version;
    uint32_t network_version;
    uint16_t tx_flags;
    volatile bool reset;
    volatile bool enabled;

    /* 1. cache line */

    bool setup;
    uint16_t tx_len; /* TX length */
    uint16_t tx_bbl_hdr_len; /* TX BBL HDR length */
    uint8_t *tx_buf; /* TX buffer */
    uint64_t tx_first_seq;

    uint64_t flow_seq;
    bbl_stream_s *io_skip; /* Prefetch hint, stream STREAM_TX_PREFETCH_DISTANCE ahead in IO bucket */
    union {
        bbl_access_interface_s *tx_access_interface;
        bbl_network_interface_s *tx_network_interface;
        bbl_a10nsp_interface_s *tx_a10nsp_interface;
    };
    time_t tx_first_epoch;

    /* 2. cache line (not used per packet) */

    bbl_interface_s *tx_interface; /* TX link */
    struct timespec wait_start;

    /* RX Thread */
    uint64_t rx_packets __attribute__((__aligned__(CACHE_LINE_SIZE)));
    uint64_t rx_last_seq;
    uint64_t rx_min_delay_us;
    uint64_t rx_max_delay_us;
    time_t   rx_last_epoch;
    union { /* Discriminated by rx_flags & STREAM_FLAG_RX_INTERFACE */
        void *rx_interface;
        bbl_access_interface_s *rx_access_interface;
        bbl_network_interface_s *rx_network_interface;
        bbl_a10nsp_interface_s *rx_a10nsp_interface;
    };

    /* Expected session of verified session traffic received on access
     * interfaces (STREAM_FLAG_SESSION_TRAFFIC set in rx_flags), RX copy
     * to avoid reading TX cache lines and the session per packet, or
     * receiving session of RAW and session to session streams
     * (STREAM_FLAG_RX_SESSION). */
    uint32_t rx_session_id;
    uint16_t rx_session_outer_vlan;
    uint16_t rx_session_inner_vlan;
    uint8_t  rx_session_mac[ETH_ADDR_LEN];
    uint16_t rx_flags;

    /* All variables used in RX hot path are defined until
     * here and fit into a single cache line. */

    uint64_t rx_loss; /* Written per gap only */
    uint64_t rx_first_seq;
    uint32_t rx_wrong_order;
    uint32_t rx_wrong_session;
    uint16_t rx_len;
    uint16_t rx_fragment_offset; /* Max fragmentation offset received */
    uint8_t  rx_fragments;
    uint8_t  rx_interface_changes;
    uint8_t  rx_session_changes;
    uint16_t rx_source_port;
    uint32_t rx_source_ip;
    time_t   rx_first_epoch;
    time_t   rx_interface_changed_epoch;
    time_t   rx_session_changed_epoch;

    uint8_t  rx_ttl; /* IPv4 or IPv6 TTL */
    uint8_t  rx_priority; /* IPv4 TOS or IPv6 TC */
    uint8_t  rx_outer_vlan_pbit;
    uint8_t  rx_inner_vlan_pbit;

    bool     rx_mpls1;
    bool     rx_mpls2;
    uint8_t  rx_mpls1_exp;
    uint8_t  rx_mpls1_ttl;
    uint8_t  rx_mpls2_exp;
    uint8_t  rx_mpls2_ttl;

    uint32_t rx_mpls1_label;
    uint32_t rx_mpls2_label;

    bool     rx_vxlan;
    uint32_t rx_vxlan_vni;

    /* RX packets and loss at the time the RX thread
     * has seen the reset (STREAM_FLAG_RX_RESET). */
    uint64_t rx_reset_packets;
    uint64_t rx_reset_loss;

    /* Main Thread */
    char _pad1 __attribute__((__aligned__(CACHE_LINE_SIZE))); /* empty cache line */

    uint32_t flow_id; /* KEY */
    uint8_t type;
    uint8_t sub_type;
    uint8_t direction;
    uint8_t tcp_flags;

    uint64_t last_sync_packets_tx;
    uint64_t last_sync_packets_rx;
    uint64_t last_sync_loss;
    uint32_t last_sync_wrong_session;

    uint32_t ldp_entry_version;
    uint32_t ldp_lookup_version; /* db_version of the LDP instance */
    uint32_t evpn_entry_version; /* version of the EVPN or L2VPN entry */
    uint32_t evpn_lookup_version;

    uint64_t reset_packets_tx;
    uint64_t reset_packets_rx;
    uint64_t reset_loss;

    bbl_rate_s *rate_packets_tx;
    bbl_rate_s *rate_packets_rx;

    volatile bool update_pps;
    volatile bool verified;
    bool rx_reset_pending; /* STREAM_FLAG_RX_RESET not yet seen by the RX thread */
    bool tx_reset_pending; /* reset not yet seen by the TX thread */
    double pps;


    uint32_t ipv4_src;
    uint32_t ipv4_dst;

    uint16_t src_port;
    uint16_t dst_port;

    uint8_t *ipv6_src;
    uint8_t *ipv6_dst;

    bbl_stream_config_s *config;

    bbl_stream_s *next; /* Next stream (global) */
    bbl_stream_s *group_next; /* Next stream of same group */
    bbl_stream_s *lag_next; /* Next stream of same LAG group */
    bbl_stream_s *session_next; /* Next stream of same session */
    bbl_stream_s *reverse; /* Reverse stream direction */
    bbl_stream_group_s *group;

    ldp_db_entry_s *ldp_entry;
    bgp_evpn_entry_s *evpn_entry;
    bgp_l2vpn_entry_s *l2vpn_entry;

    /* EVPN VPWS customer MAC learned from ARP, ND or ICMP echo requests
     * (vpws-arp), used if destination-mac is not configured. The version
     * is updated by the main thread and applied by the TX thread. */
    bbl_stream_s *vpws_next; /* Next stream of same VPWS service */
    uint8_t vpws_mac[ETH_ADDR_LEN];
    uint32_t vpws_mac_version;
    uint32_t vpws_mac_tx_version;
} bbl_stream_s;

bbl_stream_s *
bbl_stream_index_get(uint32_t flow_id);

bool
bbl_stream_index_init();

bool
bbl_stream_session_init(bbl_session_s *session);

bool
bbl_stream_init();

void
bbl_stream_final();

void
bbl_stream_io_stop(io_handle_s *io);

bbl_stream_s *
bbl_stream_io_send_iter(io_handle_s *io, uint64_t now);

bbl_stream_s *
bbl_stream_rx(bbl_ethernet_header_s *eth, uint8_t *mac);

bool
bbl_stream_vpws_send(bbl_stream_s *stream, bbl_ethernet_header_s *inner);

bool
bbl_stream_rx_reset_pending(bbl_stream_s *stream);

void
bbl_stream_reset(bbl_stream_s *stream);

json_t *
bbl_stream_json(bbl_stream_s *stream, bool debug);

int
bbl_stream_ctrl_stats(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)));

int
bbl_stream_ctrl_info(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments);

int
bbl_stream_ctrl_summary(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)));

int
bbl_stream_ctrl_session(int fd, uint32_t session_id, json_t *arguments __attribute__((unused)));

int
bbl_stream_ctrl_traffic_start(int fd, uint32_t session_id, json_t *arguments __attribute__((unused)));

int
bbl_stream_ctrl_traffic_stop(int fd, uint32_t session_id, json_t *arguments __attribute__((unused)));

int
bbl_stream_ctrl_reset(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)));

int
bbl_stream_ctrl_pending(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)));

int
bbl_stream_ctrl_start(int fd, uint32_t session_id, json_t *arguments);

int
bbl_stream_ctrl_stop(int fd, uint32_t session_id, json_t *arguments);

int
bbl_stream_ctrl_stop_verified(int fd, uint32_t session_id, json_t *arguments);

int
bbl_stream_ctrl_update(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments);

/**
 * Set RX interface and type (RX thread).
 *
 * The RX interface type is fixed with the first received packet,
 * only the interface can change to another one of the same type.
 * A change of the type is unexpected and ignored.
 *
 * @param stream stream
 * @param type STREAM_FLAG_ACCESS, STREAM_FLAG_NETWORK or STREAM_FLAG_A10NSP
 * @param interface access, network or a10nsp interface
 * @param now timestamp (seconds)
 */
static inline void
bbl_stream_rx_interface_set(bbl_stream_s *stream, uint16_t type, void *interface, time_t now)
{
    uint16_t flags;
    if(likely(stream->rx_interface == interface)) {
        return;
    }
    flags = stream->rx_flags;
    if(!(flags & STREAM_FLAG_RX_INTERFACE)) {
        /* Publish pointer before type (see bbl_stream_rx_interface_get). */
        __atomic_store_n(&stream->rx_interface, interface, __ATOMIC_RELEASE);
        /* Atomic, the main thread sets STREAM_FLAG_RX_RESET. */
        __atomic_fetch_or(&stream->rx_flags, type, __ATOMIC_RELEASE);
    } else if(flags & type) {
        /* RX interface has changed! */
        if(stream->rx_interface_changes < UINT8_MAX) {
            stream->rx_interface_changes++;
        }
        stream->rx_interface_changed_epoch = now;
        __atomic_store_n(&stream->rx_interface, interface, __ATOMIC_RELEASE);
    }
}

/**
 * Get RX interface and type (any thread).
 *
 * @param stream stream
 * @param interface returns RX interface or NULL
 * @return RX interface type flag or 0
 */
static inline uint16_t
bbl_stream_rx_interface_get(bbl_stream_s *stream, void **interface)
{
    uint16_t type = __atomic_load_n(&stream->rx_flags, __ATOMIC_ACQUIRE) & STREAM_FLAG_RX_INTERFACE;
    if(!type) {
        *interface = NULL;
        return 0;
    }
    *interface = __atomic_load_n(&stream->rx_interface, __ATOMIC_ACQUIRE);
    return type;
}

#endif
