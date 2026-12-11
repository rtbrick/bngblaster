/*
 * BNG Blaster (BBL) - Configuration
 *
 * Christian Giese, October 2020
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef __BBL_CONFIG_H__
#define __BBL_CONFIG_H__

typedef struct bbl_secondary_ip_
{
    uint32_t ip;
    void *next;
} bbl_secondary_ip_s;

typedef struct bbl_secondary_ip6_
{
    ipv6addr_t ip;
    void *next;
} bbl_secondary_ip6_s;

/* Access interface iterator for the variables {i1} and {i2}. */
typedef struct bbl_access_iterator_
{
    uint32_t value;  /* current value */
    uint32_t start;
    uint32_t step;
    uint32_t max;    /* wrap to start if the next value exceeds max */
    uint32_t repeat; /* sessions per value */
    uint32_t count;  /* sessions with the current value */
} bbl_access_iterator_s;

typedef struct bbl_cfm_config_
{
    bool     cc;
    bool     seq;
    uint8_t  level;
    uint16_t ma_id;
    char    *md_name;
    uint8_t  md_name_format;
    char    *ma_name;
    uint8_t  ma_name_format;
    uint8_t  vlan_priority;
    uint8_t  interval;
    time_t   interval_sec;
    long     interval_nsec;
} bbl_cfm_config_s;

typedef struct bbl_access_config_
{
    bool exhausted;
    uint32_t sessions; /* per access config session counter */
    uint32_t sessions_max; /* per access config session limit */

    uint8_t lag_id;
    char *interface;
    char *network_interface;
    char *a10nsp_interface;

    access_type_t access_type; /* pppoe, ipoe or pppol2tp */
    vlan_mode_t vlan_mode; /* 1:1 (default) or N:1 */

    uint16_t l2tp_client_group_id;
    uint16_t stream_group_id;
    uint16_t session_group_id;
    uint16_t http_client_group_id;
    uint16_t icmp_client_group_id;
    uint16_t arp_client_group_id;

    uint16_t access_outer_vlan;
    uint16_t access_outer_vlan_min;
    uint16_t access_outer_vlan_max;
    uint16_t access_outer_vlan_step;
    uint16_t access_inner_vlan;
    uint16_t access_inner_vlan_min;
    uint16_t access_inner_vlan_max;
    uint16_t access_inner_vlan_step;
    uint16_t access_third_vlan;

    bool monkey; /* enable monkey testing */
    bool qinq; /* use ethertype 0x88a8 */
    bool tcp;
    bool tun;

    /* Static */
    uint32_t static_ip;
    uint32_t static_ip_iter;
    uint32_t static_gateway;
    uint32_t static_gateway_iter;

    ipv6addr_t static_ip6;
    ipv6addr_t static_ip6_ll;
    ipv6addr_t static_gateway6;

    /* Authentication */
    const char *username;
    const char *password;
    uint16_t authentication_protocol;

    /* Access Line */
    char *agent_remote_id;
    char *agent_circuit_id;
    char *access_aggregation_circuit_id;
    uint32_t rate_up;
    uint32_t rate_down;
    uint32_t dsl_type;

    uint16_t access_line_profile_id;
    uint16_t ancp_session_id;
    uint16_t ancp_line_profile_id;
    struct bbl_ancp_config_ *ancp_config;
    bbl_access_line_profile_s *ancp_line_profile;

    /* Protocols */
    bool ipv4_enable;
    bool ipcp_enable;
    bool dhcp_enable;
    char *dhcp_vendor_class_id;

    bool ipv6_enable;
    bool ip6cp_enable;
    bool dhcpv6_enable;
    bool dhcpv6_ldra;
    bool dhcpv6_ia_na;

    bool sessions_autostart;
    bool session_traffic_autostart;

    bool igmp_autostart;
    uint8_t igmp_version;

    /* CFM */
    bbl_cfm_config_s *cfm;

    /* Iterators {i1} and {i2} */
    bbl_access_iterator_s i1;
    bbl_access_iterator_s i2;

    uint16_t ppp_mru;

    void *next; /* pointer to next access config element */
    bbl_access_interface_s *access_interface;
} bbl_access_config_s;

typedef struct bbl_network_config_
{
    char *interface;

    uint8_t mac[ETH_ADDR_LEN];
    uint8_t gateway_mac[ETH_ADDR_LEN];
    bool gateway_resolve_wait;
    bool qinq; /* use ethertype 0x88a8 */
    uint16_t vlan;
    uint16_t inner_vlan;
    uint16_t mtu;
    
    ipv4_prefix ip;
    ipv4addr_t gateway;

    bool ipv6_ra;
    ipv6_prefix ip6;
    ipv6addr_t gateway6;

    bbl_secondary_ip_s *secondary_ip_addresses;
    bbl_secondary_ip6_s *secondary_ip6_addresses;

    bool gratuitous_arp;
    bool unsolicited_na;
    uint16_t announce_interval;

    uint16_t isis_instance_id;
    uint8_t  isis_level;
    bool     isis_p2p;
    uint32_t isis_l1_metric;
    uint32_t isis_l2_metric;
    uint8_t  isis_l1_priority;
    uint8_t  isis_l2_priority;
    uint16_t isis_adjacency_sid;
    isis_link_attr_s isis_link_attr;

    uint16_t ospfv2_instance_id;
    uint32_t ospfv2_metric;
    uint8_t  ospfv2_type;

    uint16_t ospfv3_instance_id;
    uint32_t ospfv3_metric;
    uint8_t  ospfv3_type;

    uint16_t ldp_instance_id;

    /* BFD profiles of protocols (0 for no BFD) */
    uint16_t isis_bfd_profile_id;
    uint16_t ospfv2_bfd_profile_id;
    uint16_t ospfv3_bfd_profile_id;
    uint16_t ldp_bfd_profile_id;

    /* A10NSP switch emulation */
    bool a10nsp;
    uint32_t a10nsp_tx_label;

    /* CFM */
    bbl_cfm_config_s *cfm;

    void *next; /* pointer to next network config element */
    bbl_network_interface_s *network_interface;
} bbl_network_config_s;

typedef enum {
    ANCP_PORT_UP_TRIGGER_ADJACENCY = 0,
    ANCP_PORT_UP_TRIGGER_ESTABLISHED,
    ANCP_PORT_UP_TRIGGER_ALL_ESTABLISHED,
    ANCP_PORT_UP_TRIGGER_COUNT,
    ANCP_PORT_UP_TRIGGER_DELAY,
} ancp_port_up_trigger_t;

typedef enum {
    ANCP_PORT_ADMIN_AUTO = 0,
    ANCP_PORT_ADMIN_UP,
    ANCP_PORT_ADMIN_DOWN,
} ancp_port_admin_t;

typedef struct bbl_ancp_connection_ bbl_ancp_connection_s;

typedef struct bbl_ancp_config_
{
    uint16_t ancp_session_id;
    ancp_port_up_trigger_t port_up_trigger;
    uint32_t port_up_count;
    uint32_t port_up_delay;
    char *network_interface;
    ipv4addr_t peer_address;
    ipv4addr_t source_address;
    uint16_t port;
    struct bbl_network_interface_ *interface;
    bbl_ancp_connection_s *connection;
    void *next;
} bbl_ancp_config_s;

typedef struct bbl_a10nsp_config_
{
    char *interface;

    uint8_t mac[ETH_ADDR_LEN];
    bool qinq;
    bool session_lookup_ari;

    void *next; /* pointer to next a10nsp config element */
    bbl_a10nsp_interface_s *a10nsp_interface;
} bbl_a10nsp_config_s;

/* AF_XDP socket mode, see io_af_xdp_queue_create() */
typedef enum {
    AF_XDP_MODE_AUTO = 0,   /* native zero-copy if supported, otherwise copy or generic */
    AF_XDP_MODE_ZERO_COPY,  /* native zero-copy only */
    AF_XDP_MODE_COPY,       /* native or generic copy mode */
    AF_XDP_MODE_GENERIC,    /* generic (SKB) copy mode */
    AF_XDP_MODE_COPY_RX,    /* native, RX queues in copy mode, TX queues like auto */
} af_xdp_mode_t;

typedef struct bbl_link_config_
{
    char *interface;
    char *description;
    uint8_t mac[ETH_ADDR_LEN];

    io_mode_t io_mode;

    uint16_t io_slots_tx;
    uint16_t io_slots_rx;
    bool io_slots_rx_set; /* io-slots-rx configured explicitly */
    af_xdp_mode_t af_xdp_mode;
    uint16_t io_burst;

    bool qdisc_bypass;

    uint64_t tx_interval; /* TX interval in nsec */
    uint64_t rx_interval; /* RX interval in nsec */

    uint8_t tx_threads;
    uint8_t rx_threads;
    bool tx_auto_cpuset;
    bool rx_auto_cpuset;
    irq_affinity_t irq_auto_affinity;

    uint16_t *tx_cpuset;
    uint16_t  tx_cpuset_count;
    uint16_t  tx_cpuset_cur;
    uint16_t *rx_cpuset;
    uint16_t  rx_cpuset_count;
    uint16_t  rx_cpuset_cur;

    char *lag_interface;
    uint16_t lacp_priority;

    char *loopback_peer;

    void *next; /* pointer to next link config element */
    bbl_interface_s *link;
} bbl_link_config_s;

typedef struct bbl_lag_config_
{
    uint8_t id;
    char *interface;
    bool lacp_enable;
    bool lacp_timeout_short;
    bool lacp_passive;
    uint8_t lacp_min_active_links;
    uint8_t lacp_max_active_links;
    uint16_t lacp_system_priority;
    uint8_t lacp_system_id[ETH_ADDR_LEN];
    uint8_t mac[ETH_ADDR_LEN];
    bool monkey;
    void *next; /* pointer to next lag config element */
} bbl_lag_config_s;

bool
bbl_config_load_json(const char *filename);

bool
bbl_config_streams_load_json(const char *filename);

void
bbl_config_init_defaults();

#endif
