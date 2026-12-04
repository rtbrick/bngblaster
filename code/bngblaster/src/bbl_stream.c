/*
 * BNG Blaster (BBL) - Streams
 *
 * Christian Giese, March 2021
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "bbl.h"
#include "bbl_session.h"
#include "bbl_stream.h"
#include "bbl_stats.h"

extern volatile bool g_teardown;
extern bool g_init_phase;
extern bool g_traffic;

const char g_multicast_traffic[] = "multicast";
const char g_session_traffic_ipv4[] = "session-ipv4";
const char g_session_traffic_ipv6[] = "session-ipv6";
const char g_session_traffic_ipv6pd[] = "session-ipv6pd";
endpoint_state_t g_endpoint = ENDPOINT_ACTIVE;

/**
 * bbl_stream_fast_index_get
 *
 * @param flow_id flow-id
 * @return stream or NULL if stream not found
 */
bbl_stream_s *
bbl_stream_index_get(uint32_t flow_id)
{
    if(g_ctx->stream_index && flow_id <= g_ctx->streams && flow_id > 0) {
        return g_ctx->stream_index[flow_id-1];
    }
    return NULL;
}

/**
 * bbl_stream_index_init
 */
bool
bbl_stream_index_init()
{
    uint32_t flow_id;
    bbl_stream_s *stream = g_ctx->stream_head;

    g_ctx->stream_index = calloc(g_ctx->streams, sizeof(bbl_stream_s*));
    
    while(stream) {
        flow_id = stream->flow_id;
        if(flow_id > g_ctx->streams || flow_id < 1) {
            return false;
        }
        g_ctx->stream_index[flow_id-1] = stream;
        stream = stream->next;
    }
    return true;
}

static void
bbl_stream_delay(bbl_stream_s *stream, struct timespec *rx_timestamp, struct timespec *bbl_timestamp)
{
    struct timespec delay;
    uint64_t delay_us;
    timespec_sub(&delay, rx_timestamp, bbl_timestamp);
    
    delay_us = (delay.tv_sec * 1000000) + (delay.tv_nsec / 1000);
    if(delay_us == 0) delay_us = 1;

    if(delay_us > stream->rx_max_delay_us) {
        stream->rx_max_delay_us = delay_us;
    }
    if(stream->rx_min_delay_us) {
        if(delay_us < stream->rx_min_delay_us) {
            stream->rx_min_delay_us = delay_us;
        }
    } else {
        stream->rx_min_delay_us = delay_us;
    }
}

static bool
bbl_stream_build_access_pppoe_packet(bbl_stream_s *stream)
{
    bbl_session_s *session = stream->session;
    bbl_stream_config_s *config = stream->config;

    uint16_t buf_len = 0;
    uint16_t tx_len = 0;

    bbl_ethernet_header_s eth = {0};
    bbl_pppoe_session_s pppoe = {0};
    bbl_ipv4_s ipv4 = {0};
    bbl_ipv6_s ipv6 = {0};
    bbl_udp_s udp = {0};
    bbl_bbl_s bbl = {0};

    /* *
     * The corresponding network interfaces will be selected
     * in the following order:
     * - "network-interface" from stream section
     * - "network-interface" from access interface section
     * - first network interface from network section (default)
     *
     * The network interface is only required for the default destination
     * address, streams with destination address can be sent without (e.g.
     * session to session traffic).
     */
    bbl_network_interface_s *network_interface;
    if(config->network_interface) {
        network_interface = bbl_network_interface_get(config->network_interface);
        if(!network_interface) {
            return false;
        }
    } else {
        network_interface = session->network_interface;
    }

    eth.dst = session->server_mac;
    eth.src = session->client_mac;
    eth.qinq = session->access_config->qinq;
    eth.vlan_outer = session->vlan_key.outer_vlan_id;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner = session->vlan_key.inner_vlan_id;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    eth.vlan_three = session->access_third_vlan;
    eth.type = ETH_TYPE_PPPOE_SESSION;
    eth.next = &pppoe;
    pppoe.session_id = session->pppoe_session_id;
    udp.src = stream->src_port;
    udp.dst = stream->dst_port;
    udp.protocol = UDP_PROTOCOL_BBL;
    udp.next = &bbl;
    bbl.type = stream->type;
    bbl.sub_type = stream->sub_type;
    bbl.session_id = session->session_id;
    bbl.ifindex = session->vlan_key.ifindex;
    bbl.outer_vlan_id = session->vlan_key.outer_vlan_id;
    bbl.inner_vlan_id = session->vlan_key.inner_vlan_id;
    bbl.flow_id = stream->flow_id;
    bbl.tos = config->priority;
    bbl.direction = BBL_DIRECTION_UP;
    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4:
            pppoe.protocol = PROTOCOL_IPV4;
            pppoe.next = &ipv4;
            /* Source address */
            if(stream->config->ipv4_access_src_address) {
                ipv4.src = stream->config->ipv4_access_src_address;
            } else {
                ipv4.src = session->ip_address;
            }
            /* Destination address */
            if(stream->config->ipv4_destination_address) {
                ipv4.dst = stream->config->ipv4_destination_address;
            } else {
                if(session->l2tp_session) {
                    ipv4.dst = MOCK_IP_LOCAL;
                } else if(stream->config->ipv4_network_address) {
                    ipv4.dst = stream->config->ipv4_network_address;
                } else if(network_interface) {
                    ipv4.dst = network_interface->ip.address;
                } else {
                    return false;
                }
            }
            if(config->ipv4_df) {
                ipv4.offset = IPV4_DF;
            }
            ipv4.ttl = config->ttl;
            ipv4.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv4.protocol = PROTOCOL_IPV4_TCP;
            } else {
                ipv4.protocol = PROTOCOL_IPV4_UDP;
            }
            ipv4.next = &udp;
            if(config->length > 76) {
                bbl.padding = config->length - 76;
            }
            break;
        case BBL_SUB_TYPE_IPV6:
        case BBL_SUB_TYPE_IPV6PD:
            pppoe.protocol = PROTOCOL_IPV6;
            pppoe.next = &ipv6;
            /* Source address */
            if(*(uint64_t*)stream->config->ipv6_access_src_address) {
                ipv6.src = stream->config->ipv6_access_src_address;
            } else {
                if(stream->sub_type == BBL_SUB_TYPE_IPV6) {
                    ipv6.src = session->ipv6_address;
                } else {
                    ipv6.src = session->delegated_ipv6_address;
                }
            }
            /* Destination address */
            if(*(uint64_t*)stream->config->ipv6_destination_address) {
                ipv6.dst = stream->config->ipv6_destination_address;
            } else {
                if(*(uint64_t*)stream->config->ipv6_network_address) {
                    ipv6.dst = stream->config->ipv6_network_address;
                } else if(network_interface) {
                    ipv6.dst = network_interface->ip6.address;
                } else {
                    return false;
                }
            }
            ipv6.ttl = config->ttl;
            ipv6.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv6.protocol = IPV6_NEXT_HEADER_TCP;
            } else {
                ipv6.protocol = IPV6_NEXT_HEADER_UDP;
            }
            ipv6.next = &udp;
            if(config->length > 96) {
                bbl.padding = config->length - 96;
            }
            break;
        default:
            return false;
    }

    buf_len = config->length + BBL_MAX_STREAM_OVERHEAD;
    if(buf_len < 256) buf_len = 256;
    stream->tx_buf = malloc(buf_len);
    stream->tx_bbl_hdr_len = bbl.padding+BBL_HEADER_LEN;
    stream->ipv4_src = ipv4.src;
    stream->ipv4_dst = ipv4.dst;
    stream->ipv6_src = ipv6.src;
    stream->ipv6_dst = ipv6.dst;
    if(encode_ethernet(stream->tx_buf, &tx_len, &eth) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

static bool
bbl_stream_encode_a10nsp_mpls(bbl_a10nsp_interface_s *interface,
                              bbl_a10nsp_session_s *a10nsp_session,
                              bbl_stream_s *stream,
                              bbl_ethernet_header_s *eth)
{
    bbl_ethernet_header_s eth_mpls = {0};
    bbl_mpls_s mpls_transport = {0};
    bbl_mpls_s mpls_service = {0};
    uint16_t tx_len = 0;

    eth_mpls.dst = interface->network_interface->gateway6_mac;
    eth_mpls.src = interface->mac;
    eth_mpls.vlan_outer = interface->network_interface->vlan;
    eth_mpls.vlan_outer_priority = stream->config->vlan_priority;
    eth_mpls.vlan_inner = interface->network_interface->inner_vlan;
    eth_mpls.vlan_inner_priority = stream->config->vlan_inner_priority;
    eth_mpls.qinq = interface->network_interface->qinq;
    eth_mpls.type = ETH_TYPE_ETH;
    eth_mpls.next = eth;
    mpls_service.label = a10nsp_session->label;
    mpls_service.ttl = 64;
    if(interface->tx_label) {
        mpls_transport.label = interface->tx_label;
        mpls_transport.ttl = 64;
        mpls_transport.exp = stream->config->tx_mpls1_exp;
        mpls_service.exp = stream->config->tx_mpls2_exp;
        mpls_transport.next = &mpls_service;
        eth_mpls.mpls = &mpls_transport;
    } else {
        mpls_service.exp = stream->config->tx_mpls1_exp;
        eth_mpls.mpls = &mpls_service;
    }
    if(encode_ethernet(stream->tx_buf, &tx_len, &eth_mpls) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

/* A10NSP interface of the stream: TX interface for downstream, the
 * interface of the A10NSP session (where it was learned) for upstream. */
static bbl_a10nsp_interface_s *
bbl_stream_a10nsp_interface(bbl_stream_s *stream, bbl_a10nsp_session_s *a10nsp_session)
{
    if(stream->direction == BBL_DIRECTION_DOWN && (stream->tx_flags & STREAM_FLAG_A10NSP) &&
       stream->tx_a10nsp_interface) {
        return stream->tx_a10nsp_interface;
    }
    if(a10nsp_session->a10nsp_interface) {
        return a10nsp_session->a10nsp_interface;
    }
    return bbl_a10nsp_interface_get(stream->config->a10nsp_interface);
}

static bool
bbl_stream_build_a10nsp_pppoe_packet(bbl_stream_s *stream)
{
    bbl_session_s *session = stream->session;
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_a10nsp_interface_s *a10nsp_interface;
    bbl_stream_config_s *config = stream->config;

    uint16_t buf_len = 0;
    uint16_t tx_len = 0;

    bbl_ethernet_header_s eth = {0};
    bbl_pppoe_session_s pppoe = {0};
    bbl_ipv4_s ipv4 = {0};
    bbl_ipv6_s ipv6 = {0};
    bbl_udp_s udp = {0};
    bbl_bbl_s bbl = {0};

    if(!a10nsp_session) {
        return false;
    }
    /* Downstream is sent on the interface selected for the stream
     * (stream, access or default config, or dynamic A10NSP move). */
    a10nsp_interface = bbl_stream_a10nsp_interface(stream, a10nsp_session);
    if(!a10nsp_interface) {
        return false;
    }

    if(stream->direction == BBL_DIRECTION_UP) {
        bbl.direction = BBL_DIRECTION_UP;
        eth.dst = session->server_mac;
        eth.src = session->client_mac;
        eth.qinq = session->access_config->qinq;
        eth.vlan_outer = session->vlan_key.outer_vlan_id;
        eth.vlan_inner = session->vlan_key.inner_vlan_id;
        pppoe.session_id = session->pppoe_session_id;
    } else {
        /* The A10NSP PPPoE leg may differ from the access leg
         * (e.g. LAC translating L2TP to PPPoE). */
        bbl.direction = BBL_DIRECTION_DOWN;
        eth.dst = a10nsp_session->peer_mac;
        eth.src = a10nsp_interface->mac;
        eth.qinq = a10nsp_interface->qinq;
        eth.vlan_outer = a10nsp_session->s_vlan;
        eth.vlan_inner = a10nsp_session->c_vlan;
        if(a10nsp_session->pppoe_session_id) {
            pppoe.session_id = a10nsp_session->pppoe_session_id;
        } else {
            pppoe.session_id = session->pppoe_session_id;
        }
    }
    eth.vlan_three = session->access_third_vlan;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    eth.type = ETH_TYPE_PPPOE_SESSION;
    eth.next = &pppoe;
    udp.protocol = UDP_PROTOCOL_BBL;
    udp.src = stream->src_port;
    udp.dst = stream->dst_port;
    udp.next = &bbl;
    bbl.type = stream->type;
    bbl.sub_type = stream->sub_type;
    bbl.session_id = session->session_id;
    bbl.ifindex = session->vlan_key.ifindex;
    bbl.outer_vlan_id = session->vlan_key.outer_vlan_id;
    bbl.inner_vlan_id = session->vlan_key.inner_vlan_id;
    bbl.flow_id = stream->flow_id;
    bbl.tos = config->priority;
    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4:
            pppoe.protocol = PROTOCOL_IPV4;
            pppoe.next = &ipv4;
            if(stream->direction == BBL_DIRECTION_UP) {
                ipv4.src = session->ip_address;
                ipv4.dst = MOCK_IP_LOCAL;
            } else {
                ipv4.src = MOCK_IP_LOCAL;
                ipv4.dst = session->ip_address;
            }
            if(stream->config->ipv4_destination_address) {
                ipv4.dst = stream->config->ipv4_destination_address;
            }
            if(config->ipv4_df) {
                ipv4.offset = IPV4_DF;
            }
            ipv4.ttl = config->ttl;
            ipv4.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv4.protocol = PROTOCOL_IPV4_TCP;
            } else {
                ipv4.protocol = PROTOCOL_IPV4_UDP;
            }
            ipv4.next = &udp;
            if(config->length > 76) {
                bbl.padding = config->length - 76;
            }
            break;
        case BBL_SUB_TYPE_IPV6:
        case BBL_SUB_TYPE_IPV6PD:
            pppoe.protocol = PROTOCOL_IPV6;
            pppoe.next = &ipv6;
            if(stream->direction == BBL_DIRECTION_UP) {
                ipv6.src = session->link_local_ipv6_address;
                ipv6.dst = (void*)ipv6_link_local_address;
            } else {
                ipv6.src = (void*)ipv6_link_local_address;
                ipv6.dst = session->link_local_ipv6_address;
            }
            /* Destination address */
            if(*(uint64_t*)stream->config->ipv6_destination_address) {
                ipv6.dst = stream->config->ipv6_destination_address;
            }
            ipv6.ttl = config->ttl;
            ipv6.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv6.protocol = IPV6_NEXT_HEADER_TCP;
            } else {
                ipv6.protocol = IPV6_NEXT_HEADER_UDP;
            }
            ipv6.next = &udp;
            if(config->length > 96) {
                bbl.padding = config->length - 96;
            }
            break;
        default:
            return false;
    }

    buf_len = config->length + BBL_MAX_STREAM_OVERHEAD;
    if(buf_len < 256) buf_len = 256;
    stream->tx_buf = malloc(buf_len);
    stream->tx_bbl_hdr_len = bbl.padding+BBL_HEADER_LEN;
    stream->ipv4_src = ipv4.src;
    stream->ipv4_dst = ipv4.dst;
    stream->ipv6_src = ipv6.src;
    stream->ipv6_dst = ipv6.dst;

    if(a10nsp_interface->network_interface && stream->direction == BBL_DIRECTION_DOWN) {
        return bbl_stream_encode_a10nsp_mpls(a10nsp_interface, a10nsp_session, stream, &eth);
    }

    if(encode_ethernet(stream->tx_buf, &tx_len, &eth) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

static bool
bbl_stream_build_a10nsp_ipoe_packet(bbl_stream_s *stream)
{
    bbl_session_s *session = stream->session;
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_a10nsp_interface_s *a10nsp_interface;
    bbl_stream_config_s *config = stream->config;

    uint16_t buf_len = 0;
    uint16_t tx_len = 0;

    bbl_ethernet_header_s eth = {0};
    bbl_ipv4_s ipv4 = {0};
    bbl_ipv6_s ipv6 = {0};
    bbl_udp_s udp = {0};
    bbl_bbl_s bbl = {0};

    if(!a10nsp_session) {
        return false;
    }
    a10nsp_interface = bbl_stream_a10nsp_interface(stream, a10nsp_session);
    if(!a10nsp_interface) {
        return false;
    }

    if(stream->direction == BBL_DIRECTION_UP) {
        bbl.direction = BBL_DIRECTION_UP;
        eth.dst = session->server_mac;
        eth.src = session->client_mac;
        eth.qinq = session->access_config->qinq;
        eth.vlan_outer = session->vlan_key.outer_vlan_id;
        eth.vlan_inner = session->vlan_key.inner_vlan_id;
    } else {
        bbl.direction = BBL_DIRECTION_DOWN;
        eth.dst = session->client_mac;
        eth.src = session->server_mac;
        eth.qinq = a10nsp_interface->qinq;
        eth.vlan_outer = a10nsp_session->s_vlan;
        /* Inner VLAN learned on the A10NSP interface (as for PPPoE). */
        eth.vlan_inner = a10nsp_session->c_vlan;
    }
    eth.vlan_three = session->access_third_vlan;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    udp.protocol = UDP_PROTOCOL_BBL;
    udp.src = stream->src_port;
    udp.dst = stream->dst_port;
    udp.next = &bbl;
    bbl.type = stream->type;
    bbl.sub_type = stream->sub_type;
    bbl.session_id = session->session_id;
    bbl.ifindex = session->vlan_key.ifindex;
    bbl.outer_vlan_id = session->vlan_key.outer_vlan_id;
    bbl.inner_vlan_id = session->vlan_key.inner_vlan_id;
    bbl.flow_id = stream->flow_id;
    bbl.tos = config->priority;
    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4:
            eth.type = ETH_TYPE_IPV4;
            eth.next = &ipv4;
            if(stream->direction == BBL_DIRECTION_UP) {
                ipv4.src = session->ip_address;
                ipv4.dst = MOCK_IP_LOCAL;
            } else {
                ipv4.src = MOCK_IP_LOCAL;
                ipv4.dst = session->ip_address;
            }
            if(stream->config->ipv4_destination_address) {
                ipv4.dst = stream->config->ipv4_destination_address;
            }
            if(config->ipv4_df) {
                ipv4.offset = IPV4_DF;
            }
            ipv4.ttl = config->ttl;
            ipv4.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv4.protocol = PROTOCOL_IPV4_TCP;
            } else {
                ipv4.protocol = PROTOCOL_IPV4_UDP;
            }
            ipv4.next = &udp;
            if(config->length > 76) {
                bbl.padding = config->length - 76;
            }
            break;
        case BBL_SUB_TYPE_IPV6:
        case BBL_SUB_TYPE_IPV6PD:
            eth.type = ETH_TYPE_IPV6;
            eth.next = &ipv6;
            if(stream->direction == BBL_DIRECTION_UP) {
                ipv6.src = session->link_local_ipv6_address;
                ipv6.dst = (void*)ipv6_link_local_address;
            } else {
                ipv6.src = (void*)ipv6_link_local_address;
                ipv6.dst = session->link_local_ipv6_address;
            }
            /* Destination address */
            if(*(uint64_t*)stream->config->ipv6_destination_address) {
                ipv6.dst = stream->config->ipv6_destination_address;
            }
            ipv6.ttl = config->ttl;
            ipv6.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv6.protocol = IPV6_NEXT_HEADER_TCP;
            } else {
                ipv6.protocol = IPV6_NEXT_HEADER_UDP;
            }
            ipv6.next = &udp;
            if(config->length > 96) {
                bbl.padding = config->length - 96;
            }
            break;
        default:
            return false;
    }

    buf_len = config->length + BBL_MAX_STREAM_OVERHEAD;
    if(buf_len < 256) buf_len = 256;
    stream->tx_buf = malloc(buf_len);
    stream->tx_bbl_hdr_len = bbl.padding+BBL_HEADER_LEN;
    stream->ipv4_src = ipv4.src;
    stream->ipv4_dst = ipv4.dst;
    stream->ipv6_src = ipv6.src;
    stream->ipv6_dst = ipv6.dst;

    if(a10nsp_interface->network_interface && stream->direction == BBL_DIRECTION_DOWN) {
        return bbl_stream_encode_a10nsp_mpls(a10nsp_interface, a10nsp_session, stream, &eth);
    }

    if(encode_ethernet(stream->tx_buf, &tx_len, &eth) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

static bool
bbl_stream_build_access_ipoe_packet(bbl_stream_s *stream)
{
    bbl_session_s *session = stream->session;
    bbl_stream_config_s *config = stream->config;

    uint16_t buf_len = 0;
    uint16_t tx_len = 0;

    bbl_ethernet_header_s eth = {0};
    bbl_ipv4_s ipv4 = {0};
    bbl_ipv6_s ipv6 = {0};
    bbl_udp_s udp = {0};
    bbl_bbl_s bbl = {0};

    /* *
     * The corresponding network interfaces will be selected
     * in the following order:
     * - "network-interface" from stream section
     * - "network-interface" from access interface section
     * - first network interface from network section (default)
     *
     * The network interface is only required for the default destination
     * address, streams with destination address can be sent without (e.g.
     * session to session traffic).
     */
    bbl_network_interface_s *network_interface;
    if(config->network_interface) {
        network_interface = bbl_network_interface_get(config->network_interface);
        if(!network_interface) {
            return false;
        }
    } else {
        network_interface = session->network_interface;
    }

    eth.dst = session->server_mac;
    eth.src = session->client_mac;
    eth.qinq = session->access_config->qinq;
    eth.vlan_outer = session->vlan_key.outer_vlan_id;
    eth.vlan_inner = session->vlan_key.inner_vlan_id;
    eth.vlan_three = session->access_third_vlan;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    udp.src = stream->src_port;
    udp.dst = stream->dst_port;
    udp.protocol = UDP_PROTOCOL_BBL;
    udp.next = &bbl;
    bbl.type = stream->type;
    bbl.sub_type = stream->sub_type;
    bbl.session_id = session->session_id;
    bbl.ifindex = session->vlan_key.ifindex;
    bbl.outer_vlan_id = session->vlan_key.outer_vlan_id;
    bbl.inner_vlan_id = session->vlan_key.inner_vlan_id;
    bbl.flow_id = stream->flow_id;
    bbl.tos = config->priority;
    bbl.direction = BBL_DIRECTION_UP;
    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4:
            eth.type = ETH_TYPE_IPV4;
            eth.next = &ipv4;
            /* Source address */
            if(stream->config->ipv4_access_src_address) {
                ipv4.src = stream->config->ipv4_access_src_address;
            } else {
                ipv4.src = session->ip_address;
            }
            /* Destination address */
            if(stream->config->ipv4_destination_address) {
                ipv4.dst = stream->config->ipv4_destination_address;
            } else {
                if(stream->config->ipv4_network_address) {
                    ipv4.dst = stream->config->ipv4_network_address;
                } else if(network_interface) {
                    ipv4.dst = network_interface->ip.address;
                } else {
                    return false;
                }
            }
            if(config->ipv4_df) {
                ipv4.offset = IPV4_DF;
            }
            ipv4.ttl = config->ttl;
            ipv4.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv4.protocol = PROTOCOL_IPV4_TCP;
            } else {
                ipv4.protocol = PROTOCOL_IPV4_UDP;
            }
            ipv4.next = &udp;
            if(config->length > 76) {
                bbl.padding = config->length - 76;
            }
            break;
        case BBL_SUB_TYPE_IPV6:
        case BBL_SUB_TYPE_IPV6PD:
            eth.type = ETH_TYPE_IPV6;
            eth.next = &ipv6;
            /* Source address */
            if(*(uint64_t*)stream->config->ipv6_access_src_address) {
                ipv6.src = stream->config->ipv6_access_src_address;
            } else {
                if(stream->sub_type == BBL_SUB_TYPE_IPV6) {
                    ipv6.src = session->ipv6_address;
                } else {
                    ipv6.src = session->delegated_ipv6_address;
                }
            }
            /* Destination address */
            if(*(uint64_t*)stream->config->ipv6_destination_address) {
                ipv6.dst = stream->config->ipv6_destination_address;
            } else {
                if(*(uint64_t*)stream->config->ipv6_network_address) {
                    ipv6.dst = stream->config->ipv6_network_address;
                } else if(network_interface) {
                    ipv6.dst = network_interface->ip6.address;
                } else {
                    return false;
                }
            }
            ipv6.ttl = config->ttl;
            ipv6.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv6.protocol = IPV6_NEXT_HEADER_TCP;
            } else {
                ipv6.protocol = IPV6_NEXT_HEADER_UDP;
            }
            ipv6.next = &udp;
            if(config->length > 96) {
                bbl.padding = config->length - 96;
            }
            break;
        default:
            return false;
    }

    buf_len = config->length + BBL_MAX_STREAM_OVERHEAD;
    if(buf_len < 256) buf_len = 256;
    stream->tx_buf = malloc(buf_len);
    stream->tx_bbl_hdr_len = bbl.padding+BBL_HEADER_LEN;
    stream->ipv4_src = ipv4.src;
    stream->ipv4_dst = ipv4.dst;
    stream->ipv6_src = ipv6.src;
    stream->ipv6_dst = ipv6.dst;
    if(encode_ethernet(stream->tx_buf, &tx_len, &eth) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

static inline bool
bbl_stream_evpn_usable(bbl_stream_config_s *config, bgp_evpn_entry_s *entry)
{
    if(config->bgp_evpn_elan) {
        return entry->active && entry->elan_label_valid;
    }
    return entry->active && entry->vpn_label_valid;
}

static inline uint32_t
bbl_stream_evpn_label(bbl_stream_config_s *config, bgp_evpn_entry_s *entry)
{
    return config->bgp_evpn_elan ? entry->elan_label : entry->vpn_label;
}

static inline bgp_evpn_entry_s *
bbl_stream_evpn_resolve(bbl_stream_config_s *config)
{
    if(config->bgp_evpn_elan) {
        return bgp_evpn_lookup_elan(&config->bgp_evpn_key);
    }
    return bgp_evpn_lookup(&config->bgp_evpn_key);
}

static inline bgp_l2vpn_entry_s *
bbl_stream_l2vpn_resolve(bbl_stream_config_s *config)
{
    return bgp_l2vpn_lookup(config->bgp_l2vpn_rd, config->bgp_l2vpn_ce_id,
                            config->bgp_l2vpn_local_ce_id);
}

/*
 * VPN label resolved from BGP EVPN or L2VPN routes and the
 * encapsulation of the stream packets (IP or Ethernet over MPLS).
 */
typedef struct bbl_stream_vpn_ {
    bool valid;
    bool l2; /* Ethernet over MPLS or VXLAN (EVPN VPWS, E-LAN or L2VPN) */
    bool cw; /* PW control word */
    bool vxlan; /* VXLAN with the label as VNI instead of MPLS (RFC 8365) */
    uint32_t label;
    uint32_t vtep; /* VXLAN destination */
    uint32_t vtep_source; /* VXLAN source */
    uint8_t router_mac[ETH_ADDR_LEN]; /* VXLAN inner destination MAC of L3 traffic */
} bbl_stream_vpn_s;

static void
bbl_stream_vpn_evpn(bbl_stream_config_s *config, bgp_evpn_entry_s *entry, bbl_stream_vpn_s *vpn)
{
    vpn->valid = true;
    vpn->label = bbl_stream_evpn_label(config, entry);
    vpn->l2 = config->bgp_evpn_elan || entry->key.route_type == BGP_EVPN_ROUTE_AD;
    if(entry->vxlan) {
        vpn->vxlan = true;
        vpn->vtep = entry->vxlan_vtep;
        /* The VTEP of the emulated PE is the local address of the
         * BGP session which learned the route by default. */
        vpn->vtep_source = config->vxlan_source;
        if(!vpn->vtep_source && entry->source) {
            vpn->vtep_source = entry->source->ipv4_local_address;
        }
        memcpy(vpn->router_mac, entry->router_mac, ETH_ADDR_LEN);
        return;
    }
    /* The control word is only signaled for EVPN VPWS (RFC 8214). */
    vpn->cw = config->tx_control_word ||
              (entry->key.route_type == BGP_EVPN_ROUTE_AD &&
               entry->l2_attr_present && (entry->l2_flags & BGP_EVPN_L2_FLAG_CW));
}

/* Outer headers of EVPN VXLAN packets (RFC 8365) sent from the network
 * interface to the remote VTEP with the inner frame. */
typedef struct bbl_stream_vxlan_ {
    bbl_ethernet_header_s eth;
    bbl_ipv4_s ipv4;
    bbl_udp_s udp;
    bbl_vxlan_s vxlan;
} bbl_stream_vxlan_s;

static bbl_ethernet_header_s *
bbl_stream_vxlan_encap(bbl_stream_s *stream, bbl_network_interface_s *network_interface,
                       bbl_stream_vpn_s *vpn, bbl_stream_vxlan_s *outer,
                       bbl_ethernet_header_s *inner)
{
    bbl_stream_config_s *config = stream->config;

    memset(outer, 0x0, sizeof(bbl_stream_vxlan_s));
    outer->eth.dst = network_interface->gateway_mac;
    outer->eth.src = network_interface->mac;
    outer->eth.vlan_outer = network_interface->vlan;
    outer->eth.vlan_outer_priority = config->vlan_priority;
    outer->eth.vlan_inner = network_interface->inner_vlan;
    outer->eth.vlan_inner_priority = config->vlan_inner_priority;
    outer->eth.qinq = network_interface->qinq;
    outer->eth.type = ETH_TYPE_IPV4;
    outer->eth.next = &outer->ipv4;
    outer->ipv4.src = vpn->vtep_source ? vpn->vtep_source : network_interface->ip.address;
    outer->ipv4.dst = vpn->vtep;
    outer->ipv4.ttl = 64;
    outer->ipv4.tos = config->priority;
    outer->ipv4.protocol = PROTOCOL_IPV4_UDP;
    outer->ipv4.next = &outer->udp;
    /* Constant source port per flow for ECMP entropy without reordering (RFC 7348). */
    outer->udp.src = 49152 + (stream->flow_id & 0x3fff);
    outer->udp.dst = VXLAN_UDP_PORT;
    outer->udp.protocol = UDP_PROTOCOL_VXLAN;
    outer->udp.next = &outer->vxlan;
    outer->vxlan.vni = vpn->label;
    outer->vxlan.next = inner;

    inner->mpls = NULL;
    inner->mpls_cw = false;
    if(!vpn->l2) {
        /* L3 EVPN: IP packet in an Ethernet frame to the router's MAC. */
        inner->dst = vpn->router_mac;
        inner->vlan_outer = 0;
        inner->vlan_inner = 0;
        inner->vlan_three = 0;
        inner->qinq = false;
    }
    return &outer->eth;
}

static void
bbl_stream_vpn_l2vpn(bbl_stream_config_s *config, bgp_l2vpn_entry_s *entry, bbl_stream_vpn_s *vpn)
{
    vpn->valid = true;
    vpn->label = bgp_l2vpn_label(entry, config->bgp_l2vpn_local_ce_id);
    vpn->l2 = true;
    vpn->cw = config->tx_control_word || (entry->flags & BGP_L2VPN_FLAG_CW);
}

/* VPN of the current stream entry (TX thread). */
static void
bbl_stream_vpn(bbl_stream_s *stream, bbl_stream_vpn_s *vpn)
{
    memset(vpn, 0x0, sizeof(bbl_stream_vpn_s));
    if(stream->l2vpn_entry) {
        bbl_stream_vpn_l2vpn(stream->config, stream->l2vpn_entry, vpn);
    } else if(stream->evpn_entry) {
        bbl_stream_vpn_evpn(stream->config, stream->evpn_entry, vpn);
    }
}

/* Add transport and VPN (e.g. EVPN) labels of network streams. */
static void
bbl_stream_network_labels(bbl_stream_s *stream, bbl_stream_vpn_s *vpn,
                          bbl_ethernet_header_s *eth,
                          bbl_mpls_s *mpls1, bbl_mpls_s *mpls2)
{
    bbl_stream_config_s *config = stream->config;
    /* Set by the TX thread, also used by the main thread (VPWS). */
    ldp_db_entry_s *ldp_entry = __atomic_load_n(&stream->ldp_entry, __ATOMIC_RELAXED);
    uint32_t transport_label = config->tx_mpls1_label;
    bool transport = config->tx_mpls1;

    if(vpn->vxlan) {
        /* VXLAN is sent over IP without labels. */
        return;
    }

    if(ldp_entry) {
        transport_label = ldb_db_label(ldp_entry, stream->tx_network_interface);
        /* The implicit null label is never sent (RFC 3032 section 2.1). */
        transport = transport_label != LDP_LABEL_IMPLICIT_NULL;
    }

    if(transport) {
        eth->mpls = mpls1;
        mpls1->label = transport_label;
        mpls1->exp = config->tx_mpls1_exp;
        mpls1->ttl = config->tx_mpls1_ttl;
        if(config->tx_mpls2 || vpn->valid) {
            mpls1->next = mpls2;
            if(vpn->valid) {
                mpls2->label = vpn->label;
            } else {
                mpls2->label = config->tx_mpls2_label;
            }
            mpls2->exp = config->tx_mpls2_exp;
            mpls2->ttl = config->tx_mpls2_ttl;
        }
    } else if(vpn->valid) {
        /* No transport label (e.g. directly connected PE). */
        eth->mpls = mpls1;
        mpls1->label = vpn->label;
        mpls1->exp = config->tx_mpls2_exp;
        mpls1->ttl = config->tx_mpls2_ttl;
    } else if(ldp_entry && config->tx_mpls2) {
        /* Implicit null transport label with inner label. */
        eth->mpls = mpls1;
        mpls1->label = config->tx_mpls2_label;
        mpls1->exp = config->tx_mpls2_exp;
        mpls1->ttl = config->tx_mpls2_ttl;
    }
}

static bool
bbl_stream_build_network_packet(bbl_stream_s *stream)
{
    bbl_session_s *session = stream->session;
    bbl_stream_config_s *config = stream->config;

    uint16_t buf_len = 0;
    uint16_t tx_len = 0;

    bbl_ethernet_header_s eth = {0};
    bbl_ethernet_header_s eth_vpws = {0};
    bbl_ethernet_header_s *encode_eth = &eth;
    bbl_mpls_s mpls1 = {0};
    bbl_mpls_s mpls2 = {0};
    bbl_ipv4_s ipv4 = {0};
    bbl_ipv6_s ipv6 = {0};
    bbl_udp_s udp = {0};
    bbl_bbl_s bbl = {0};
    bbl_stream_vpn_s vpn;
    bbl_stream_vxlan_s vxlan;

    uint8_t mac[ETH_ADDR_LEN] = {0};

    bbl_network_interface_s *network_interface = stream->tx_network_interface;

    if(!network_interface) {
        return false;
    }

    eth.src = network_interface->mac;
    eth.vlan_outer = network_interface->vlan;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner = network_interface->inner_vlan;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    eth.qinq = network_interface->qinq;

    bbl_stream_vpn(stream, &vpn);
    bbl_stream_network_labels(stream, &vpn, &eth, &mpls1, &mpls2);
    udp.protocol = UDP_PROTOCOL_BBL;
    udp.src = stream->src_port;
    udp.dst = stream->dst_port;
    udp.next = &bbl;
    bbl.type = stream->type;
    bbl.sub_type = stream->sub_type;
    if(session) {
        bbl.session_id = session->session_id;
        bbl.ifindex = session->vlan_key.ifindex;
        bbl.outer_vlan_id = session->vlan_key.outer_vlan_id;
        bbl.inner_vlan_id = session->vlan_key.inner_vlan_id;
    }
    bbl.flow_id = stream->flow_id;
    bbl.tos = config->priority;
    bbl.direction = BBL_DIRECTION_DOWN;
    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4:
            eth.dst = network_interface->gateway_mac;
            eth.type = ETH_TYPE_IPV4;
            eth.next = &ipv4;

            /* Source address */
            if(stream->config->ipv4_network_address) {
                ipv4.src = stream->config->ipv4_network_address;
            } else {
                ipv4.src = network_interface->ip.address;
            }
            /* Destination address */
            if((stream->tx_flags & STREAM_FLAG_NAT) && stream->reverse) {
                ipv4.dst = stream->reverse->rx_source_ip;
                udp.dst = stream->reverse->rx_source_port;
            } else if(stream->config->ipv4_destination_address) {
                ipv4.dst = stream->config->ipv4_destination_address;
            } else {
                if(session) {
                    ipv4.dst = session->ip_address;
                    if(session->access_type == ACCESS_TYPE_IPOE && 
                       ipv4_addr_in_network(ipv4.dst, &network_interface->ip)) {
                        eth.dst = session->client_mac;       
                    }
                } else {
                    return false;
                }
            }
            if(config->ipv4_df) {
                ipv4.offset = IPV4_DF;
            }
            ipv4.ttl = config->ttl;
            ipv4.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv4.protocol = PROTOCOL_IPV4_TCP;
            } else {
                ipv4.protocol = PROTOCOL_IPV4_UDP;
            }
            ipv4.next = &udp;
            if(config->length > 76) {
                bbl.padding = config->length - 76;
            }
            /* Generate multicast destination MAC */
            if(stream->type == BBL_TYPE_MULTICAST) {
                ipv4_multicast_mac(ipv4.dst, mac);
                eth.dst = mac;
                bbl.mc_source = ipv4.src;
                bbl.mc_group = ipv4.dst;
            }
            break;
        case BBL_SUB_TYPE_IPV6:
        case BBL_SUB_TYPE_IPV6PD:
            eth.dst = network_interface->gateway6_mac;
            eth.type = ETH_TYPE_IPV6;
            eth.next = &ipv6;
            /* Source address */
            if(*(uint64_t*)stream->config->ipv6_network_address) {
                ipv6.src = stream->config->ipv6_network_address;
            } else {
                ipv6.src = network_interface->ip6.address;
            }
            /* Destination address */
            if(*(uint64_t*)stream->config->ipv6_destination_address) {
                ipv6.dst = stream->config->ipv6_destination_address;
            } else {
                if(session) {
                    if(stream->sub_type == BBL_SUB_TYPE_IPV6) {
                        ipv6.dst = session->ipv6_address;
                    } else {
                        ipv6.dst = session->delegated_ipv6_address;
                    }
                } else {
                    return false;
                }
            }
            ipv6.ttl = config->ttl;
            ipv6.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv6.protocol = IPV6_NEXT_HEADER_TCP;
            } else {
                ipv6.protocol = IPV6_NEXT_HEADER_UDP;
            }
            ipv6.next = &udp;
            if(config->length > 96) {
                bbl.padding = config->length - 96;
            }
            break;
        default:
            return false;
    }

    if(vpn.l2) {
        /* EVPN VPWS (E-LINE), E-LAN and L2VPN: customer frame over MPLS with
         * optional control word (configured or requested by the remote PE). */
        eth_vpws = eth;
        eth_vpws.type = ETH_TYPE_ETH;
        eth_vpws.next = &eth;
        eth_vpws.mpls_cw = vpn.cw;
        if(config->destination_mac_overwrite) {
            eth.dst = config->destination_mac;
        } else {
            eth.dst = stream->vpws_mac; /* learned (vpws-arp) */
        }
        eth.mpls = NULL;
        /* Optional customer VLAN tags within the VPWS service. */
        eth.vlan_outer = config->vpws_vlan;
        eth.vlan_outer_priority = config->vpws_vlan_priority;
        eth.vlan_inner = config->vpws_inner_vlan;
        eth.vlan_inner_priority = config->vpws_inner_vlan_priority;
        eth.qinq = config->vpws_qinq;
        encode_eth = &eth_vpws;
    } else if(config->destination_mac_overwrite) {
        eth.dst = config->destination_mac;
    }
    if(vpn.vxlan) {
        encode_eth = bbl_stream_vxlan_encap(stream, network_interface, &vpn, &vxlan, &eth);
    }

    buf_len = config->length + BBL_MAX_STREAM_OVERHEAD;
    if(buf_len < 256) buf_len = 256;
    stream->tx_buf = malloc(buf_len);
    stream->tx_bbl_hdr_len = bbl.padding+BBL_HEADER_LEN;
    stream->ipv4_src = ipv4.src;
    stream->ipv4_dst = ipv4.dst;
    stream->ipv6_src = ipv6.src;
    stream->ipv6_dst = ipv6.dst;
    if(encode_ethernet(stream->tx_buf, &tx_len, encode_eth) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

/* Build an upstream L2TP data stream packet (LAC -> LNS).
 * Used for ACCESS_TYPE_PPPOL2TP sessions: the LAC is the sender,
 * so the outer IP source is the LAC's network interface address and
 * the inner PPP payload flows from the client toward the LNS. */
static bool
bbl_stream_build_pppol2tp_packet(bbl_stream_s *stream, bbl_l2tp_session_s *l2tp_session)
{
    bbl_session_s *session = stream->session;
    bbl_stream_config_s *config = stream->config;

    bbl_l2tp_tunnel_s *l2tp_tunnel = l2tp_session->tunnel;
    bbl_network_interface_s *network_interface = l2tp_tunnel->interface;

    uint16_t buf_len = 0;
    uint16_t tx_len = 0;

    bbl_ethernet_header_s eth = {0};
    bbl_ipv4_s l2tp_ipv4 = {0};
    bbl_udp_s l2tp_udp = {0};
    bbl_l2tp_s l2tp = {0};
    bbl_ipv4_s ipv4 = {0};
    bbl_ipv6_s ipv6 = {0};
    bbl_udp_s udp = {0};
    bbl_bbl_s bbl = {0};

    eth.dst = network_interface->gateway_mac;
    eth.src = network_interface->mac;
    eth.vlan_outer = network_interface->vlan;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner = network_interface->inner_vlan;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    eth.qinq = network_interface->qinq;
    eth.type = ETH_TYPE_IPV4;
    eth.next = &l2tp_ipv4;
    l2tp_ipv4.src = l2tp_tunnel->client && l2tp_tunnel->client->client_address ?
                    l2tp_tunnel->client->client_address : network_interface->ip.address;
    l2tp_ipv4.dst = l2tp_tunnel->peer_ip;
    l2tp_ipv4.ttl = config->ttl;
    l2tp_ipv4.tos = config->priority;
    l2tp_ipv4.protocol = PROTOCOL_IPV4_UDP;
    l2tp_ipv4.next = &l2tp_udp;
    l2tp_udp.src = L2TP_UDP_PORT;
    l2tp_udp.dst = L2TP_UDP_PORT;
    l2tp_udp.protocol = UDP_PROTOCOL_L2TP;
    l2tp_udp.next = &l2tp;
    l2tp.type = L2TP_MESSAGE_DATA;
    l2tp.tunnel_id = l2tp_tunnel->peer_tunnel_id;
    l2tp.session_id = l2tp_session->peer_session_id;
    l2tp.with_length = l2tp_tunnel->config->data_length;
    l2tp.with_offset = l2tp_tunnel->config->data_offset;
    udp.src = stream->src_port;
    udp.dst = stream->dst_port;
    udp.protocol = UDP_PROTOCOL_BBL;
    udp.next = &bbl;
    bbl.type = BBL_TYPE_UNICAST;
    bbl.sub_type = stream->sub_type;
    bbl.session_id = session->session_id;
    bbl.ifindex = session->vlan_key.ifindex;
    bbl.outer_vlan_id = session->vlan_key.outer_vlan_id;
    bbl.inner_vlan_id = session->vlan_key.inner_vlan_id;
    bbl.flow_id = stream->flow_id;
    bbl.tos = config->priority;
    bbl.direction = BBL_DIRECTION_UP;

    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4:
            l2tp.protocol = PROTOCOL_IPV4;
            l2tp.next = &ipv4;
            if(stream->config->ipv4_access_src_address) {
                ipv4.src = stream->config->ipv4_access_src_address;
            } else {
                ipv4.src = session->ip_address;
            }
            /* Upstream is routed by the LNS to the network
             * interface address, as for PPPoE sessions. */
            if(stream->config->ipv4_destination_address) {
                ipv4.dst = stream->config->ipv4_destination_address;
            } else if(stream->config->ipv4_network_address) {
                ipv4.dst = stream->config->ipv4_network_address;
            } else if(network_interface->ip.address) {
                ipv4.dst = network_interface->ip.address;
            } else {
                ipv4.dst = MOCK_IP_LOCAL;
            }
            if(config->ipv4_df) {
                ipv4.offset = IPV4_DF;
            }
            ipv4.ttl = config->ttl;
            ipv4.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv4.protocol = PROTOCOL_IPV4_TCP;
            } else {
                ipv4.protocol = PROTOCOL_IPV4_UDP;
            }
            ipv4.next = &udp;
            if(config->length > 76) {
                bbl.padding = config->length - 76;
            }
            stream->ipv4_src = ipv4.src;
            stream->ipv4_dst = ipv4.dst;
            break;
        case BBL_SUB_TYPE_IPV6:
        case BBL_SUB_TYPE_IPV6PD:
            l2tp.protocol = PROTOCOL_IPV6;
            l2tp.next = &ipv6;
            if(*(uint64_t*)stream->config->ipv6_access_src_address) {
                ipv6.src = stream->config->ipv6_access_src_address;
            } else if(stream->sub_type == BBL_SUB_TYPE_IPV6) {
                ipv6.src = session->ipv6_address;
            } else {
                ipv6.src = session->delegated_ipv6_address;
            }
            if(*(uint64_t*)stream->config->ipv6_destination_address) {
                ipv6.dst = stream->config->ipv6_destination_address;
            } else if(*(uint64_t*)stream->config->ipv6_network_address) {
                ipv6.dst = stream->config->ipv6_network_address;
            } else if(*(uint64_t*)network_interface->ip6.address) {
                ipv6.dst = network_interface->ip6.address;
            } else {
                ipv6.dst = (void*)mock_ipv6_local;
            }
            ipv6.ttl = config->ttl;
            ipv6.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv6.protocol = IPV6_NEXT_HEADER_TCP;
            } else {
                ipv6.protocol = IPV6_NEXT_HEADER_UDP;
            }
            ipv6.next = &udp;
            if(config->length > 96) {
                bbl.padding = config->length - 96;
            }
            stream->ipv6_src = ipv6.src;
            stream->ipv6_dst = ipv6.dst;
            break;
        default:
            return false;
    }

    buf_len = config->length + BBL_MAX_STREAM_OVERHEAD;
    if(buf_len < 256) buf_len = 256;
    stream->tx_buf = malloc(buf_len);
    stream->tx_bbl_hdr_len = bbl.padding+BBL_HEADER_LEN;
    if(encode_ethernet(stream->tx_buf, &tx_len, &eth) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

/* Build a downstream L2TP data stream packet (LNS -> LAC -> client).
 * Used for ACCESS_TYPE_PPPOE sessions that are tunnelled via an LNS:
 * the LNS is the sender, so the outer IP source is the LNS server address
 * and the inner PPP payload flows from the LNS toward the client. */
static bool
bbl_stream_build_l2tp_packet(bbl_stream_s *stream, bbl_l2tp_session_s *l2tp_session)
{
    bbl_session_s *session = stream->session;
    bbl_stream_config_s *config = stream->config;

    bbl_l2tp_tunnel_s *l2tp_tunnel = l2tp_session->tunnel;

    bbl_network_interface_s *network_interface = l2tp_tunnel->interface;

    uint16_t buf_len = 0;
    uint16_t tx_len = 0;

    bbl_ethernet_header_s eth = {0};
    bbl_ipv4_s l2tp_ipv4 = {0};
    bbl_udp_s l2tp_udp = {0};
    bbl_l2tp_s l2tp = {0};
    bbl_ipv4_s ipv4 = {0};
    bbl_ipv6_s ipv6 = {0};
    bbl_udp_s udp = {0};
    bbl_bbl_s bbl = {0};

    eth.dst = network_interface->gateway_mac;
    eth.src = network_interface->mac;
    eth.vlan_outer = network_interface->vlan;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner = network_interface->inner_vlan;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    eth.qinq = network_interface->qinq;
    eth.type = ETH_TYPE_IPV4;
    eth.next = &l2tp_ipv4;
    l2tp_ipv4.dst = l2tp_tunnel->peer_ip;
    l2tp_ipv4.src = l2tp_tunnel->server->ip;
    l2tp_ipv4.ttl = config->ttl;
    l2tp_ipv4.tos = config->priority;
    l2tp_ipv4.protocol = PROTOCOL_IPV4_UDP;
    l2tp_ipv4.next = &l2tp_udp;
    l2tp_udp.src = L2TP_UDP_PORT;
    l2tp_udp.dst = L2TP_UDP_PORT;
    l2tp_udp.protocol = UDP_PROTOCOL_L2TP;
    l2tp_udp.next = &l2tp;
    l2tp.type = L2TP_MESSAGE_DATA;
    l2tp.tunnel_id = l2tp_tunnel->peer_tunnel_id;
    l2tp.session_id = l2tp_session->peer_session_id;
    l2tp.with_length = l2tp_tunnel->config->data_length;
    l2tp.with_offset = l2tp_tunnel->config->data_offset;
    udp.protocol = UDP_PROTOCOL_BBL;
    udp.src = stream->src_port;
    udp.dst = stream->dst_port;
    udp.next = &bbl;
    bbl.type = BBL_TYPE_UNICAST;
    bbl.sub_type = stream->sub_type;
    bbl.session_id = session->session_id;
    bbl.ifindex = session->vlan_key.ifindex;
    bbl.outer_vlan_id = session->vlan_key.outer_vlan_id;
    bbl.inner_vlan_id = session->vlan_key.inner_vlan_id;
    bbl.flow_id = stream->flow_id;
    bbl.tos = config->priority;
    bbl.direction = BBL_DIRECTION_DOWN;

    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4:
            l2tp.protocol = PROTOCOL_IPV4;
            l2tp.next = &ipv4;
            ipv4.src = MOCK_IP_LOCAL;
            if(stream->config->ipv4_destination_address) {
                ipv4.dst = stream->config->ipv4_destination_address;
            } else {
                ipv4.dst = session->ip_address;
            }
            if(config->ipv4_df) {
                ipv4.offset = IPV4_DF;
            }
            ipv4.ttl = config->ttl;
            ipv4.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv4.protocol = PROTOCOL_IPV4_TCP;
            } else {
                ipv4.protocol = PROTOCOL_IPV4_UDP;
            }
            ipv4.next = &udp;
            if(config->length > 76) {
                bbl.padding = config->length - 76;
            }
            stream->ipv4_src = ipv4.src;
            stream->ipv4_dst = ipv4.dst;
            break;
        case BBL_SUB_TYPE_IPV6:
        case BBL_SUB_TYPE_IPV6PD:
            l2tp.protocol = PROTOCOL_IPV6;
            l2tp.next = &ipv6;
            if(*(uint64_t*)config->ipv6_network_address) {
                ipv6.src = config->ipv6_network_address;
            } else if(*(uint64_t*)network_interface->ip6.address) {
                ipv6.src = network_interface->ip6.address;
            } else {
                ipv6.src = (void*)mock_ipv6_local;
            }
            if(*(uint64_t*)config->ipv6_destination_address) {
                ipv6.dst = config->ipv6_destination_address;
            } else if(stream->sub_type == BBL_SUB_TYPE_IPV6) {
                ipv6.dst = session->ipv6_address;
            } else {
                ipv6.dst = session->delegated_ipv6_address;
            }
            ipv6.ttl = config->ttl;
            ipv6.tos = config->priority;
            if(stream->tx_flags & STREAM_FLAG_TCP) {
                ipv6.protocol = IPV6_NEXT_HEADER_TCP;
            } else {
                ipv6.protocol = IPV6_NEXT_HEADER_UDP;
            }
            ipv6.next = &udp;
            if(config->length > 96) {
                bbl.padding = config->length - 96;
            }
            stream->ipv6_src = ipv6.src;
            stream->ipv6_dst = ipv6.dst;
            break;
        default:
            return false;
    }

    buf_len = config->length + BBL_MAX_STREAM_OVERHEAD;
    if(buf_len < 256) buf_len = 256;
    stream->tx_buf = malloc(buf_len);
    stream->tx_bbl_hdr_len = bbl.padding+BBL_HEADER_LEN;
    if(encode_ethernet(stream->tx_buf, &tx_len, &eth) != PROTOCOL_SUCCESS) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
        return false;
    }
    stream->tx_len = tx_len;
    return true;
}

static bool
bbl_stream_build_packet(bbl_stream_s *stream)
{
    bbl_l2tp_session_s *l2tp_session;

    if(stream->config->stream_group_id == 0) {
        /* RAW stream */
        return bbl_stream_build_network_packet(stream);
    }
    if(stream->session) {
        /* The L2TP session is read once, as it may be removed by the
         * main thread while a TX thread builds the packet (the memory
         * is freed deferred, see bbl_l2tp_session_delete). */
        l2tp_session = __atomic_load_n(&stream->session->l2tp_session, __ATOMIC_ACQUIRE);
        if(stream->session->access_type == ACCESS_TYPE_PPPOE) {
            if(l2tp_session) {
                if(stream->direction == BBL_DIRECTION_UP) {
                    return bbl_stream_build_access_pppoe_packet(stream);
                } else {
                    return bbl_stream_build_l2tp_packet(stream, l2tp_session);
                }
            } else if(stream->session->a10nsp_session) {
                return bbl_stream_build_a10nsp_pppoe_packet(stream);
            } else {
                switch(stream->sub_type) {
                    case BBL_SUB_TYPE_IPV4:
                    case BBL_SUB_TYPE_IPV6:
                    case BBL_SUB_TYPE_IPV6PD:
                        if(stream->direction == BBL_DIRECTION_UP) {
                            return bbl_stream_build_access_pppoe_packet(stream);
                        } else {
                            return bbl_stream_build_network_packet(stream);
                        }
                    default:
                        break;
                }
            }
        } else if(stream->session->access_type == ACCESS_TYPE_IPOE) {
            if(stream->session->a10nsp_session) {
                return bbl_stream_build_a10nsp_ipoe_packet(stream);
            } else {
                if(stream->direction == BBL_DIRECTION_UP) {
                    return bbl_stream_build_access_ipoe_packet(stream);
                } else {
                    return bbl_stream_build_network_packet(stream);
                }
            }
        } else if(stream->session->access_type == ACCESS_TYPE_PPPOL2TP) {
            if(stream->direction == BBL_DIRECTION_UP) {
                if(l2tp_session) {
                    return bbl_stream_build_pppol2tp_packet(stream, l2tp_session);
                }
            } else if(stream->tx_flags & STREAM_FLAG_A10NSP) {
                /* Downstream to sessions translated by the LNS
                 * to PPPoE towards the A10NSP interface. */
                return bbl_stream_build_a10nsp_pppoe_packet(stream);
            } else {
                /* Downstream is routed by the LNS to the session address. */
                return bbl_stream_build_network_packet(stream);
            }
        }
    }
    return false;
}

static void
bbl_stream_tx_stats(bbl_stream_s *stream, uint64_t packets, uint64_t bytes)
{
    bbl_session_s *session = stream->session;
    bbl_access_interface_s *access_interface;
    bbl_network_interface_s *network_interface;
    bbl_a10nsp_interface_s *a10nsp_interface;

    if(packets == 0) return;
    if(stream->direction == BBL_DIRECTION_UP) {
        session = stream->session;
        if(stream->tx_flags & STREAM_FLAG_ACCESS) {
            access_interface = stream->tx_access_interface;
            access_interface->stats.packets_tx += packets;
            access_interface->stats.bytes_tx += bytes;
            access_interface->stats.stream_tx += packets;
            if(session) {
                session->stats.packets_tx += packets;
                session->stats.bytes_tx += bytes;
                session->stats.accounting_packets_tx += packets;
                session->stats.accounting_bytes_tx += bytes;
                if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                    switch(stream->sub_type) {
                        case BBL_SUB_TYPE_IPV4:
                            access_interface->stats.session_ipv4_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6:
                            access_interface->stats.session_ipv6_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6PD:
                            access_interface->stats.session_ipv6pd_tx += packets;
                            break;
                        default:
                            break;
                    }
                }
            }
        } else if(stream->tx_flags & STREAM_FLAG_NETWORK) {
            /* PPPoL2TP (LAC) upstream is sent on the network interface. */
            network_interface = stream->tx_network_interface;
            network_interface->stats.packets_tx += packets;
            network_interface->stats.bytes_tx += bytes;
            network_interface->stats.stream_tx += packets;
            network_interface->stats.l2tp_data_tx += packets;
            if(session) {
                session->stats.packets_tx += packets;
                session->stats.bytes_tx += bytes;
                session->stats.accounting_packets_tx += packets;
                session->stats.accounting_bytes_tx += bytes;
                if(session->l2tp_session) {
                    session->l2tp_session->tunnel->stats.data_tx += packets;
                    session->l2tp_session->stats.data_tx += packets;
                    if(stream->sub_type == BBL_SUB_TYPE_IPV4) {
                        session->l2tp_session->stats.data_ipv4_tx += packets;
                    }
                }
                if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                    switch(stream->sub_type) {
                        case BBL_SUB_TYPE_IPV4:
                            network_interface->stats.session_ipv4_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6:
                            network_interface->stats.session_ipv6_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6PD:
                            network_interface->stats.session_ipv6pd_tx += packets;
                            break;
                        default:
                            break;
                    }
                }
            }
        }
    } else {
        if(stream->tx_flags & STREAM_FLAG_NETWORK) {
            network_interface = stream->tx_network_interface;
            network_interface->stats.packets_tx += packets;
            network_interface->stats.bytes_tx += bytes;
            network_interface->stats.stream_tx += packets;
            if(stream->type == BBL_TYPE_MULTICAST) {
                network_interface->stats.mc_tx += packets;
            }
            if(session) {
                /* LNS downstream, PPPoL2TP downstream is plain IP. */
                if(session->access_type == ACCESS_TYPE_PPPOE && session->l2tp_session) {
                    network_interface->stats.l2tp_data_tx += packets;
                    session->l2tp_session->tunnel->stats.data_tx += packets;
                    session->l2tp_session->stats.data_tx += packets;
                    if(stream->sub_type == BBL_SUB_TYPE_IPV4) {
                        session->l2tp_session->stats.data_ipv4_tx += packets;
                    }
                }
                if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                    switch(stream->sub_type) {
                        case BBL_SUB_TYPE_IPV4:
                            network_interface->stats.session_ipv4_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6:
                            network_interface->stats.session_ipv6_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6PD:
                            network_interface->stats.session_ipv6pd_tx += packets;
                            break;
                        default:
                            break;
                    }
                }
            }
        } else if(stream->tx_flags & STREAM_FLAG_A10NSP) {
            a10nsp_interface = stream->tx_a10nsp_interface;
            a10nsp_interface->stats.packets_tx += packets;
            a10nsp_interface->stats.bytes_tx += bytes;
            a10nsp_interface->stats.stream_tx += packets;
            if(session) {
                if(session->a10nsp_session) {
                    session->a10nsp_session->stats.packets_tx += packets;
                }
                if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                    switch(stream->sub_type) {
                        case BBL_SUB_TYPE_IPV4:
                            a10nsp_interface->stats.session_ipv4_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6:
                            a10nsp_interface->stats.session_ipv6_tx += packets;
                            break;
                        case BBL_SUB_TYPE_IPV6PD:
                            a10nsp_interface->stats.session_ipv6pd_tx += packets;
                            break;
                        default:
                            break;
                    }
                }
            }
        }
    }
}

static void
bbl_stream_rx_stats(bbl_stream_s *stream, uint64_t packets, uint64_t bytes, uint64_t loss)
{
    bbl_session_s *session = stream->session;
    bbl_access_interface_s *access_interface;
    bbl_network_interface_s *network_interface;
    bbl_a10nsp_interface_s *a10nsp_interface;
    void *rx_interface;
    uint16_t rx_type;

    if(packets == 0) return;
    rx_type = bbl_stream_rx_interface_get(stream, &rx_interface);
    if(rx_type == STREAM_FLAG_ACCESS) {
        access_interface = rx_interface;
        if(__atomic_load_n(&stream->rx_flags, __ATOMIC_ACQUIRE) & STREAM_FLAG_RX_SESSION) {
            /* RAW or session to session stream, counted by the receiving session. */
            session = bbl_session_get(__atomic_load_n(&stream->rx_session_id, __ATOMIC_RELAXED));
        }
        access_interface->stats.stream_rx += packets;
        access_interface->stats.stream_loss += loss;
        if(!stream->rx_fragments) {
            access_interface->stats.packets_rx += packets;
            access_interface->stats.bytes_rx += bytes;
        }
        if(session) {
            session->stats.packets_rx += packets;
            session->stats.bytes_rx += bytes;
            session->stats.accounting_packets_rx += packets;
            session->stats.accounting_bytes_rx += bytes;
            if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                switch(stream->sub_type) {
                    case BBL_SUB_TYPE_IPV4:
                        access_interface->stats.session_ipv4_rx += packets;
                        access_interface->stats.session_ipv4_loss += loss;
                        break;
                    case BBL_SUB_TYPE_IPV6:
                        access_interface->stats.session_ipv6_rx += packets;
                        access_interface->stats.session_ipv6_loss += loss;
                        break;
                    case BBL_SUB_TYPE_IPV6PD:
                        access_interface->stats.session_ipv6pd_rx += packets;
                        access_interface->stats.session_ipv6pd_loss += loss;
                        break;
                    default:
                        break;
                }
            }
        }
    } else if(rx_type == STREAM_FLAG_NETWORK) {
        network_interface = rx_interface;
        network_interface->stats.stream_rx += packets;
        network_interface->stats.stream_loss += loss;
        if(!stream->rx_fragments) {
            network_interface->stats.packets_rx += packets;
            network_interface->stats.bytes_rx += bytes;
        }
        if(session) {
            if(session->l2tp_session) {
                network_interface->stats.l2tp_data_rx += packets;
                session->l2tp_session->tunnel->stats.data_rx += packets;
                session->l2tp_session->stats.data_rx += packets;
                if(stream->sub_type == BBL_SUB_TYPE_IPV4) {
                    session->l2tp_session->stats.data_ipv4_rx += packets;
                }
            }
            if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                switch(stream->sub_type) {
                    case BBL_SUB_TYPE_IPV4:
                        network_interface->stats.session_ipv4_rx += packets;
                        network_interface->stats.session_ipv4_loss += loss;
                        break;
                    case BBL_SUB_TYPE_IPV6:
                        network_interface->stats.session_ipv6_rx += packets;
                        network_interface->stats.session_ipv6_loss += loss;
                        break;
                    case BBL_SUB_TYPE_IPV6PD:
                        network_interface->stats.session_ipv6pd_rx += packets;
                        network_interface->stats.session_ipv6pd_loss += loss;
                        break;
                    default:
                        break;
                }
            }
        }
    } else if(rx_type == STREAM_FLAG_A10NSP) {
        a10nsp_interface = rx_interface;
        a10nsp_interface->stats.packets_rx += packets;
        a10nsp_interface->stats.bytes_rx += bytes;
        a10nsp_interface->stats.stream_rx += packets;
        a10nsp_interface->stats.stream_loss += loss;
        if(session) {
            if(session->a10nsp_session) {
                session->a10nsp_session->stats.packets_rx += packets;
            }
            if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                switch(stream->sub_type) {
                    case BBL_SUB_TYPE_IPV4:
                        a10nsp_interface->stats.session_ipv4_rx += packets;
                        a10nsp_interface->stats.session_ipv4_loss += loss;
                        break;
                    case BBL_SUB_TYPE_IPV6:
                        a10nsp_interface->stats.session_ipv6_rx += packets;
                        a10nsp_interface->stats.session_ipv6_loss += loss;
                        break;
                    case BBL_SUB_TYPE_IPV6PD:
                        a10nsp_interface->stats.session_ipv6pd_rx += packets;
                        a10nsp_interface->stats.session_ipv6pd_loss += loss;
                        break;
                    default:
                        break;
                }
            }
        }
    }
}

static void
bbl_stream_rx_wrong_session(bbl_stream_s *stream) 
{
    bbl_access_interface_s *access_interface;
    void *rx_interface;
    uint32_t packets;
    uint32_t packets_delta;

    packets = stream->rx_wrong_session;
    packets_delta = packets - stream->last_sync_wrong_session;
    stream->last_sync_wrong_session = packets;

    if(bbl_stream_rx_interface_get(stream, &rx_interface) == STREAM_FLAG_ACCESS) {
        access_interface = rx_interface;
    } else if(stream->session) {
        /* No packet of this flow was received by the right session. */
        access_interface = stream->session->access_interface;
    } else {
        access_interface = NULL;
    }
    if(access_interface) {
        switch(stream->sub_type) {
            case BBL_SUB_TYPE_IPV4:
                access_interface->stats.session_ipv4_wrong_session += packets_delta;
                break;
            case BBL_SUB_TYPE_IPV6:
                access_interface->stats.session_ipv6_wrong_session += packets_delta;
                break;
            case BBL_SUB_TYPE_IPV6PD:
                access_interface->stats.session_ipv6pd_wrong_session += packets_delta;
                break;
            default:
                break;
        }
    }
}

static void
bbl_stream_setup_established(bbl_stream_s *stream)
{
    if(stream->setup) {
        if(stream->reverse) {
            if(stream->reverse->verified) {
                stream->reverse->setup = false;
                stream->setup = false;
            }
        } else {
            stream->setup = false;
        }
    }
}

static void
bbl_stream_verify(bbl_stream_s *stream, bbl_session_s *session)
{
    if(!stream->rx_first_seq) {
        return;
    }
    if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
        if(session) {
            stream->verified = true;
            bbl_stream_setup_established(stream);
            session->session_traffic.flows_verified++;
            g_ctx->stats.session_traffic_flows_verified++;
            if(g_ctx->stats.session_traffic_flows_verified == g_ctx->stats.session_traffic_flows) {
                LOG_NOARG(INFO, "ALL SESSION TRAFFIC FLOWS VERIFIED\n");
            }
        }
    } else {
        stream->verified = true;
        bbl_stream_setup_established(stream);
        g_ctx->stats.stream_traffic_flows_verified++;
        if(g_ctx->stats.stream_traffic_flows_verified == g_ctx->stats.stream_traffic_flows) {
            LOG_NOARG(INFO, "ALL STREAM TRAFFIC FLOWS VERIFIED\n");
        }
    }
    if(stream->verified && g_ctx->config.traffic_stop_verified) {
        stream->enabled = false;
    }
}

static void
bbl_stream_ctrl(bbl_stream_s *stream, struct timespec *now)
{
    bbl_session_s *session = stream->session;

    uint64_t packets;
    uint64_t loss;
    uint64_t packets_delta;
    uint64_t bytes_delta;
    uint64_t loss_delta;
    bool verify = false;

    if(unlikely(stream->tx_reset_pending) && !__atomic_load_n(&stream->reset, __ATOMIC_ACQUIRE)) {
        /* The TX thread has seen the reset. All packets sent before it,
         * also a packet in flight of the reset, have a sequence number
         * below tx_first_seq (flow_seq starts with 1 and is incremented
         * per packet sent), which RX rejects as sent before the reset. */
        stream->reset_packets_tx = stream->tx_first_seq - 1;
        stream->tx_reset_pending = false;
    }

    /* Calculate TX packets/bytes since last sync. */
    packets = stream->tx_packets;
    packets_delta = packets - stream->last_sync_packets_tx;
    if(packets_delta) {
        bytes_delta = packets_delta * stream->tx_len;
        stream->last_sync_packets_tx = packets;
        bbl_stream_tx_stats(stream, packets_delta, bytes_delta);
    }
    if(g_ctx->config.stream_rate_calc && stream->pps >= 1) {
        bbl_compute_stream_rate(stream->rate_packets_tx, packets, now);
    }
    if(unlikely(stream->type == BBL_TYPE_MULTICAST)) {
        return;
    }
    if(unlikely(stream->rx_wrong_session != stream->last_sync_wrong_session)) {
        /* Also if no packet was received by the right session. */
        bbl_stream_rx_wrong_session(stream);
    }
    /* Calculate RX packets/bytes since last sync. */
    packets = stream->rx_packets;
    packets_delta = packets - stream->last_sync_packets_rx;
    if(packets_delta) {
        bytes_delta = packets_delta * stream->rx_len;
        stream->last_sync_packets_rx = packets;
        /* Calculate RX loss since last sync. */
        loss = stream->rx_loss;
        loss_delta = loss - stream->last_sync_loss;
        stream->last_sync_loss = loss;
        bbl_stream_rx_stats(stream, packets_delta, bytes_delta, loss_delta);
        verify = true;
    }
    if(unlikely(stream->rx_reset_pending)) {
        if(__atomic_load_n(&stream->rx_flags, __ATOMIC_ACQUIRE) & STREAM_FLAG_RX_RESET) {
            /* Packets counted by the RX thread before it has seen the
             * reset are not verified (rx_first_seq not yet cleared). */
            verify = false;
        } else {
            /* Exclude packets received in flight of the reset. */
            stream->reset_packets_rx = stream->rx_reset_packets;
            stream->reset_loss = stream->rx_reset_loss;
            stream->rx_reset_pending = false;
            verify = true;
        }
    }
    if(unlikely(verify && !stream->verified)) {
        bbl_stream_verify(stream, session);
    }
    if(g_ctx->config.stream_rate_calc && stream->pps >= 1) {
        bbl_compute_stream_rate(stream->rate_packets_rx, packets, now);
    }
}

void
bbl_stream_final()
{
    bbl_stream_s *stream = g_ctx->stream_head;
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    while(stream) {
        bbl_stream_ctrl(stream, &now);
        stream = stream->next;
    }
}

/*
 * The label databases (LDP, BGP EVPN and L2VPN) are updated by the main
 * thread, so TX threads search them only with the label database lock,
 * which they only try to take to never block traffic. Entries are never
 * freed, only deactivated, and every change increments the entry version
 * after all other fields. Therefore the state and version of the current
 * entry are checked without lock for every packet, and all other fields
 * are read with lock only after a version change (packet rebuild).
 */
static bool
bbl_stream_ldp_lookup(bbl_stream_s *stream)
{
    ldp_db_entry_s *entry = stream->ldp_entry;
    /* Instance of link or targeted LDP on the interface. */
    ldp_instance_s *instance = stream->tx_network_interface->ldp_instance;
    ldp_db_entry_s *selected = NULL;
    uint32_t version;

    if(!instance) {
        return false;
    }
    /* Search the longest active prefix again only if an entry of the
     * instance was (de)activated since the last search (initially 0). */
    version = __atomic_load_n(&instance->db_version, __ATOMIC_ACQUIRE);
    if(unlikely(version != stream->ldp_lookup_version) &&
       pthread_rwlock_tryrdlock(&g_ctx->label_db_lock) == 0) {
        stream->ldp_lookup_version = version;
        if(stream->config->ipv4_ldp_lookup_address) {
            selected = ldb_db_lookup_ipv4(instance, stream->config->ipv4_ldp_lookup_address);
        } else if (*(uint64_t*)stream->config->ipv6_ldp_lookup_address) {
            selected = ldb_db_lookup_ipv6(instance, &stream->config->ipv6_ldp_lookup_address);
        }
        if(selected && selected != entry) {
            entry = selected;
            __atomic_store_n(&stream->ldp_entry, entry, __ATOMIC_RELAXED);
            /* Rebuild the packet with the label of the new entry. */
            stream->ldp_entry_version = entry->version - 1;
        }
        pthread_rwlock_unlock(&g_ctx->label_db_lock);
    }
    if(!entry || !__atomic_load_n(&entry->active, __ATOMIC_RELAXED)) {
        return false;
    }
    version = __atomic_load_n(&entry->version, __ATOMIC_ACQUIRE);
    if(version != stream->ldp_entry_version) {
        stream->ldp_entry_version = version;
        /* Free packet if LDP entry has changed. */
        if(stream->tx_buf) {
            free(stream->tx_buf);
            stream->tx_buf = NULL;
        }
    }
    return true;
}

/* Rebuild the stream packet if the resolved BGP route has changed. */
static void
bbl_stream_vpn_version(bbl_stream_s *stream, uint32_t version)
{
    if(version != stream->evpn_entry_version) {
        stream->evpn_entry_version = version;
        if(stream->tx_buf) {
            free(stream->tx_buf);
            stream->tx_buf = NULL;
        }
    }
}

/* Wait for the customer MAC learned from ARP, ND or ICMP echo (vpws-arp). */
static bool
bbl_stream_vpws_mac_ready(bbl_stream_s *stream)
{
    if(unlikely(stream->config->vpws_arp && !stream->config->destination_mac_overwrite)) {
        uint32_t version = __atomic_load_n(&stream->vpws_mac_version, __ATOMIC_ACQUIRE);
        if(version != stream->vpws_mac_tx_version) {
            stream->vpws_mac_tx_version = version;
            if(stream->tx_buf) {
                free(stream->tx_buf);
                stream->tx_buf = NULL;
            }
        }
        return version != 0;
    }
    return true;
}

/*
 * Keep using the current EVPN entry while usable, otherwise search
 * all sessions again, but only if any EVPN route has changed since
 * the last search. E-LAN streams flooded with the IMET label (unknown
 * unicast) search again for the MAC/IP route of the destination.
 *
 * The entry version is only taken over while the entry is usable, so
 * an unchanged version means still usable. The global EVPN version is
 * incremented before the entry version, so an unchanged global version
 * means that no entry has changed since the last search.
 */
static bool
bbl_stream_evpn_lookup(bbl_stream_s *stream)
{
    bbl_stream_config_s *config = stream->config;
    bgp_evpn_entry_s *entry = stream->evpn_entry;
    uint32_t lookup_version;
    bool unchanged;

    unchanged = entry && __atomic_load_n(&entry->version, __ATOMIC_ACQUIRE) == stream->evpn_entry_version;
    if(unchanged && entry->key.route_type != BGP_EVPN_ROUTE_IMET) {
        return bbl_stream_vpws_mac_ready(stream);
    }
    lookup_version = __atomic_load_n(&g_ctx->bgp_evpn_version, __ATOMIC_ACQUIRE);
    if(lookup_version == stream->evpn_lookup_version ||
       pthread_rwlock_tryrdlock(&g_ctx->label_db_lock) != 0) {
        return unchanged && bbl_stream_vpws_mac_ready(stream);
    }
    stream->evpn_lookup_version = lookup_version;
    if(!(entry && bbl_stream_evpn_usable(config, entry) &&
         entry->key.route_type != BGP_EVPN_ROUTE_IMET)) {
        entry = bbl_stream_evpn_resolve(config);
        if(entry && entry != stream->evpn_entry) {
            __atomic_store_n(&stream->evpn_entry, entry, __ATOMIC_RELAXED);
            stream->evpn_entry_version = entry->version - 1;
        }
    }
    if(entry) {
        bbl_stream_vpn_version(stream, entry->version);
    }
    pthread_rwlock_unlock(&g_ctx->label_db_lock);
    return entry && bbl_stream_vpws_mac_ready(stream);
}

/* Like bbl_stream_evpn_lookup for the label block of the remote CE. */
static bool
bbl_stream_l2vpn_lookup(bbl_stream_s *stream)
{
    bbl_stream_config_s *config = stream->config;
    bgp_l2vpn_entry_s *entry = stream->l2vpn_entry;
    uint32_t lookup_version;

    if(entry && __atomic_load_n(&entry->version, __ATOMIC_ACQUIRE) == stream->evpn_entry_version) {
        return bbl_stream_vpws_mac_ready(stream);
    }
    lookup_version = __atomic_load_n(&g_ctx->bgp_evpn_version, __ATOMIC_ACQUIRE);
    if(lookup_version == stream->evpn_lookup_version ||
       pthread_rwlock_tryrdlock(&g_ctx->label_db_lock) != 0) {
        return false;
    }
    stream->evpn_lookup_version = lookup_version;
    if(!(entry && bgp_l2vpn_usable(entry, config->bgp_l2vpn_local_ce_id))) {
        entry = bbl_stream_l2vpn_resolve(config);
        if(entry && entry != stream->l2vpn_entry) {
            __atomic_store_n(&stream->l2vpn_entry, entry, __ATOMIC_RELAXED);
            stream->evpn_entry_version = entry->version - 1;
        }
    }
    if(entry) {
        bbl_stream_vpn_version(stream, entry->version);
    }
    pthread_rwlock_unlock(&g_ctx->label_db_lock);
    return entry && bbl_stream_vpws_mac_ready(stream);
}

static bool
bbl_stream_can_send(bbl_stream_s *stream)
{
    if(likely(*(stream->endpoint) == ENDPOINT_ACTIVE)) {
        if(unlikely(stream->tx_flags & (STREAM_FLAG_LDP|STREAM_FLAG_EVPN))) {
            if(stream->tx_flags & STREAM_FLAG_EVPN) {
                if(stream->config->bgp_l2vpn) {
                    if(!bbl_stream_l2vpn_lookup(stream)) {
                        goto FREE;
                    }
                } else if(!bbl_stream_evpn_lookup(stream)) {
                    goto FREE;
                }
            }
            if(stream->tx_flags & STREAM_FLAG_LDP) {
                return bbl_stream_ldp_lookup(stream);
            }
            return true;
        }
        if(unlikely((stream->tx_flags & (STREAM_FLAG_DOWNSTREAM|STREAM_FLAG_NAT)) == (STREAM_FLAG_DOWNSTREAM|STREAM_FLAG_NAT))) {
            /* NAT enabled downstream streams need to wait for upstream 
             * packet to learn translated source IP and port. */
            if(stream->reverse && 
               stream->reverse->rx_source_ip && 
               stream->reverse->rx_source_port) {
                return true;
            }
        } else {
            return true;
        }
    }
FREE:
    /* Free packet if not ready to send. */
    if(stream->tx_buf) {
        free(stream->tx_buf);
        stream->tx_buf = NULL;
    }
    return false;
}

static void
bbl_stream_update_tcp(bbl_stream_s *stream)
{
    uint16_t  tcp_len = stream->tx_bbl_hdr_len + TCP_HDR_LEN_MIN;
    uint8_t  *tcp_buf = (uint8_t*)(stream->tx_buf + (stream->tx_len - tcp_len));
    uint16_t *checksum = (uint16_t*)(tcp_buf+16);

    if(stream->tcp_flags) {
        *(tcp_buf+13) = stream->tcp_flags & 0x3f;
    }

    *checksum = 0;
    if(stream->ipv6_src && stream->ipv6_dst) {
        *checksum = bbl_ipv6_tcp_checksum(stream->ipv6_src, stream->ipv6_dst, tcp_buf, tcp_len);
    } else {
        *checksum = bbl_ipv4_tcp_checksum(stream->ipv4_src, stream->ipv4_dst, tcp_buf, tcp_len);
    }
}

static void
bbl_stream_update_udp(bbl_stream_s *stream)
{
    uint16_t  udp_len = stream->tx_bbl_hdr_len + UDP_HDR_LEN;
    uint8_t  *udp_buf = (uint8_t*)(stream->tx_buf + (stream->tx_len - udp_len));
    uint16_t *checksum = (uint16_t*)(udp_buf+6);

    *checksum = 0;
    if(stream->ipv6_src && stream->ipv6_dst) {
        *checksum = bbl_ipv6_udp_checksum(stream->ipv6_src, stream->ipv6_dst, udp_buf, udp_len);
    } else {
        *checksum = bbl_ipv4_udp_checksum(stream->ipv4_src, stream->ipv4_dst, udp_buf, udp_len);
    }
}

static protocol_error_t
bbl_stream_io_send(bbl_stream_s *stream)
{
    struct timespec time_elapsed;
    bbl_session_s *session;
    io_handle_s *io = stream->io;
    uint8_t *ptr;
    bool build;

    if(unlikely(__atomic_load_n(&stream->reset, __ATOMIC_ACQUIRE))) {
        stream->tx_first_epoch = 0;
        stream->tx_first_seq = stream->flow_seq;
        stream->session_version = 0;
        if(stream->max_packets) {
            stream->max_packets = stream->tx_packets + stream->config->max_packets;
        }
        if(stream->config->setup_interval) {
            stream->setup = true;
        }
        /* Publish tx_first_seq with the handshake (see bbl_stream_ctrl). */
        __atomic_store_n(&stream->reset, false, __ATOMIC_RELEASE);
        return STREAM_WAIT;
    }

    if(unlikely(!stream->enabled)) {
        return STREAM_WAIT;
    }
    
    if(unlikely(!bbl_stream_can_send(stream))) {
        return WRONG_PROTOCOL_STATE;
    }
    
    /** Enforce optional stream packet limit ... */
    if(unlikely(stream->max_packets && stream->tx_packets >= stream->max_packets)) {
        return FULL;
    }

    /** Enforce optional stream traffic start delay ... */
    if(unlikely(stream->tx_packets == 0 && stream->config->start_delay)) {
        if(stream->wait_start.tv_sec) {
            timespec_sub(&time_elapsed, &io->timestamp, &stream->wait_start);
            if(time_elapsed.tv_sec <= stream->config->start_delay) {
                /** Wait ... */
                return STREAM_WAIT;
            } else {
                stream->wait_start.tv_sec = 0;
            }
        } else {
            /** Start wait window ... */
            stream->wait_start.tv_sec = io->timestamp.tv_sec;
            stream->wait_start.tv_nsec = io->timestamp.tv_nsec;
            return STREAM_WAIT;
        }
    }

    /** Enforce optional stream traffic setup interval ... */
    if(unlikely(stream->setup)) {
        if(stream->wait_start.tv_sec) {
            timespec_sub(&time_elapsed, &io->timestamp, &stream->wait_start);
            if(time_elapsed.tv_sec <= stream->config->setup_interval) {
                /** Wait ... */
                return STREAM_WAIT;
            }
        } 
        stream->wait_start.tv_sec = io->timestamp.tv_sec;
        stream->wait_start.tv_nsec = io->timestamp.tv_nsec;
    }
    
    session = stream->session;
    if(session && session->version != stream->session_version) {
        if(stream->tx_buf) {
            free(stream->tx_buf);
            stream->tx_buf = NULL;
        }
        stream->session_version = session->version;
    }
    /* tx_network_interface is a union member, valid for network streams only. */
    if((stream->tx_flags & STREAM_FLAG_NETWORK) && stream->tx_network_interface &&
       unlikely(stream->tx_network_interface->version != stream->network_version)) {
        /* Gateway MAC changed. */
        if(stream->tx_buf) {
            free(stream->tx_buf);
            stream->tx_buf = NULL;
        }
        stream->network_version = stream->tx_network_interface->version;
    }

    if(!stream->tx_buf) {
        if(unlikely(stream->tx_flags & (STREAM_FLAG_LDP|STREAM_FLAG_EVPN))) {
            /* Labels are read from the label databases. */
            if(pthread_rwlock_tryrdlock(&g_ctx->label_db_lock) != 0) {
                return STREAM_WAIT;
            }
            build = bbl_stream_build_packet(stream);
            pthread_rwlock_unlock(&g_ctx->label_db_lock);
        } else {
            build = bbl_stream_build_packet(stream);
        }
        if(!build) {
            LOG(ERROR, "Failed to build packet for stream %s\n", stream->config->name);
            return ENCODE_ERROR;
        }
    }

    /* Update BBL header fields */
    ptr = stream->tx_buf + stream->tx_len - 16;
    *(uint64_t*)ptr = stream->flow_seq; ptr += sizeof(uint64_t);
    *(uint32_t*)ptr = io->timestamp.tv_sec; ptr += sizeof(uint32_t);
    *(uint32_t*)ptr = io->timestamp.tv_nsec;
    if(stream->tx_flags & STREAM_FLAG_TCP) {
        bbl_stream_update_tcp(stream);
    } else if(g_ctx->config.stream_udp_checksum) {
        bbl_stream_update_udp(stream);
    }
    if(!stream->tx_first_epoch) {
        stream->tx_first_epoch = io->timestamp.tv_sec;
    }
    return PROTOCOL_SUCCESS;
}

/**
 * bbl_stream_io_stop
 *
 * @param io IO handle
 */
void
bbl_stream_io_stop(io_handle_s *io)
{
    io_bucket_s *io_bucket = io->bucket_head;
    while(io_bucket) {
        io_bucket->base = 0;
        io_bucket->stream_cur = NULL;
        io_bucket = io_bucket->next;
    }
}

/**
 * Advance the prefetch lookahead of the bucket by one stream.
 *
 * The lookahead stream (STREAM_TX_PREFETCH_DISTANCE ahead of the
 * current stream) was prefetched with the skip pointer of the
 * current stream, so its pointers to the session (endpoint), TX
 * buffer and skip stream can be read and prefetched now, long
 * before the stream is sent. Following the skip pointer instead
 * of the list avoids a chain of dependent cache misses.
 */
static inline void
bbl_stream_io_prefetch_next(io_bucket_s *io_bucket)
{
    bbl_stream_s *stream = io_bucket->stream_prefetch;
    bbl_stream_s *skip;
    if(stream) {
        __builtin_prefetch(stream->endpoint);
        if(stream->tx_buf) {
            __builtin_prefetch(stream->tx_buf);
            __builtin_prefetch(stream->tx_buf + stream->tx_len - 1, 1);
        }
        /* The skip pointer is only a hint and may be outdated
         * after list changes, but streams are never freed. */
        skip = stream->io_skip;
        if(skip) {
            __builtin_prefetch(&skip->tx_packets, 1);
            __builtin_prefetch(&skip->flow_seq, 1);
        }
        io_bucket->stream_prefetch = stream->io_next;
    }
}

/**
 * bbl_stream_io_send_iter
 *
 * @param io IO handle
 * @param now nsec timestamp (CLOCK_MONOTONIC)
 * @return stream or NULL if nothing to send
 */
bbl_stream_s *
bbl_stream_io_send_iter(io_handle_s *io, uint64_t now)
{
    io_bucket_s *io_bucket = io->bucket_cur;
    bbl_stream_s *stream;
    uint64_t min = now - g_ctx->config.stream_burst_ms;
    uint64_t expired;
    int i;
    while(io_bucket) {
        if(io_bucket->stream_cur) {
            stream = io_bucket->stream_cur;
        } else {
            stream = io_bucket->stream_head;
            io_bucket->stream_cur = stream;
            io_bucket->stream_prefetch = stream;
            for(i = 0; i < STREAM_TX_PREFETCH_DISTANCE; i++) {
                bbl_stream_io_prefetch_next(io_bucket);
            }
            if(io_bucket->base) {
                io_bucket->base += io_bucket->nsec;
                if(io_bucket->base < min) {
                    io_bucket->base = min;
                }
            } else {
                io_bucket->base = now;
            }
        }
        if(io_bucket->base >= now) {
            /* next bucket */
            io_bucket = io_bucket->next;
            if(!io_bucket) io_bucket = io->bucket_head;
            if(io_bucket == io->bucket_cur) return NULL;
            continue;
        }
        expired = now - io_bucket->base;
        while(stream) {
            if(stream->expired > expired) {
                io_bucket->stream_cur = stream;
                break;
            }
            bbl_stream_io_prefetch_next(io_bucket);
            if(bbl_stream_io_send(stream) == PROTOCOL_SUCCESS) {
                io_bucket->stream_cur = stream->io_next;
                io->bucket_cur = io_bucket;
                return stream;
            }
            stream = stream->io_next;
        }
        if(!stream) {
            if(io_bucket->stream_cur == io_bucket->stream_head) {
                /* We can reset bucket base if none of the streams 
                 * in the bucket is active. */
                io_bucket->base = 0;
            }
            io_bucket->stream_cur = NULL;
        }
        /* next bucket */
        io_bucket = io_bucket->next;
        if(!io_bucket) io_bucket = io->bucket_head;
        if(io_bucket == io->bucket_cur) return NULL;
    }
    return NULL;
}

void
bbl_stream_group_job(timer_s *timer)
{
    bbl_stream_group_s *group = timer->data;
    bbl_stream_s *stream = group->head;
    while(stream) {
        bbl_stream_ctrl(stream, timer->timestamp);
        stream = stream->group_next;
    }
}

static bbl_stream_group_s *
bbl_stream_group_init(double pps)
{
    time_t interval = 1;
    bbl_stream_group_s *group = calloc(1, sizeof(bbl_stream_group_s));
    group->pps = pps;
    if(pps < 1.0) {
        interval = 1.0 / pps;
    }
    timer_add_periodic(&g_ctx->timer_root, &group->timer, "Stream CTRL", 
                       interval, 0, group, &bbl_stream_group_job);
    group->timer->reset = false;
    return group;
}

static void
bbl_stream_add_group(bbl_stream_s *stream)
{
    bbl_stream_group_s **link = &g_ctx->stream_groups;
    bbl_stream_group_s *group = *link;
    while(group) {
        if(group->pps == stream->pps) {
            break;
        }
        link = &group->next;
        group = *link;
    }
    if(!group) {
        group = bbl_stream_group_init(stream->pps);
        group->next = g_ctx->stream_groups;
        g_ctx->stream_groups = group;
        link = &g_ctx->stream_groups;
    }
    stream->group = group;
    stream->group_next = group->head;

    group->head = stream;
    group->count++;
    if(group->count >= BBL_STREAM_GROUP_MAX) {
        /* Full groups are removed from the list, which therefore
         * holds at most one group per PPS. Otherwise every new
         * group would require to walk all full groups, which is
         * quadratic with millions of streams. */
        *link = group->next;
        group->next = NULL;
    }
}

static void
bbl_stream_select_io_lag(bbl_stream_s *stream)
{
    bbl_lag_s *lag = stream->tx_interface->lag;
    io_handle_s *io;
    io_handle_s *io_iter;

    stream->tx_flags |= STREAM_FLAG_LAG;
    if(lag->tx_threads) {
        /* Streams can be moved to any member. */
        stream->tx_flags |= STREAM_FLAG_THREADED;
    }
    stream->lag_next = lag->stream_head;
    lag->stream_head = stream;
    lag->stream_count++;

    if(lag->config->lacp_enable) {
        /* With LACP enabled, member interface will be selected
         * if LAG state becomes operational state UP. */
        return;
    }

    if(CIRCLEQ_EMPTY(&lag->lag_member_qhead)) {
        LOG(ERROR, "Failed to add stream %s to LAG %s (no member interfaces)\n", 
            stream->config->name, lag->interface->name);
        return;
    }
    /* Without LACP enabled, select the TX IO handle (thread) of the
     * active member interfaces with lowest PPS. Without active members,
     * the stream is distributed by bbl_lag_select once a member link
     * is up. */
    if(!lag->active_count) {
        return;
    }
    io = lag->active_list[0]->interface->io.tx;
    for(uint8_t i = 0; i < lag->active_count; i++) {
        for(io_iter = lag->active_list[i]->interface->io.tx; io_iter; io_iter = io_iter->next) {
            if(io_iter->stream_pps < io->stream_pps) {
                io = io_iter;
            }
        }
    }
    io_stream_add(io, stream);
}

static void
bbl_stream_select_io(bbl_stream_s *stream)
{
    io_handle_s *io = stream->tx_interface->io.tx;
    io_handle_s *io_iter = io;

    assert(io);
    while(io_iter) {
        if(io_iter->stream_pps < io->stream_pps) {
            io = io_iter;
        }
        io_iter = io_iter->next;
    }
    if(io->thread) {
        stream->tx_flags |= STREAM_FLAG_THREADED;
    }
    io_stream_add(io, stream);
}

static void
bbl_stream_add(bbl_stream_s *stream)
{
    bbl_stream_add_group(stream);
    if(stream->tx_interface->type == LAG_INTERFACE) {
        bbl_stream_select_io_lag(stream);
    } else {
        bbl_stream_select_io(stream);
    }
    stream->max_packets = stream->config->max_packets;
    if(stream->config->setup_interval) {
        stream->setup = true;
    }
    if(g_ctx->stream_head) {
        g_ctx->stream_tail->next = stream;
    } else {
        g_ctx->stream_head = stream;
    }
    g_ctx->stream_tail = stream;
    g_ctx->streams++;
    g_ctx->total_pps += stream->pps;
    if((stream->tx_flags & STREAM_FLAG_EVPN) && stream->config->vpws_arp) {
        if(!bbl_vpws_add(stream)) {
            LOG(ERROR, "Failed to add traffic stream %s to VPWS database\n", stream->config->name);
        }
    }
}

static bbl_stream_s *
bbl_stream_alloc(bbl_stream_config_s *config, uint8_t direction, double pps)
{
    bbl_stream_s *stream = aligned_alloc(CACHE_LINE_SIZE, sizeof(bbl_stream_s));
    if(!stream) {
        LOG(ERROR, "Failed to add stream %s (allocation failed)\n", config->name);
        return NULL;
    }
    memset(stream, 0x0, sizeof(bbl_stream_s));
    if(g_ctx->config.stream_rate_calc) {
        stream->rate_packets_rx = calloc(1, sizeof(bbl_rate_s));
        stream->rate_packets_tx = calloc(1, sizeof(bbl_rate_s));
    }
    stream->enabled = config->autostart;
    stream->endpoint = &g_endpoint;
    stream->flow_id = g_ctx->flow_id++;
    stream->flow_seq = 1;
    stream->tx_first_seq = 1;
    stream->config = config;
    stream->pps = pps;
    stream->type = BBL_TYPE_UNICAST;
    stream->sub_type = config->type;
    stream->direction = direction;
    return stream;
}

/* Iterate layer 4 ports for the next stream of this config.
 * A step of zero keeps the port fixed, which is the case for
 * internally generated configs without min/max (session traffic). */
static void
bbl_stream_config_port_iterate(bbl_stream_config_s *config)
{
    if(config->src_port_step) {
        if((config->src_port_max - config->src_port_step) < config->src_port) {
            config->src_port = config->src_port_min;
        } else {
            config->src_port += config->src_port_step;
        }
    }
    if(config->dst_port_step) {
        if((config->dst_port_max - config->dst_port_step) < config->dst_port) {
            config->dst_port = config->dst_port_min;
        } else {
            config->dst_port += config->dst_port_step;
        }
    }
}

/* Network interface of PPPoL2TP upstream streams, which is the selected
 * network interface or the network interface of the L2TP client group. */
static bbl_network_interface_s *
bbl_stream_pppol2tp_network_interface(bbl_session_s *session,
                                      bbl_network_interface_s *network_interface)
{
    bbl_l2tp_client_s *l2tp_client = g_ctx->config.l2tp_client;

    if(network_interface) {
        return network_interface;
    }
    while(l2tp_client) {
        if(l2tp_client->group_id == session->access_config->l2tp_client_group_id) {
            return bbl_network_interface_get(l2tp_client->network_interface);
        }
        l2tp_client = l2tp_client->next;
    }
    return NULL;
}

static bool
bbl_stream_session_add(bbl_stream_config_s *config, bbl_session_s *session)
{
    bbl_access_interface_s *access_interface = NULL;
    bbl_network_interface_s *network_interface = NULL;
    bbl_network_interface_s *l2tp_network_interface = NULL;
    bbl_a10nsp_interface_s *a10nsp_interface = NULL;
    bbl_stream_s *stream_up = NULL;
    bbl_stream_s *stream_down = NULL;

    assert(config);
    assert(session);

    access_interface = session->access_interface;
    /* *
     * The corresponding network/a01nsp interfaces will be selected
     * in the following order:
     * - network/a01nsp interface from stream section
     * - network/a01nsp interface from access interface section
     * - first network/a01nsp interface from interface section (default)
     */
    if(config->network_interface) {
        network_interface = bbl_network_interface_get(config->network_interface);
    } else if(config->a10nsp_interface) {
        a10nsp_interface = bbl_a10nsp_interface_get(config->a10nsp_interface);
    } else if(session->access_config->network_interface) {
        network_interface = bbl_network_interface_get(session->access_config->network_interface);
    } else if(session->access_config->a10nsp_interface) {
        a10nsp_interface = bbl_a10nsp_interface_get(session->access_config->a10nsp_interface);
    } else {
        network_interface = bbl_network_interface_get(NULL);
        if(!network_interface) {
            a10nsp_interface = bbl_a10nsp_interface_get(NULL);
        }
    }

    if(config->session_traffic && !(network_interface || a10nsp_interface)) {
        /* Skip session traffic if no network/a10nsp interface is found. */
        return true;
    }

    if(config->direction & BBL_DIRECTION_UP) {
        if(session->access_config->access_type == ACCESS_TYPE_PPPOL2TP) {
            /* PPPoL2TP upstream is sent through the L2TP tunnel, also if
             * downstream is sent from an A10NSP interface. */
            l2tp_network_interface = bbl_stream_pppol2tp_network_interface(session, network_interface);
            if(!l2tp_network_interface) {
                LOG(ERROR, "Failed to add stream %s (upstream) because PPPoL2TP requires a network interface\n", config->name);
                return false;
            }
        }
        if(config->type == BBL_SUB_TYPE_IPV4) {
            if(!(session->access_config->access_type == ACCESS_TYPE_PPPOL2TP ||
                 (network_interface && network_interface->ip.address) ||
                 config->ipv4_destination_address ||
                 config->ipv4_network_address ||
                 a10nsp_interface)) {
                LOG(ERROR, "Failed to add stream %s (upstream) because of missing IPv4 destination address\n", config->name);
                return false;
            }
        } else {
            if(!(session->access_config->access_type == ACCESS_TYPE_PPPOL2TP ||
                 (network_interface && *(uint64_t*)network_interface->ip6.address) ||
                 *(uint64_t*)config->ipv6_destination_address ||
                 *(uint64_t*)config->ipv6_network_address ||
                 a10nsp_interface)) {
                LOG(ERROR, "Failed to add stream %s (upstream) because of missing IPv6 destination address\n", config->name);
                return false;
            }
        }
        stream_up = bbl_stream_alloc(config, BBL_DIRECTION_UP, config->pps_upstream);
        if(!stream_up) {
            return false;
        }
        if(config->session_traffic) {
            stream_up->tx_flags |= STREAM_FLAG_SESSION_TRAFFIC;
        }
        stream_up->session = session;
        switch(stream_up->sub_type) {
            case BBL_SUB_TYPE_IPV4:
                stream_up->endpoint = &(session->endpoint.ipv4);
                if(config->nat) {
                    stream_up->tx_flags |= STREAM_FLAG_NAT;
                    stream_up->rx_flags |= STREAM_FLAG_RX_NAT;
                }
                break;
            case BBL_SUB_TYPE_IPV6:
                stream_up->endpoint = &(session->endpoint.ipv6);
                break;
            case BBL_SUB_TYPE_IPV6PD:
                stream_up->endpoint = &(session->endpoint.ipv6pd);
                break;
            default:
                break;
        }
        if(stream_up->config->raw_tcp) {
            stream_up->tx_flags |= STREAM_FLAG_TCP;
        }
        if(session->access_type == ACCESS_TYPE_PPPOL2TP) {
            /* PPPoL2TP upstream goes through the L2TP tunnel's network interface */
            stream_up->tx_flags |= (STREAM_FLAG_NETWORK|STREAM_FLAG_UPSTREAM);
            stream_up->tx_network_interface = l2tp_network_interface;
            stream_up->tx_interface = l2tp_network_interface->interface;
        } else {
            stream_up->tx_flags |= (STREAM_FLAG_ACCESS|STREAM_FLAG_UPSTREAM);
            stream_up->tx_access_interface = access_interface;
            stream_up->tx_interface = access_interface->interface;
        }
        if(session->streams.tail) {
            session->streams.tail->session_next = stream_up;
        } else {
            session->streams.head = stream_up;
        }
        session->streams.tail = stream_up;
        bbl_stream_add(stream_up);
        if(stream_up->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
            g_ctx->stats.session_traffic_flows++;
            session->session_traffic.flows++;
            LOG(DEBUG, "Session traffic stream %s (upstream) added to %s (access) with %0.2lf PPS\n", 
                config->name, access_interface->name, stream_up->pps);
        } else {
            g_ctx->stats.stream_traffic_flows++;
            LOG(DEBUG, "Traffic stream %s (upstream) added to %s (access) with %0.2lf PPS\n", 
                config->name, access_interface->name, stream_up->pps);
        }
    }
    if(config->direction & BBL_DIRECTION_DOWN) {
        stream_down = bbl_stream_alloc(config, BBL_DIRECTION_DOWN, config->pps);
        if(!stream_down) {
            return false;
        }
        stream_down->session = session;
        switch(stream_down->sub_type) {
            case BBL_SUB_TYPE_IPV4:
                stream_down->endpoint = &session->endpoint.ipv4;
                if(config->nat) {
                    stream_down->tx_flags |= STREAM_FLAG_NAT;
                }
                break;
            case BBL_SUB_TYPE_IPV6:
                stream_down->endpoint = &session->endpoint.ipv6;
                break;
            case BBL_SUB_TYPE_IPV6PD:
                stream_down->endpoint = &session->endpoint.ipv6pd;
                break;
            default:
                break;
        }
        if(stream_down->config->raw_tcp) {
            stream_down->tx_flags |= STREAM_FLAG_TCP;
        }
        if(config->session_traffic) {
            stream_down->tx_flags |= STREAM_FLAG_SESSION_TRAFFIC;
        }
        if(session->streams.tail) {
            session->streams.tail->session_next = stream_down;
        } else {
            session->streams.head = stream_down;
        }
        session->streams.tail = stream_down;
        if(network_interface) {
            stream_down->tx_flags |= (STREAM_FLAG_NETWORK|STREAM_FLAG_DOWNSTREAM);
            stream_down->tx_network_interface = network_interface;
            stream_down->tx_interface = network_interface->interface;
            if(config->ipv4_ldp_lookup_address || 
               *(uint64_t*)stream_down->config->ipv6_ldp_lookup_address) {
                stream_down->tx_flags |= STREAM_FLAG_LDP;
            }
            if(config->bgp_evpn || config->bgp_l2vpn) {
                stream_down->tx_flags |= STREAM_FLAG_EVPN;
            }
            bbl_stream_add(stream_down);
            if(stream_down->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                g_ctx->stats.session_traffic_flows++;
                session->session_traffic.flows++;
                LOG(DEBUG, "Session traffic stream %s (downstream) added to %s (network) with %0.2lf PPS\n", 
                    config->name, network_interface->name, stream_down->pps);
            } else {
                g_ctx->stats.stream_traffic_flows++;
                LOG(DEBUG, "Traffic stream %s (downstream) added to %s (network) with %0.2lf PPS\n", 
                    config->name, network_interface->name, stream_down->pps);
            }
        } else if(a10nsp_interface) {
            stream_down->tx_flags |= (STREAM_FLAG_A10NSP|STREAM_FLAG_DOWNSTREAM);
            stream_down->tx_a10nsp_interface = a10nsp_interface;
            stream_down->tx_interface = a10nsp_interface->interface;
            bbl_stream_add(stream_down);
            if(stream_down->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                g_ctx->stats.session_traffic_flows++;
                session->session_traffic.flows++;
                LOG(DEBUG, "Session traffic stream %s (downstream) added to %s (a10nsp) with %0.2lf PPS\n", 
                    config->name, a10nsp_interface->name, stream_down->pps);
            } else {
                g_ctx->stats.stream_traffic_flows++;
                LOG(DEBUG, "Traffic stream %s (downstream) added to %s (a10nsp) with %0.2lf PPS\n", 
                    config->name, a10nsp_interface->name, stream_down->pps);
            }
        } else {
            LOG(ERROR, "Failed to add stream %s (downstream) because of missing interface\n", config->name);
            return false;
        }
    }
    if(stream_up) {
        stream_up->src_port = config->src_port;
        stream_up->dst_port = config->dst_port;
    }
    if(stream_up && stream_down) {
        stream_up->reverse = stream_down;
        stream_down->reverse = stream_up;
        stream_down->src_port = stream_up->dst_port;
        stream_down->dst_port = stream_up->src_port;
    } else if(stream_down) {
        stream_down->src_port = config->src_port;
        stream_down->dst_port = config->dst_port;
    }
    bbl_stream_config_port_iterate(config);
    return true;
}

bool
bbl_stream_session_init(bbl_session_s *session)
{
    bbl_stream_config_s *config;

    /** Add session traffic ... */
    if(g_ctx->config.stream_config_session_ipv4_up && session->endpoint.ipv4) {
        if(!bbl_stream_session_add(g_ctx->config.stream_config_session_ipv4_up, session)) {
            return false;
        }
        session->session_traffic.ipv4_up = session->streams.tail;
    }
    if(g_ctx->config.stream_config_session_ipv4_down && session->endpoint.ipv4) {
        if(!bbl_stream_session_add(g_ctx->config.stream_config_session_ipv4_down, session)) {
            return false;
        }
        session->session_traffic.ipv4_down = session->streams.tail;
    }
    if(g_ctx->config.stream_config_session_ipv6_up && session->endpoint.ipv6) {
        if(!bbl_stream_session_add(g_ctx->config.stream_config_session_ipv6_up, session)) {
            return false;
        }
        session->session_traffic.ipv6_up = session->streams.tail;
    }
    if(g_ctx->config.stream_config_session_ipv6_down && session->endpoint.ipv6) {
        if(!bbl_stream_session_add(g_ctx->config.stream_config_session_ipv6_down, session)) {
            return false;
        }
        session->session_traffic.ipv6_down = session->streams.tail;
    }
    if(g_ctx->config.stream_config_session_ipv6pd_up && session->endpoint.ipv6pd) {
        if(!bbl_stream_session_add(g_ctx->config.stream_config_session_ipv6pd_up, session)) {
            return false;
        }
        session->session_traffic.ipv6pd_up = session->streams.tail;
    }
    if(g_ctx->config.stream_config_session_ipv6pd_down && session->endpoint.ipv6pd) {
        if(!bbl_stream_session_add(g_ctx->config.stream_config_session_ipv6pd_down, session)) {
            return false;
        }
        session->session_traffic.ipv6pd_down = session->streams.tail;
    }

    /** Add streams of corresponding stream-group-id */
    if(session->streams.group_id) {
        config = g_ctx->config.stream_config;
        while(config) {
            if(config->stream_group_id == session->streams.group_id) {
                for(int i=0; i < config->count; i++) {
                    if(!bbl_stream_session_add(config, session)) {
                        return false;
                    }
                }
            }
            config = config->next;
        }
    }

    return true;
}

bool
bbl_stream_init() {

    bbl_stream_config_s *config;
    bbl_stream_s *stream;

    bbl_network_interface_s *network_interface;
    int i;

    uint32_t group;
    uint32_t source;

    /* Add RAW streams */
    config = g_ctx->config.stream_config;
    while(config) {
        if(config->stream_group_id == 0) {
            network_interface = bbl_network_interface_get(config->network_interface);
            if(!network_interface) {
                LOG(ERROR, "Failed to add RAW stream %s because of missing network interface\n", config->name);
                return false;
            }

            if(config->direction & BBL_DIRECTION_DOWN) {
                for(int i=0; i < config->count; i++) {
                    stream = bbl_stream_alloc(config, BBL_DIRECTION_DOWN, config->pps);
                    if(!stream) {
                        return false;
                    }
                    if(config->type == BBL_SUB_TYPE_IPV4) {
                        /* All IPv4 multicast addresses start with 1110 */
                        if((config->ipv4_destination_address & htobe32(0xf0000000)) == htobe32(0xe0000000)) {
                            stream->enabled = true;
                            stream->endpoint = &(g_ctx->multicast_endpoint);
                            stream->type = BBL_TYPE_MULTICAST;
                        }
                    }
                    stream->tx_flags |= (STREAM_FLAG_NETWORK|STREAM_FLAG_DOWNSTREAM);
                    stream->tx_network_interface = network_interface;
                    stream->tx_interface = network_interface->interface;
                    if(config->ipv4_ldp_lookup_address || 
                       *(uint64_t*)stream->config->ipv6_ldp_lookup_address) {
                        stream->tx_flags |= STREAM_FLAG_LDP;
                    }
                    if(config->bgp_evpn || config->bgp_l2vpn) {
                        stream->tx_flags |= STREAM_FLAG_EVPN;
                    }
                    if(config->raw_tcp) {
                        stream->tx_flags |= STREAM_FLAG_TCP;
                    }

                    stream->src_port = config->src_port;
                    stream->dst_port = config->dst_port;

                    bbl_stream_config_port_iterate(config);

                    bbl_stream_add(stream);
                    if(stream->type == BBL_TYPE_MULTICAST) {
                        LOG(DEBUG, "RAW multicast traffic stream %s added to %s with %0.2lf PPS\n", 
                            config->name, network_interface->name, stream->pps);
                    } else {
                        g_ctx->stats.stream_traffic_flows++;
                        LOG(DEBUG, "RAW traffic stream %s added to %s with %0.2lf PPS\n", 
                            config->name, network_interface->name, stream->pps);
                    }
                    g_ctx->stats.raw_traffic_flows++;
                }
            }
        }
        config = config->next;
    }

    /* Add autogenerated multicast streams */
    if(g_ctx->config.send_multicast_traffic && g_ctx->config.igmp_group_count) {
        network_interface = bbl_network_interface_get(g_ctx->config.multicast_traffic_network_interface);
        if(!network_interface) {
            LOG_NOARG(ERROR, "Failed to add autogenerated multicast streams because of missing network interface\n");
            return false;
        }

        for(i = 0; i < g_ctx->config.igmp_group_count; i++) {
            group = be32toh(g_ctx->config.igmp_group) + i * be32toh(g_ctx->config.igmp_group_iter);
            if(g_ctx->config.igmp_source) {
                source = g_ctx->config.igmp_source;
            } else {
                source = network_interface->ip.address;
            }
            group = htobe32(group);

            config = calloc(1, sizeof(bbl_stream_config_s));
            config->next = g_ctx->config.stream_config_multicast;
            g_ctx->config.stream_config_multicast = config;

            config->name = (char*)g_multicast_traffic;
            config->autostart = true;
            config->type = BBL_SUB_TYPE_IPV4;
            config->direction = BBL_DIRECTION_DOWN;
            config->ttl = BBL_DEFAULT_TTL;
            config->pps = g_ctx->config.multicast_traffic_pps;
            config->dst_port = BBL_UDP_PORT;
            config->src_port = BBL_UDP_PORT;
            config->length = g_ctx->config.multicast_traffic_len;
            config->priority = g_ctx->config.multicast_traffic_tos;
            config->ipv4_destination_address = group;
            config->ipv4_network_address = source;

            stream = bbl_stream_alloc(config, BBL_DIRECTION_DOWN, config->pps);
            if(!stream) {
                return false;
            }
            stream->endpoint = &(g_ctx->multicast_endpoint);
            stream->type = BBL_TYPE_MULTICAST;
            stream->tx_flags |= (STREAM_FLAG_NETWORK|STREAM_FLAG_DOWNSTREAM);
            stream->tx_network_interface = network_interface;
            stream->tx_interface = network_interface->interface;
            bbl_stream_add(stream);
            LOG(DEBUG, "Autogenerated multicast traffic stream added to %s with %0.2lf PPS\n", 
                network_interface->name, stream->pps);
        }
    }

    /* Add session traffic stream configurations */
    if(g_ctx->config.session_traffic_ipv4_pps) {
        /* Upstream */
        config = calloc(1, sizeof(bbl_stream_config_s));
        config->name = (char*)g_session_traffic_ipv4;
        config->autostart = true;
        config->stream_group_id = UINT16_MAX;
        config->type = BBL_SUB_TYPE_IPV4;
        config->direction = BBL_DIRECTION_UP;
        config->ttl = BBL_DEFAULT_TTL;
        config->session_traffic = true;
        config->pps = g_ctx->config.session_traffic_ipv4_pps;
        config->pps_upstream = config->pps;
        config->dst_port = BBL_UDP_PORT;
        config->src_port = BBL_UDP_PORT;
        config->ipv4_network_address = g_ctx->config.session_traffic_ipv4_address;
        g_ctx->config.stream_config_session_ipv4_up = config;
        /* Downstream */
        config = calloc(1, sizeof(bbl_stream_config_s));
        config->name = (char*)g_session_traffic_ipv4;
        config->autostart = true;
        config->stream_group_id = UINT16_MAX;
        config->type = BBL_SUB_TYPE_IPV4;
        config->direction = BBL_DIRECTION_DOWN;
        config->ttl = BBL_DEFAULT_TTL;
        config->session_traffic = true;
        config->pps = g_ctx->config.session_traffic_ipv4_pps;
        config->pps_upstream = config->pps;
        config->dst_port = BBL_UDP_PORT;
        config->src_port = BBL_UDP_PORT;
        config->ipv4_network_address = g_ctx->config.session_traffic_ipv4_address;
        if(g_ctx->config.session_traffic_ipv4_label) {
            config->tx_mpls1 = true;
            config->tx_mpls1_label = g_ctx->config.session_traffic_ipv4_label;
            config->tx_mpls1_ttl = 255;
        }
        g_ctx->config.stream_config_session_ipv4_down = config;
    }
    if(g_ctx->config.session_traffic_ipv6_pps) {
        /* Upstream */
        config = calloc(1, sizeof(bbl_stream_config_s));
        config->name = (char*)g_session_traffic_ipv6;
        config->autostart = true;
        config->stream_group_id = UINT16_MAX;
        config->type = BBL_SUB_TYPE_IPV6;
        config->direction = BBL_DIRECTION_UP;
        config->ttl = BBL_DEFAULT_TTL;
        config->session_traffic = true;
        config->pps = g_ctx->config.session_traffic_ipv6_pps;
        config->pps_upstream = config->pps;
        config->dst_port = BBL_UDP_PORT;
        config->src_port = BBL_UDP_PORT;
        memcpy(config->ipv6_network_address, g_ctx->config.session_traffic_ipv6_address, IPV6_ADDR_LEN);
        g_ctx->config.stream_config_session_ipv6_up = config;
        /* Downstream */
        config = calloc(1, sizeof(bbl_stream_config_s));
        config->name = (char*)g_session_traffic_ipv6;
        config->autostart = true;
        config->stream_group_id = UINT16_MAX;
        config->type = BBL_SUB_TYPE_IPV6;
        config->direction = BBL_DIRECTION_DOWN;
        config->ttl = BBL_DEFAULT_TTL;
        config->session_traffic = true;
        config->pps = g_ctx->config.session_traffic_ipv6_pps;
        config->pps_upstream = config->pps;
        config->dst_port = BBL_UDP_PORT;
        config->src_port = BBL_UDP_PORT;
        memcpy(config->ipv6_network_address, g_ctx->config.session_traffic_ipv6_address, IPV6_ADDR_LEN);
        if(g_ctx->config.session_traffic_ipv6_label) {
            config->tx_mpls1 = true;
            config->tx_mpls1_label = g_ctx->config.session_traffic_ipv6_label;
            config->tx_mpls1_ttl = 255;
        }
        g_ctx->config.stream_config_session_ipv6_down = config;
    }
    if(g_ctx->config.session_traffic_ipv6pd_pps) {
        /* Upstream */
        config = calloc(1, sizeof(bbl_stream_config_s));
        config->name = (char*)g_session_traffic_ipv6pd;
        config->autostart = true;
        config->stream_group_id = UINT16_MAX;
        config->type = BBL_SUB_TYPE_IPV6PD;
        config->direction = BBL_DIRECTION_UP;
        config->ttl = BBL_DEFAULT_TTL;
        config->session_traffic = true;
        config->pps = g_ctx->config.session_traffic_ipv6pd_pps;
        config->pps_upstream = config->pps;
        config->dst_port = BBL_UDP_PORT;
        config->src_port = BBL_UDP_PORT;
        memcpy(config->ipv6_network_address, g_ctx->config.session_traffic_ipv6_address, IPV6_ADDR_LEN);
        g_ctx->config.stream_config_session_ipv6pd_up = config;
        /* Downstream */
        config = calloc(1, sizeof(bbl_stream_config_s));
        config->name = (char*)g_session_traffic_ipv6pd;
        config->autostart = true;
        config->stream_group_id = UINT16_MAX;
        config->type = BBL_SUB_TYPE_IPV6PD;
        config->direction = BBL_DIRECTION_DOWN;
        config->ttl = BBL_DEFAULT_TTL;
        config->session_traffic = true;
        config->pps = g_ctx->config.session_traffic_ipv6pd_pps;
        config->pps_upstream = config->pps;
        config->dst_port = BBL_UDP_PORT;
        config->src_port = BBL_UDP_PORT;
        memcpy(config->ipv6_network_address, g_ctx->config.session_traffic_ipv6_address, IPV6_ADDR_LEN);
        if(g_ctx->config.session_traffic_ipv6_label) {
            config->tx_mpls1 = true;
            config->tx_mpls1_label = g_ctx->config.session_traffic_ipv6_label;
            config->tx_mpls1_ttl = 255;
        }
        g_ctx->config.stream_config_session_ipv6pd_down = config;
    }
    return true;
}

void
bbl_stream_reset(bbl_stream_s *stream)
{
    if(!stream) return;
    if(stream->reset) return;
    stream->tx_first_seq = UINT64_MAX;

    /* Taken again from tx_first_seq once the TX thread has seen
     * the reset, which may be in the middle of sending a packet. */
    stream->reset_packets_tx = stream->tx_packets;
    stream->tx_reset_pending = true;
    stream->reset_packets_rx = stream->rx_packets;
    stream->reset_loss = stream->rx_loss;

    stream->rx_len = 0;
    stream->rx_fragments = 0;
    stream->rx_fragment_offset = 0;
    stream->rx_ttl = 0;
    stream->rx_priority = 0;
    stream->rx_outer_vlan_pbit = 0;
    stream->rx_inner_vlan_pbit = 0;
    stream->rx_mpls1 = false;
    stream->rx_mpls1_exp = 0;
    stream->rx_mpls1_ttl = 0;
    stream->rx_mpls1_label = 0;
    stream->rx_mpls2 = false;
    stream->rx_mpls2_exp = 0;
    stream->rx_mpls2_ttl = 0;
    stream->rx_mpls2_label = 0;
    stream->rx_vxlan = false;
    stream->rx_vxlan_vni = 0;
    stream->rx_source_ip = 0;
    stream->rx_source_port = 0;
    stream->rx_wrong_session = 0;
    stream->last_sync_wrong_session = 0;
    stream->rx_interface_changes = 0;
    stream->rx_interface_changed_epoch = 0;
    stream->rx_session_changes = 0;
    stream->rx_session_changed_epoch = 0;
    if(stream->rate_packets_tx) {
        stream->rate_packets_tx->avg_max = 0;
    }
    if(stream->rate_packets_rx) {
        stream->rate_packets_rx->avg_max = 0;
    }
    stream->verified = false;
    /* The RX thread owns its sequence state, counters and delays: it
     * clears them and takes the reset snapshot with the next packet of
     * this flow (bbl_stream_rx_reset), so that packets in flight of the
     * reset are not counted after it (see bbl_stream_ctrl). The snapshot
     * above is used until then. */
    stream->rx_reset_pending = true;
    __atomic_fetch_or(&stream->rx_flags, STREAM_FLAG_RX_RESET, __ATOMIC_SEQ_CST);
    __atomic_store_n(&stream->reset, true, __ATOMIC_RELEASE);
}

/**
 * The RX sequence state and delays are cleared by the RX thread with
 * the next packet of the flow after a reset (bbl_stream_rx_reset).
 * Until then, the values from before the reset must not be shown,
 * e.g. for a stream that is stopped and receives nothing more.
 *
 * @param stream stream
 * @return true if the RX thread has not yet seen the reset
 */
bool
bbl_stream_rx_reset_pending(bbl_stream_s *stream)
{
    return __atomic_load_n(&stream->rx_flags, __ATOMIC_ACQUIRE) & STREAM_FLAG_RX_RESET;
}

const char *
stream_type_string(bbl_stream_s *stream)
{
    switch(stream->type) {
        case BBL_TYPE_UNICAST: return "unicast";
        case BBL_TYPE_MULTICAST: return "multicast";
        default: return "invalid";
    }
}

const char *
stream_sub_type_string(bbl_stream_s *stream)
{
    switch(stream->sub_type) {
        case BBL_SUB_TYPE_IPV4: return "ipv4";
        case BBL_SUB_TYPE_IPV6: return "ipv6";
        case BBL_SUB_TYPE_IPV6PD: return "ipv6pd";
        default: return "invalid";
    }
}

static void
bbl_stream_rx_nat(bbl_ethernet_header_s *eth, bbl_stream_s *stream)
{
    bbl_ipv4_s *ipv4 = (bbl_ipv4_s*)eth->next;
    bbl_udp_s *udp = NULL;
    if(ipv4->protocol == PROTOCOL_IPV4_UDP || ipv4->protocol == PROTOCOL_IPV4_TCP) {
        udp = (bbl_udp_s*)ipv4->next;
        if(stream->rx_source_ip != ipv4->src || stream->rx_source_port != udp->src) {
            /* Translated IP or port has changed. */
            stream->rx_source_ip = ipv4->src;
            stream->rx_source_port = udp->src;
            if(stream->reverse) {
                /* This triggers to rebuild the packet with new IP and port. */
                stream->reverse->session_version = 0;
            }
        }
    }
}

/**
 * bbl_stream_vpws_send
 *
 * Send a customer frame (e.g. ARP reply) within the EVPN VPWS,
 * E-LAN or L2VPN service of the given network stream, using the
 * same labels, control word and customer VLAN tags as the stream.
 *
 * @param stream EVPN VPWS, E-LAN or L2VPN network stream
 * @param inner customer ethernet frame
 * @return true if queued
 */
bool
bbl_stream_vpws_send(bbl_stream_s *stream, bbl_ethernet_header_s *inner)
{
    bbl_stream_config_s *config = stream->config;
    bbl_network_interface_s *network_interface = stream->tx_network_interface;
    bgp_evpn_entry_s *entry;
    bgp_l2vpn_entry_s *l2vpn_entry;
    ldp_db_entry_s *ldp_entry;
    bbl_stream_vpn_s vpn = {0};

    bbl_ethernet_header_s eth = {0};
    bbl_mpls_s mpls1 = {0};
    bbl_mpls_s mpls2 = {0};
    bbl_stream_vxlan_s vxlan;

    if(!network_interface) {
        return false;
    }
    if(config->bgp_l2vpn) {
        l2vpn_entry = bbl_stream_l2vpn_resolve(config);
        if(!l2vpn_entry) {
            return false;
        }
        bbl_stream_vpn_l2vpn(config, l2vpn_entry, &vpn);
    } else {
        entry = bbl_stream_evpn_resolve(config);
        if(!entry) {
            return false;
        }
        bbl_stream_vpn_evpn(config, entry, &vpn);
    }
    ldp_entry = __atomic_load_n(&stream->ldp_entry, __ATOMIC_RELAXED);
    if((stream->tx_flags & STREAM_FLAG_LDP) && !(ldp_entry && ldp_entry->active)) {
        /* Transport label not resolved or withdrawn. */
        return false;
    }

    if(stream->sub_type == BBL_SUB_TYPE_IPV4) {
        eth.dst = network_interface->gateway_mac;
    } else {
        eth.dst = network_interface->gateway6_mac;
    }
    eth.src = network_interface->mac;
    eth.vlan_outer = network_interface->vlan;
    eth.vlan_outer_priority = config->vlan_priority;
    eth.vlan_inner = network_interface->inner_vlan;
    eth.vlan_inner_priority = config->vlan_inner_priority;
    eth.qinq = network_interface->qinq;
    eth.type = ETH_TYPE_ETH;
    eth.next = inner;
    eth.mpls_cw = vpn.cw;
    bbl_stream_network_labels(stream, &vpn, &eth, &mpls1, &mpls2);

    inner->src = network_interface->mac;
    inner->mpls = NULL;
    inner->vlan_outer = config->vpws_vlan;
    inner->vlan_outer_priority = config->vpws_vlan_priority;
    inner->vlan_inner = config->vpws_inner_vlan;
    inner->vlan_inner_priority = config->vpws_inner_vlan_priority;
    inner->vlan_three = 0;
    inner->qinq = config->vpws_qinq;

    if(vpn.vxlan) {
        return bbl_txq_to_buffer(network_interface->txq,
                                 bbl_stream_vxlan_encap(stream, network_interface, &vpn, &vxlan, inner)) == BBL_TXQ_OK;
    }
    return bbl_txq_to_buffer(network_interface->txq, &eth) == BBL_TXQ_OK;
}

/* MAC address compare inlined (memcmp with length 6 is a library call). */
static inline bool
bbl_stream_mac_equal(const uint8_t *a, const uint8_t *b)
{
    uint32_t a4, b4;
    uint16_t a2, b2;
    memcpy(&a4, a, sizeof(a4));
    memcpy(&b4, b, sizeof(b4));
    memcpy(&a2, a + 4, sizeof(a2));
    memcpy(&b2, b + 4, sizeof(b2));
    return a4 == b4 && a2 == b2;
}

/* Reset requested by the main thread (see bbl_stream_reset), the sequence
 * state is cleared here as the RX thread would otherwise store the sequence
 * number of a packet received in flight of the reset after the main thread
 * cleared it. Packets sent before the reset are then rejected by the first
 * sequence number check. */
static void __attribute__((noinline))
bbl_stream_rx_reset(bbl_stream_s *stream)
{
    stream->rx_reset_packets = stream->rx_packets;
    stream->rx_reset_loss = stream->rx_loss;
    stream->rx_first_seq = 0;
    stream->rx_last_seq = 0;
    stream->rx_wrong_order = 0;
    stream->rx_min_delay_us = 0;
    stream->rx_max_delay_us = 0;
    __atomic_fetch_and(&stream->rx_flags, (uint16_t)~STREAM_FLAG_RX_RESET, __ATOMIC_RELEASE);
}

/* Session of a client MAC address received on an access interface,
 * the session-id is mapped into the last 3 bytes of the client MAC. */
static bbl_session_s *
bbl_stream_rx_session_get(uint8_t *dst)
{
    bbl_session_s *session = bbl_session_get(dst[3] << 16 | dst[4] << 8 | dst[5]);
    if(!session ||
       session->session_state == BBL_TERMINATED ||
       session->session_state == BBL_IDLE ||
       !bbl_stream_mac_equal(session->client_mac, dst)) {
        return NULL;
    }
    return session;
}

/* RAW or session to session stream received by another session than before. */
static bool __attribute__((noinline))
bbl_stream_rx_session_change(bbl_stream_s *stream, bbl_ethernet_header_s *eth)
{
    bbl_session_s *session = bbl_stream_rx_session_get(eth->dst);
    if(!session) {
        return false;
    }
    if(stream->rx_session_changes < UINT8_MAX) {
        stream->rx_session_changes++;
    }
    stream->rx_session_changed_epoch = eth->timestamp.tv_sec;
    memcpy(stream->rx_session_mac, session->client_mac, ETH_ADDR_LEN);
    __atomic_store_n(&stream->rx_session_id, session->session_id, __ATOMIC_RELAXED);
    return true;
}

bbl_stream_s *
bbl_stream_rx(bbl_ethernet_header_s *eth, uint8_t *mac)
{
    bbl_bbl_s *bbl = eth->bbl;
    bbl_stream_s *stream;
    bbl_stream_config_s *config;
    bbl_session_s *session;
    bbl_mpls_s *mpls;

    uint64_t loss = 0;
    uint64_t flow_seq;
    uint64_t rx_last_seq;
    uint16_t rx_flags;
    static bool log_loss = true;

    if(!(bbl && bbl->type == BBL_TYPE_UNICAST)) {
        return NULL;
    }

    stream = bbl_stream_index_get(bbl->flow_id);
    if(stream) {
        flow_seq = bbl->flow_seq; 
        rx_flags = __atomic_load_n(&stream->rx_flags, __ATOMIC_ACQUIRE);
        if(unlikely(rx_flags & STREAM_FLAG_RX_RESET)) {
            bbl_stream_rx_reset(stream);
        }
        rx_last_seq = stream->rx_last_seq;
        if(rx_last_seq) {
            /* Stream already verified */
            if(unlikely(!mac && (rx_flags & (STREAM_FLAG_SESSION_TRAFFIC|STREAM_FLAG_RX_SESSION)))) {
                if(rx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                    /* Session traffic delivered to another session. */
                    if(bbl->outer_vlan_id != stream->rx_session_outer_vlan ||
                       bbl->inner_vlan_id != stream->rx_session_inner_vlan ||
                       bbl->session_id != stream->rx_session_id ||
                       !bbl_stream_mac_equal(stream->rx_session_mac, eth->dst)) {
                        if(stream->rx_wrong_session < UINT32_MAX) {
                            stream->rx_wrong_session++;
                        }
                        return NULL;
                    }
                } else if(!bbl_stream_mac_equal(stream->rx_session_mac, eth->dst) &&
                          !bbl_stream_rx_session_change(stream, eth)) {
                    /* RAW stream not delivered to a session. */
                    return NULL;
                }
            }
            if(flow_seq > rx_last_seq) {
                if(flow_seq > (rx_last_seq +1)) {
                    loss = flow_seq - (rx_last_seq +1);
                    stream->rx_loss += loss;
                    if(unlikely(log_loss)) {
                        log_loss = log_id[LOSS].enable;
                        LOG(LOSS, "LOSS Unicast flow: %u seq: %lu last: %lu loss: %lu\n",
                            bbl->flow_id, flow_seq, rx_last_seq, loss);
                    }
                }
                stream->rx_last_seq = flow_seq;
                stream->rx_last_epoch = eth->timestamp.tv_sec;
                stream->rx_packets++;
            } else {
                stream->rx_wrong_order++;
                stream->rx_packets++;
            }
            if((rx_flags & STREAM_FLAG_RX_NAT) && eth->type == ETH_TYPE_IPV4) {
                bbl_stream_rx_nat(eth, stream);
            }
        } else {
            /* Verify stream ... */
            if(flow_seq < stream->tx_first_seq) {
                return NULL;
            }
            stream->rx_len = eth->length;
            stream->rx_priority = eth->tos;
            stream->rx_ttl = eth->ttl;
            stream->rx_outer_vlan_pbit = eth->vlan_outer_priority;
            stream->rx_inner_vlan_pbit = eth->vlan_inner_priority;
            mpls = eth->mpls;
            if(mpls) {
                stream->rx_mpls1 = true;
                stream->rx_mpls1_label = mpls->label;
                stream->rx_mpls1_exp = mpls->exp;
                stream->rx_mpls1_ttl = mpls->ttl;
                mpls = mpls->next;
                if(mpls) {
                    stream->rx_mpls2 = true;
                    stream->rx_mpls2_label = mpls->label;
                    stream->rx_mpls2_exp = mpls->exp;
                    stream->rx_mpls2_ttl = mpls->ttl;
                }
            }
            if(eth->vxlan) {
                stream->rx_vxlan = true;
                stream->rx_vxlan_vni = eth->vxlan->vni;
            }
            config = stream->config;
            if(config->rx_vxlan && !(stream->rx_vxlan && stream->rx_vxlan_vni == config->rx_vxlan_vni)) {
                /* Wrong VNI received! */
                return NULL;
            }
            /* Expected labels, label 0 included, are checked independently. */
            if(config->rx_mpls1 && !(stream->rx_mpls1 && stream->rx_mpls1_label == config->rx_mpls1_label)) {
                /* Wrong outer label received! */
                return NULL;
            }
            if(config->rx_mpls2 && !(stream->rx_mpls2 && stream->rx_mpls2_label == config->rx_mpls2_label)) {
                /* Wrong inner label received! */
                return NULL;
            }
            if(bbl->sub_type != stream->sub_type || 
                bbl->direction != stream->direction) {
                return NULL;
            }
            if(mac) {
                if(memcmp(mac, eth->dst, ETH_ADDR_LEN) != 0) {
                    return NULL;
                }
            } else if(!stream->session ||
                      (stream->direction == BBL_DIRECTION_UP && !(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC))) {
                /* RAW stream or session to session stream (upstream received
                 * on an access interface), verified by the receiving session. */
                session = bbl_stream_rx_session_get(eth->dst);
                if(!session) {
                    return NULL;
                }
                if(__atomic_load_n(&stream->rx_session_id, __ATOMIC_RELAXED) != session->session_id) {
                    if(rx_flags & STREAM_FLAG_RX_SESSION) {
                        /* Changed with stream reset. */
                        if(stream->rx_session_changes < UINT8_MAX) {
                            stream->rx_session_changes++;
                        }
                        stream->rx_session_changed_epoch = eth->timestamp.tv_sec;
                    }
                    memcpy(stream->rx_session_mac, session->client_mac, ETH_ADDR_LEN);
                    __atomic_store_n(&stream->rx_session_id, session->session_id, __ATOMIC_RELAXED);
                }
                if(!(rx_flags & STREAM_FLAG_RX_SESSION)) {
                    /* Publish session before flag (see bbl_stream_json). */
                    __atomic_fetch_or(&stream->rx_flags, STREAM_FLAG_RX_SESSION, __ATOMIC_RELEASE);
                }
            } else {
                session = stream->session;
                if(session->session_state == BBL_TERMINATED || 
                   session->session_state == BBL_IDLE) {
                    return NULL;
                }
                if(memcmp(session->client_mac, eth->dst, ETH_ADDR_LEN) != 0) {
                    return NULL;
                }
                if(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) {
                    if(bbl->outer_vlan_id != session->vlan_key.outer_vlan_id ||
                       bbl->inner_vlan_id != session->vlan_key.inner_vlan_id ||
                       bbl->session_id != session->session_id) {
                        if(stream->rx_wrong_session < UINT32_MAX) {
                            stream->rx_wrong_session++;
                        }
                        return NULL;
                    }
                    /* Expected session for the verified path. */
                    stream->rx_session_id = session->session_id;
                    stream->rx_session_outer_vlan = session->vlan_key.outer_vlan_id;
                    stream->rx_session_inner_vlan = session->vlan_key.inner_vlan_id;
                    memcpy(stream->rx_session_mac, session->client_mac, ETH_ADDR_LEN);
                    __atomic_fetch_or(&stream->rx_flags, STREAM_FLAG_SESSION_TRAFFIC, __ATOMIC_RELEASE);
                }
            }
            if((rx_flags & STREAM_FLAG_RX_NAT) && eth->type == ETH_TYPE_IPV4) {
                bbl_stream_rx_nat(eth, stream);
            }
            stream->rx_first_seq = flow_seq;
            stream->rx_last_seq = flow_seq;
            stream->rx_first_epoch = eth->timestamp.tv_sec;
            stream->rx_last_epoch = eth->timestamp.tv_sec;
            stream->rx_packets++;
        }
        if(g_ctx->config.stream_delay_calc) {
            bbl_stream_delay(stream, &eth->timestamp, &bbl->timestamp);
        }
        return stream;
    } else {
        return NULL;
    }
}

/* L3 length of the stream packets (IP header up to the BBL header with
 * padding), session traffic has no configured length and the configured
 * length is increased to the minimum for IPv6. */
static uint16_t
bbl_stream_l3_len(bbl_stream_s *stream)
{
    if(!stream->tx_bbl_hdr_len) {
        return stream->config->length;
    }
    return stream->tx_bbl_hdr_len +
           (stream->sub_type == BBL_SUB_TYPE_IPV4 ? 20 : 40) +
           ((stream->tx_flags & STREAM_FLAG_TCP) ? 20 : 8);
}

/* Convert a stream rate (1/100 PPS) to Mbps. */
static double
bbl_stream_rate_mbps(uint64_t rate, uint16_t len)
{
    return bbl_round((double)(rate * len * 8) / (BBL_STREAM_RATE_SCALE * 1000000.0), 1000000);
}

static json_t *
bbl_stream_summary_json(bbl_stream_s *stream)
{
    json_t *jobj;
    double rx_pps = 0;
    double tx_pps = 0;

    if(stream->rate_packets_rx) {
        rx_pps = (double)stream->rate_packets_rx->avg / BBL_STREAM_RATE_SCALE;
    }
    if(stream->rate_packets_tx) {
        tx_pps = (double)stream->rate_packets_tx->avg / BBL_STREAM_RATE_SCALE;
    }

    jobj = json_pack("{si ss* ss ss ss sb sb sb ss* sI sI sI sI sI sf sf}",
        "flow-id", stream->flow_id,
        "name", stream->config->name,
        "type", stream_type_string(stream),
        "sub-type", stream_sub_type_string(stream),
        "direction", stream->direction == BBL_DIRECTION_UP ? "upstream" : "downstream",
        "enabled", stream->enabled,
        "active", *(stream->endpoint) == ENDPOINT_ACTIVE ? true : false,
        "verified", stream->verified,
        "interface", stream->tx_interface->name,
        "tx-packets", (json_int_t)(stream->tx_packets - stream->reset_packets_tx),
        "tx-bytes", (json_int_t)((stream->tx_packets - stream->reset_packets_tx) * stream->tx_len),
        "rx-packets", (json_int_t)(stream->rx_packets - stream->reset_packets_rx),
        "rx-bytes", (json_int_t)((stream->rx_packets - stream->reset_packets_rx) * stream->rx_len),
        "rx-loss", (json_int_t)(stream->rx_loss - stream->reset_loss),
        "rx-pps", rx_pps,
        "tx-pps", tx_pps);
    if(jobj && stream->session) {
        json_object_set_new(jobj, "session-id", json_integer(stream->session->session_id));
        json_object_set_new(jobj, "session-traffic", json_boolean(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC));
    }
    return jobj;
}

json_t *
bbl_stream_json(bbl_stream_s *stream, bool debug)
{
    json_t *root = NULL;
    io_handle_s *io = stream->io;
    char *tx_interface = NULL;
    const char *tx_interface_state = NULL;
    char *rx_interface = NULL;
    void *rx_interface_ptr;
    char *src_address = NULL;
    char *dst_address = NULL;
    uint16_t dst_port = 0;
    bool rx_reset_pending = bbl_stream_rx_reset_pending(stream);

    /* Stream rates in 1/100 packets per second */
    uint64_t rate_packets_tx_avg = 0;
    uint64_t rate_packets_rx_avg = 0;
    uint64_t rate_packets_tx_avg_max = 0;
    uint64_t rate_packets_rx_avg_max = 0;

    if(!stream) {
        return NULL;
    }

    if(stream->tx_interface) {
        tx_interface = stream->tx_interface->name;
        tx_interface_state = interface_state_string(stream->tx_interface->state);
    }
    switch(bbl_stream_rx_interface_get(stream, &rx_interface_ptr)) {
        case STREAM_FLAG_ACCESS:
            rx_interface = ((bbl_access_interface_s*)rx_interface_ptr)->name;
            break;
        case STREAM_FLAG_NETWORK:
            rx_interface = ((bbl_network_interface_s*)rx_interface_ptr)->name;
            break;
        case STREAM_FLAG_A10NSP:
            rx_interface = ((bbl_a10nsp_interface_s*)rx_interface_ptr)->name;
            break;
        default:
            break;
    }

    dst_port = stream->dst_port;
    if(stream->ipv6_src && stream->ipv6_dst) {
        src_address = format_ipv6_address((ipv6addr_t*)stream->ipv6_src);
        dst_address = format_ipv6_address((ipv6addr_t*)stream->ipv6_dst);
    } else {
        src_address = format_ipv4_address(&stream->ipv4_src);
        if((stream->tx_flags & STREAM_FLAG_NAT) && stream->reverse &&
           stream->reverse->rx_source_ip && 
           stream->reverse->rx_source_port) {
            dst_address = format_ipv4_address(&stream->reverse->rx_source_ip);
            dst_port = stream->reverse->rx_source_port;
        } else { 
            dst_address = format_ipv4_address(&stream->ipv4_dst);
        }
    }

    if(stream->rate_packets_rx) {
        rate_packets_rx_avg = stream->rate_packets_rx->avg;
        rate_packets_rx_avg_max = stream->rate_packets_rx->avg_max;
    }
    if(stream->rate_packets_tx) {
        rate_packets_tx_avg = stream->rate_packets_tx->avg;
        rate_packets_tx_avg_max = stream->rate_packets_tx->avg_max;
    }

    if(stream->type == BBL_TYPE_UNICAST) {
        root = json_pack("{sI ss* ss ss ss sb sb sb ss sI ss sI ss ss* ss* ss* sI sI sI sI si si si si si si sI sI sI sI sI sI sI sI sf sf sf sf sI sI sI sf sf sf sI sI sI }",
            "flow-id", (json_int_t)stream->flow_id,
            "name", stream->config->name,
            "type", stream_type_string(stream),
            "sub-type", stream_sub_type_string(stream),
            "direction", stream->direction == BBL_DIRECTION_UP ? "upstream" : "downstream",
            "enabled", stream->enabled,
            "active", *(stream->endpoint) == ENDPOINT_ACTIVE ? true : false,
            "verified", stream->verified,
            "source-address", src_address,
            "source-port", (json_int_t)stream->src_port,
            "destination-address", dst_address,
            "destination-port", (json_int_t)dst_port,
            "protocol", (stream->tx_flags & STREAM_FLAG_TCP) ? "tcp" : "udp",
            "tx-interface", tx_interface,
            "tx-interface-state", tx_interface_state,
            "rx-interface", rx_interface,
            "tx-seq", (json_int_t)stream->flow_seq,
            "tx-first-seq", (json_int_t)stream->tx_first_seq,
            "rx-first-seq", (json_int_t)(rx_reset_pending ? 0 : stream->rx_first_seq),
            "rx-last-seq", (json_int_t)(rx_reset_pending ? 0 : stream->rx_last_seq),
            "rx-tos-tc", stream->rx_priority,
            "rx-ttl", stream->rx_ttl,
            "rx-outer-vlan-pbit", stream->rx_outer_vlan_pbit,
            "rx-inner-vlan-pbit", stream->rx_inner_vlan_pbit,
            "rx-len", stream->rx_len,
            "tx-len", stream->tx_len,
            "tx-packets", (json_int_t)(stream->tx_packets - stream->reset_packets_tx),
            "tx-bytes", (json_int_t)((stream->tx_packets - stream->reset_packets_tx) * stream->tx_len),
            "rx-packets", (json_int_t)(stream->rx_packets - stream->reset_packets_rx),
            "rx-bytes", (json_int_t)((stream->rx_packets - stream->reset_packets_rx) * stream->rx_len),
            "rx-loss", (json_int_t)(stream->rx_loss - stream->reset_loss),
            "rx-wrong-order", (json_int_t)(rx_reset_pending ? 0 : stream->rx_wrong_order),
            "rx-delay-us-min", (json_int_t)(rx_reset_pending ? 0 : stream->rx_min_delay_us),
            "rx-delay-us-max", (json_int_t)(rx_reset_pending ? 0 : stream->rx_max_delay_us),
            "rx-pps", (double)rate_packets_rx_avg / BBL_STREAM_RATE_SCALE,
            "tx-pps", (double)rate_packets_tx_avg / BBL_STREAM_RATE_SCALE,
            "rx-pps-max", (double)rate_packets_rx_avg_max / BBL_STREAM_RATE_SCALE,
            "tx-pps-max", (double)rate_packets_tx_avg_max / BBL_STREAM_RATE_SCALE,
            "tx-bps-l2", (json_int_t)(rate_packets_tx_avg * stream->tx_len * 8 / BBL_STREAM_RATE_SCALE),
            "rx-bps-l2", (json_int_t)(rate_packets_rx_avg * stream->rx_len * 8 / BBL_STREAM_RATE_SCALE),
            "rx-bps-l3", (json_int_t)(rate_packets_rx_avg * bbl_stream_l3_len(stream) * 8 / BBL_STREAM_RATE_SCALE),
            "tx-mbps-l2", bbl_stream_rate_mbps(rate_packets_tx_avg, stream->tx_len),
            "rx-mbps-l2", bbl_stream_rate_mbps(rate_packets_rx_avg, stream->rx_len),
            "rx-mbps-l3", bbl_stream_rate_mbps(rate_packets_rx_avg, bbl_stream_l3_len(stream)),
            "tx-first-epoch", (json_int_t)stream->tx_first_epoch,
            "rx-first-epoch", (json_int_t)stream->rx_first_epoch,
            "rx-last-epoch", (json_int_t)stream->rx_last_epoch);

        if(stream->rx_interface_changes) { 
            json_object_set_new(root, "rx-interface-changes", json_integer(stream->rx_interface_changes));
            json_object_set_new(root, "rx-interface-changed-epoch", json_integer(stream->rx_interface_changed_epoch));
        }
        if(__atomic_load_n(&stream->rx_flags, __ATOMIC_ACQUIRE) & STREAM_FLAG_RX_SESSION) {
            json_object_set_new(root, "rx-session-id", json_integer(__atomic_load_n(&stream->rx_session_id, __ATOMIC_RELAXED)));
            if(stream->rx_session_changes) {
                json_object_set_new(root, "rx-session-changes", json_integer(stream->rx_session_changes));
                json_object_set_new(root, "rx-session-changed-epoch", json_integer(stream->rx_session_changed_epoch));
            }
        }
        if(stream->rx_fragments) {
            json_object_set_new(root, "rx-fragments", json_integer(stream->rx_fragments));
            json_object_set_new(root, "rx-fragment-offset", json_integer(stream->rx_fragment_offset));
        }
        if(stream->config->rx_mpls1) { 
            json_object_set_new(root, "rx-mpls1-expected", json_integer(stream->config->rx_mpls1_label));
        }
        if(stream->rx_mpls1) {
            json_object_set_new(root, "rx-mpls1", json_integer(stream->rx_mpls1_label));
            json_object_set_new(root, "rx-mpls1-exp", json_integer(stream->rx_mpls1_exp));
            json_object_set_new(root, "rx-mpls1-ttl", json_integer(stream->rx_mpls1_ttl));
        }
        if(stream->config->rx_mpls2) { 
            json_object_set_new(root, "rx-mpls2-expected", json_integer(stream->config->rx_mpls2_label));
        }
        if(stream->rx_mpls2) {
            json_object_set_new(root, "rx-mpls2", json_integer(stream->rx_mpls2_label));
            json_object_set_new(root, "rx-mpls2-exp", json_integer(stream->rx_mpls2_exp));
            json_object_set_new(root, "rx-mpls2-ttl", json_integer(stream->rx_mpls2_ttl));
        }
        if(stream->config->rx_vxlan) {
            json_object_set_new(root, "rx-vni-expected", json_integer(stream->config->rx_vxlan_vni));
        }
        if(stream->rx_vxlan) {
            json_object_set_new(root, "rx-vni", json_integer(stream->rx_vxlan_vni));
        }
        if(stream->rx_source_ip) {
            json_object_set_new(root, "rx-source-ip", json_string(format_ipv4_address(&stream->rx_source_ip)));
            json_object_set_new(root, "rx-source-port", json_integer(stream->rx_source_port));
        }
        if(stream->session) {
            json_object_set_new(root, "rx-wrong-session", json_integer(stream->rx_wrong_session));
            json_object_set_new(root, "session-id", json_integer(stream->session->session_id));
            json_object_set_new(root, "session-version", json_integer(stream->session_version));
            json_object_set_new(root, "session-traffic", json_boolean(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC));
        }
        if(stream->reverse) {
            json_object_set_new(root, "reverse-flow-id", json_integer(stream->reverse->flow_id));
        }
        if(stream->tx_flags & STREAM_FLAG_EVPN) {
            pthread_rwlock_rdlock(&g_ctx->label_db_lock);
        }
        if((stream->tx_flags & STREAM_FLAG_EVPN) && stream->config->bgp_l2vpn) {
            bgp_l2vpn_entry_s *entry = __atomic_load_n(&stream->l2vpn_entry, __ATOMIC_RELAXED);
            uint16_t local_ce_id = stream->config->bgp_l2vpn_local_ce_id;
            bool resolved = entry && bgp_l2vpn_usable(entry, local_ce_id);
            json_object_set_new(root, "l2vpn-resolved", json_boolean(resolved));
            if(resolved) {
                json_object_set_new(root, "l2vpn-label", json_integer(bgp_l2vpn_label(entry, local_ce_id)));
                /* Circuit status signaled by the remote PE (RFC 6624). */
                json_object_set_new(root, "l2vpn-circuit-up", json_boolean(bgp_l2vpn_status_up(entry, local_ce_id)));
            }
            if(stream->config->vpws_arp && !stream->config->destination_mac_overwrite) {
                json_object_set_new(root, "vpws-mac", stream->vpws_mac_version ?
                                    json_string(format_mac_address(stream->vpws_mac)) : json_null());
            }
        } else if(stream->tx_flags & STREAM_FLAG_EVPN) {
            bgp_evpn_entry_s *entry = __atomic_load_n(&stream->evpn_entry, __ATOMIC_RELAXED);
            bool resolved = entry && bbl_stream_evpn_usable(stream->config, entry);
            json_object_set_new(root, "evpn-resolved", json_boolean(resolved));
            if(resolved) {
                json_object_set_new(root, "evpn-label", json_integer(bbl_stream_evpn_label(stream->config, entry)));
                /* E-LAN: 2 = known unicast (MAC/IP), 3 = unknown unicast (IMET) */
                json_object_set_new(root, "evpn-route-type", json_integer(entry->key.route_type));
                json_object_set_new(root, "evpn-encapsulation", json_string(entry->vxlan ? "vxlan" : "mpls"));
                if(entry->vxlan) {
                    json_object_set_new(root, "evpn-vtep", json_string(format_ipv4_address(&entry->vxlan_vtep)));
                }
            }
            if(stream->config->vpws_arp && !stream->config->destination_mac_overwrite) {
                json_object_set_new(root, "vpws-mac", stream->vpws_mac_version ?
                                    json_string(format_mac_address(stream->vpws_mac)) : json_null());
            }
        }
        if(stream->tx_flags & STREAM_FLAG_EVPN) {
            pthread_rwlock_unlock(&g_ctx->label_db_lock);
        }
        if((stream->tx_flags & STREAM_FLAG_LAG) && io && io->interface) {
            json_object_set_new(root, "lag-member-interface", json_string(io->interface->name));
            json_object_set_new(root, "lag-member-interface-state", json_string(interface_state_string(io->interface->state)));
        }
    } else {
        root = json_pack("{sI ss* ss ss ss sb sb ss* ss* sI sI sf sf sI sf}",
            "flow-id", (json_int_t)stream->flow_id,
            "name", stream->config->name,
            "type", stream_type_string(stream),
            "sub-type", stream_sub_type_string(stream),
            "direction", stream->direction == BBL_DIRECTION_UP ? "upstream" : "downstream",
            "enabled", stream->enabled,
            "active", *(stream->endpoint) == ENDPOINT_ACTIVE ? true : false,
            "tx-interface", tx_interface,
            "tx-interface-state", tx_interface_state,
            "tx-len", (json_int_t)stream->tx_len,
            "tx-packets", (json_int_t)(stream->tx_packets - stream->reset_packets_tx),
            "tx-pps", (double)rate_packets_tx_avg / BBL_STREAM_RATE_SCALE,
            "tx-pps-max", (double)rate_packets_tx_avg_max / BBL_STREAM_RATE_SCALE,
            "tx-bps-l2", (json_int_t)(rate_packets_tx_avg * stream->tx_len * 8 / BBL_STREAM_RATE_SCALE),
            "tx-mbps-l2", bbl_stream_rate_mbps(rate_packets_tx_avg, stream->tx_len));
    }
    if(root && debug) {
        /* Add debug informations. */
        json_object_set_new(root, "debug-global-traffic", json_boolean(g_traffic));
        json_object_set_new(root, "debug-init-phase", json_boolean(g_init_phase));
        json_object_set_new(root, "debug-nat", json_boolean(stream->tx_flags & STREAM_FLAG_NAT));
        json_object_set_new(root, "debug-reset", json_boolean(stream->reset));
        json_object_set_new(root, "debug-lag", json_boolean(stream->tx_flags & STREAM_FLAG_LAG));
        if(io) {
            json_object_set_new(root, "debug-tx-io-id", json_integer(io->id));
            json_object_set_new(root, "debug-tx-io-thread", json_boolean(io->thread != NULL));
        }
        json_object_set_new(root, "debug-tx-pps-config", json_real(stream->pps));
        json_object_set_new(root, "debug-tx-packets-real", json_integer(stream->tx_packets));
        json_object_set_new(root, "debug-max-packets", json_integer(stream->max_packets));
        json_object_set_new(root, "debug-tcp-flags", json_integer(stream->tcp_flags));
        json_object_set_new(root, "debug-expired", json_integer(stream->expired));
    }
    return root;
}

/* Control Socket Commands */

/* Get stream from flow-id array element, converting
 * out of range numbers is undefined behaviour. */
static bbl_stream_s *
bbl_stream_ctrl_flow_get(json_t *jobj)
{
    double flow_id = json_number_value(jobj);
    if(!(flow_id >= 1 && flow_id <= UINT32_MAX)) {
        return NULL;
    }
    return bbl_stream_index_get(flow_id);
}

/**
 * bbl_stream_ctrl_args
 *
 * Parse common control command arguments used by stream commands 
 * to select or filter streams.
 */
static int
bbl_stream_ctrl_args(int fd, uint32_t session_id, json_t *arguments, bbl_stream_args_s *args)
{
    const char *s = NULL;
    json_int_t number;
    int value;

    /* Init defaults */
    args->session_group_id = -1;
    args->flow_id_max = UINT32_MAX;
    args->direction = BBL_DIRECTION_BOTH;

    if(session_id) {
        args->session = bbl_session_get(session_id);
        if(!args->session) {
            return bbl_ctrl_status(fd, "warning", 404, "session not found");
        }
    }

    if(json_unpack(arguments, "{s:I}", "flow-id", &number) == 0) {
        if(number < 1 || number > UINT32_MAX) {
            return bbl_ctrl_status(fd, "warning", 400, "invalid flow-id");
        }
        args->flow_id = number;
        args->stream = bbl_stream_index_get(args->flow_id);
        if(args->stream) {
            return 1;
        }
        return bbl_ctrl_status(fd, "warning", 404, "stream not found");
    }

    args->flows = json_object_get(arguments, "flows");
    if(args->flows) {
        if(json_is_array(args->flows)) {
            args->flows_array_len = json_array_size(args->flows);
            return 1;
        }
        return bbl_ctrl_status(fd, "error", 400, "flows must be of type array e.g. [1,2,3]");
    }
    
    if(json_unpack(arguments, "{s:I}", "flow-id-min", &number) == 0) {
        if(number < 0 || number > UINT32_MAX) {
            return bbl_ctrl_status(fd, "warning", 400, "invalid flow-id-min");
        }
        args->flow_id_min = number;
    }

    if(json_unpack(arguments, "{s:I}", "flow-id-max", &number) == 0) {
        if(number < 0 || number > UINT32_MAX) {
            return bbl_ctrl_status(fd, "warning", 400, "invalid flow-id-max");
        }
        args->flow_id_max = number;
        if(args->flow_id_min > args->flow_id_max) {
            return bbl_ctrl_status(fd, "warning", 400, "flow-id-min > max");
        }
    }

    if(json_unpack(arguments, "{s:I}", "session-group-id", &number) == 0) {
        if(number < 0 || number > UINT16_MAX) {
            return bbl_ctrl_status(fd, "error", 400, "invalid session-group-id");
        }
        args->session_group_id = number;
    }

    if(json_unpack(arguments, "{s:s}", "direction", &s) == 0) {
        if(strcmp(s, "upstream") == 0) {
            args->direction = BBL_DIRECTION_UP;
        } else if(strcmp(s, "downstream") == 0) {
            args->direction = BBL_DIRECTION_DOWN;
        } else if(strcmp(s, "both") == 0) {
            args->direction = BBL_DIRECTION_BOTH;
        } else {
            return bbl_ctrl_status(fd, "error", 400, "invalid direction");
        }
    } 

    json_unpack(arguments, "{s:s}", "name", &args->name);
    json_unpack(arguments, "{s:s}", "interface", &args->interface);

    value = 0;
    json_unpack(arguments, "{s:b}", "verified-only", &value);
    if(value) args->state = STREAM_STATE_VERIFIED;

    value = 0;
    json_unpack(arguments, "{s:b}", "bidirectional-verified-only", &value);
    if(value) args->state = STREAM_STATE_BIVERIFIED;

    value = 0;
    json_unpack(arguments, "{s:b}", "pending-only", &value);
    if(value) args->state = STREAM_STATE_PENDING;

    return 1;
}

/**
 * bbl_stream_ctrl_args_match
 */
static bool
bbl_stream_ctrl_args_match(bbl_stream_s *stream, bbl_stream_args_s *args)
{
    if(stream->flow_id < args->flow_id_min ||
       stream->flow_id > args->flow_id_max) {
        return false;
    }

    if(args->session_group_id >= 0 &&
       (!stream->session || stream->session->session_group_id != args->session_group_id)) {
        /* Streams without session belong to no session group. */
        return false;
    }
    if(args->interface && strcmp(args->interface, stream->tx_interface->name) != 0) {
        return false;
    }
    if(args->name && strcmp(args->name, stream->config->name) != 0) {
        return false;
    }
    if(!(stream->direction & args->direction)) {
        return false;
    }

    switch(args->state) {
        case STREAM_STATE_VERIFIED: 
            if(!stream->verified) return false;
            break;
        case STREAM_STATE_BIVERIFIED: 
            if(!stream->verified || (stream->reverse && !stream->reverse->verified)) return false;
            break;
        case STREAM_STATE_PENDING: 
            /* Multicast streams are not verified. */
            if(stream->verified || stream->type != BBL_TYPE_UNICAST) return false;
            break;
        default:
            break;
    }
    return true;
}

int
bbl_stream_ctrl_stats(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)))
{
    int result = 0;
    json_t *root = json_pack("{ss si s{si si sf}}",
                             "status", "ok",
                             "code", 200,
                             "stream-stats",
                             "total-flows", g_ctx->stats.stream_traffic_flows,
                             "verified-flows", g_ctx->stats.stream_traffic_flows_verified,
                             "total-pps", g_ctx->total_pps);
    if(root) {
        result = json_dumpfd(root, fd, BBL_JSON_REAL_PRECISION);
        json_decref(root);
    }
    return result;
}

int
bbl_stream_ctrl_info(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments)
{
    int result = 0;
    int debug = 0;

    json_t *root;
    json_t *json_stream = NULL;

    bbl_stream_s *stream;
    json_int_t number;
    uint32_t flow_id;

    /* Unpack further arguments */
    json_unpack(arguments, "{s:b}", "debug", &debug);
    if(json_unpack(arguments, "{s:I}", "flow-id", &number) != 0) {
        return bbl_ctrl_status(fd, "error", 400, "missing flow-id");
    }
    if(number < 1 || number > UINT32_MAX) {
        return bbl_ctrl_status(fd, "error", 400, "invalid flow-id");
    }
    flow_id = number;

    stream = bbl_stream_index_get(flow_id);
    if(stream) {
        json_stream = bbl_stream_json(stream, debug);
        root = json_pack("{ss si so*}",
                         "status", "ok",
                         "code", 200,
                         "stream-info", json_stream);
        if(root) {
            result = json_dumpfd(root, fd, BBL_JSON_REAL_PRECISION);
            json_decref(root);
        } else {
            result = bbl_ctrl_status(fd, "error", 500, "internal error");
            json_decref(json_stream);
        }
        return result;
    } else {
        return bbl_ctrl_status(fd, "warning", 404, "stream not found");
    }
}

int
bbl_stream_ctrl_summary(int fd, uint32_t session_id, json_t *arguments)
{
    int result = 0;

    json_t *jobj, *jobj_array;
    bbl_stream_s *stream;

    bbl_stream_args_s args = {0};
    result = bbl_stream_ctrl_args(fd, session_id, arguments, &args);
    if(result != 1) return result;

    jobj_array = json_array();

    if(args.stream) {
        jobj = bbl_stream_summary_json(args.stream);
        if(jobj) json_array_append_new(jobj_array, jobj);
    } else if(args.flows) {
        for(int i = 0; i < args.flows_array_len; i++) {
            jobj = json_array_get(args.flows, i);
            if(json_is_number(jobj)) {
                stream = bbl_stream_ctrl_flow_get(jobj);
                if(stream) {
                    jobj = bbl_stream_summary_json(stream);
                    if(jobj) json_array_append_new(jobj_array, jobj);
                }
            }
        }
    } else {
        if(args.session) {
            stream = args.session->streams.head;
        } else if(args.flow_id_min) {
            stream = bbl_stream_index_get(args.flow_id_min);
        } else {
            stream = g_ctx->stream_head;
        }
        while(stream && stream->flow_id <= args.flow_id_max) {
            if(bbl_stream_ctrl_args_match(stream, &args)) {
                jobj = bbl_stream_summary_json(stream);
                if(jobj) json_array_append_new(jobj_array, jobj);
            }
            if(args.session) {
                stream = stream->session_next;
            } else {
                stream = stream->next;
            }
        }
    }

    json_t *root = json_pack("{ss si so*}",
        "status", "ok",
        "code", 200,
        "stream-summary", jobj_array);

    if(root) {
        result = json_dumpfd(root, fd, BBL_JSON_REAL_PRECISION);
        json_decref(root);
    } else {
        result = bbl_ctrl_status(fd, "error", 500, "internal error");
        json_decref(jobj_array);
    }
    return result;
}

int
bbl_stream_ctrl_session(int fd, uint32_t session_id, json_t *arguments __attribute__((unused)))
{
    int result = 0;
    json_t *root;
    json_t *json_streams = NULL;
    json_t *json_stream = NULL;

    bbl_session_s *session;
    bbl_stream_s *stream;

    if(session_id == 0) {
        /* session-id is mandatory */
        return bbl_ctrl_status(fd, "error", 400, "missing session-id");
    }

    session = bbl_session_get(session_id);
    if(session) {
        stream = session->streams.head;

        json_streams = json_array();
        while(stream) {
            json_stream = bbl_stream_json(stream, false);
            json_array_append_new(json_streams, json_stream);
            stream = stream->session_next;
        }
        root = json_pack("{ss si s{si sI sI sI sI sI sI sI sI sf sf so*}}",
                         "status", "ok",
                         "code", 200,
                         "session-streams",
                         "session-id", session->session_id,
                         "rx-packets", (json_int_t)session->stats.packets_rx,
                         "tx-packets", (json_int_t)session->stats.packets_tx,
                         "rx-accounting-packets", (json_int_t)session->stats.accounting_packets_rx,
                         "tx-accounting-packets", (json_int_t)session->stats.accounting_packets_tx,
                         "rx-pps", (json_int_t)session->stats.rate_packets_rx.avg,
                         "tx-pps", (json_int_t)session->stats.rate_packets_tx.avg,
                         "rx-bps-l2", (json_int_t)(session->stats.rate_bytes_rx.avg * 8),
                         "tx-bps-l2", (json_int_t)(session->stats.rate_bytes_tx.avg * 8),
                         "rx-mbps-l2", (double)(session->stats.rate_bytes_rx.avg * 8) / 1000000.0,
                         "tx-mbps-l2", (double)(session->stats.rate_bytes_tx.avg * 8) / 1000000.0,
                         "streams", json_streams);

        if(root) {
            result = json_dumpfd(root, fd, BBL_JSON_REAL_PRECISION);
            json_decref(root);
        } else {
            result = bbl_ctrl_status(fd, "error", 500, "internal error");
            json_decref(json_streams);
        }
        return result;
    } else {
        return bbl_ctrl_status(fd, "warning", 404, "session not found");
    }
}

int
bbl_stream_ctrl_reset(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)))
{
    bbl_stream_s *stream = g_ctx->stream_head;
    
    g_ctx->stats.stream_traffic_flows_verified = 0;

    /* Iterate over all traffic streams */
    while(stream) {
        if(!(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC)) {
            bbl_stream_reset(stream);
        }
        stream = stream->next;
    }
    return bbl_ctrl_status(fd, "ok", 200, NULL);    
}

int
bbl_stream_ctrl_pending(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)))
{
    int result = 0;
    bbl_stream_s *stream = g_ctx->stream_head;

    json_t *root, *json_streams;
    json_streams = json_array();

    /* Iterate over all traffic streams */
    while(stream) {
        /* Multicast streams are not verified. */
        if(!stream->verified && stream->type == BBL_TYPE_UNICAST) {
            json_array_append_new(json_streams, json_integer(stream->flow_id));
        }
        stream = stream->next;
    }

    root = json_pack("{ss si so}",
                     "status", "ok",
                     "code", 200,
                     "streams-pending", json_streams);
    if(root) {
        result = json_dumpfd(root, fd, BBL_JSON_REAL_PRECISION);
        json_decref(root);
    } else {
        result = bbl_ctrl_status(fd, "error", 500, "internal error");
        json_decref(json_streams);
    }
    return result;
}

static int
bbl_stream_ctrl_enabled(int fd, uint32_t session_id, json_t *arguments, 
                        bool enabled, stream_state_t state)
{
    int result = 0;

    bbl_stream_s *stream;
    json_t *jobj;

    bbl_stream_args_s args = {0};
    result = bbl_stream_ctrl_args(fd, session_id, arguments, &args);
    if(result != 1) return result;

    if(state) args.state = state;

    if(args.stream) {
        stream = args.stream;
        if(!(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) &&
           stream->type != BBL_TYPE_MULTICAST) {
            stream->enabled = enabled;
        } 
    } else if(args.flows) {
        for(int i = 0; i < args.flows_array_len; i++) {
            jobj = json_array_get(args.flows, i);
            if(json_is_number(jobj)) {
                stream = bbl_stream_ctrl_flow_get(jobj);
                if(stream && !(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) &&
                   stream->type != BBL_TYPE_MULTICAST) {
                    stream->enabled = enabled;
                }
            }
        }
    } else {
        if(args.session) {
            stream = args.session->streams.head;
        } else if(args.flow_id_min) {
            stream = bbl_stream_index_get(args.flow_id_min);
        } else {
            stream = g_ctx->stream_head;
        }
        while(stream && stream->flow_id <= args.flow_id_max) {
            if(!(stream->tx_flags & STREAM_FLAG_SESSION_TRAFFIC) &&
               stream->type != BBL_TYPE_MULTICAST &&
               bbl_stream_ctrl_args_match(stream, &args)) {
                stream->enabled = enabled;
            }
            if(args.session) {
                stream = stream->session_next;
            } else {
                stream = stream->next;
            }
        }
    }
    return bbl_ctrl_status(fd, "ok", 200, NULL);
}

int
bbl_stream_ctrl_start(int fd, uint32_t session_id, json_t *arguments)
{
    return bbl_stream_ctrl_enabled(fd, session_id, arguments, true, STREAM_STATE_ANY);
}

int
bbl_stream_ctrl_stop(int fd, uint32_t session_id, json_t *arguments)
{
    return bbl_stream_ctrl_enabled(fd, session_id, arguments, false, STREAM_STATE_ANY);
}

int
bbl_stream_ctrl_stop_verified(int fd, uint32_t session_id, json_t *arguments)
{
    return bbl_stream_ctrl_enabled(fd, session_id, arguments, false, STREAM_STATE_VERIFIED);
}

static void
bbl_stream_ctrl_update_stream(bbl_stream_s *stream, uint8_t tcp_flags, double pps)
{
    if(tcp_flags) {
        stream->tcp_flags = tcp_flags;
    }
    if(pps) {
        g_ctx->total_pps += pps - stream->pps;
        /* The new pps is written before the request is set. */
        stream->pps = pps;
        __atomic_store_n(&stream->update_pps, true, __ATOMIC_RELEASE);
        /* Streams without IO get the new rate when added to an IO. */
        if(stream->io) {
            __atomic_store_n(&stream->io->update_streams, true, __ATOMIC_RELEASE);
        }
    }
}

int
bbl_stream_ctrl_update(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments)
{
    bbl_stream_s *stream;
    json_t *jobj;

    const char *s = NULL;
    int result = 0;

    double pps = 0;
    uint8_t tcp_flags = 0;

    bbl_stream_args_s args = {0};
    result = bbl_stream_ctrl_args(fd, session_id, arguments, &args);
    if(result != 1) return result;

    if(json_unpack(arguments, "{s:s}", "tcp-flags", &s) == 0) {
        if(strcmp(s, "ack") == 0) {
            tcp_flags = 0x10;
        } else if(strcmp(s, "fin") == 0) {
            tcp_flags = 0x01;
        } else if(strcmp(s, "fin-ack") == 0) {
            tcp_flags = 0x11;
        } else if(strcmp(s, "syn") == 0) {
            tcp_flags = 0x02;
        } else if(strcmp(s, "syn-ack") == 0) {
            tcp_flags = 0x12;
        } else if(strcmp(s, "rst") == 0) {
            tcp_flags = 0x04;
        } else if(strcmp(s, "push") == 0) {
            tcp_flags = 0x08;
        } else if(strcmp(s, "push-ack") == 0) {
            tcp_flags = 0x18;
        } else {
            return bbl_ctrl_status(fd, "error", 400, "invalid tcp-flags (ack|fin|fin-ack|syn|syn-ack|rst|push|push-ack)");
        }
    }
    jobj = json_object_get(arguments, "pps");
    if(jobj) {
        pps = json_number_value(jobj);
        if(!json_is_number(jobj) || pps < 0 || pps > BBL_STREAM_PPS_MAX || (pps > 0 && pps < BBL_STREAM_PPS_MIN)) {
            return bbl_ctrl_status(fd, "error", 400, "invalid pps");
        }
    }

    if(args.stream) {
        bbl_stream_ctrl_update_stream(args.stream, tcp_flags, pps);
    } else if(args.flows) {
        for(int i = 0; i < args.flows_array_len; i++) {
            jobj = json_array_get(args.flows, i);
            if(json_is_number(jobj)) {
                stream = bbl_stream_ctrl_flow_get(jobj);
                if(stream) bbl_stream_ctrl_update_stream(stream, tcp_flags, pps);
            }
        }
    } else {
        if(args.session) {
            stream = args.session->streams.head;
        } else if(args.flow_id_min) {
            stream = bbl_stream_index_get(args.flow_id_min);
        } else {
            stream = g_ctx->stream_head;
        }
        while(stream && stream->flow_id <= args.flow_id_max) {
            if(bbl_stream_ctrl_args_match(stream, &args)) {
                bbl_stream_ctrl_update_stream(stream, tcp_flags, pps);
            }
            if(args.session) {
                stream = stream->session_next;
            } else {
                stream = stream->next;
            }
        }
    }
    return bbl_ctrl_status(fd, "ok", 200, NULL);
}
