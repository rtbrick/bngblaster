/*
 * BNG Blaster (BBL) - RX
 *
 * Hannes Gredler, July 2020
 * Christian Giese, October 2020
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "bbl.h"

/* Inner frame of a VXLAN packet (EVPN VXLAN) or NULL. */
static inline bbl_ethernet_header_s *
bbl_rx_vxlan_inner(bbl_ethernet_header_s *eth)
{
    bbl_ipv4_s *ipv4;
    bbl_udp_s *udp;

    if(eth->type != ETH_TYPE_IPV4) return NULL;
    ipv4 = (bbl_ipv4_s*)eth->next;
    if(ipv4->protocol != PROTOCOL_IPV4_UDP || !ipv4->next) return NULL;
    udp = (bbl_udp_s*)ipv4->next;
    if(udp->protocol != UDP_PROTOCOL_VXLAN) return NULL;
    return (bbl_ethernet_header_s*)((bbl_vxlan_s*)udp->next)->next;
}

static bool
bbl_rx_stream_network(bbl_network_interface_s *interface, 
                      bbl_ethernet_header_s *eth) 
{
    bbl_stream_s *stream;
    bbl_ethernet_header_s *inner;
    bbl_ethernet_header_s *inner_cw;

    if(eth->type == ETH_TYPE_ETH && eth->mpls) {
        /* Ethernet over MPLS (e.g. EVPN VPWS) */
        inner = eth->next;
        inner_cw = eth->next_cw;
        if(inner_cw && inner_cw->bbl) {
            /* Ambiguous control word, use the stream expectation. */
            if(!inner->bbl) {
                inner = inner_cw;
            } else {
                stream = bbl_stream_index_get(inner_cw->bbl->flow_id);
                if(stream && stream->config->rx_control_word) {
                    inner = inner_cw;
                }
            }
        }
        /* Keep other frames unchanged for the VPWS handler (e.g. ARP). */
        if(!inner->bbl) return false;
        inner->mpls = eth->mpls;
        inner->timestamp = eth->timestamp;
        /* Verify the outer destination MAC, the inner one is the customer MAC. */
        inner->dst = eth->dst;
        eth = inner;
    } else if(!eth->bbl) {
        /* EVPN VXLAN, other frames are kept for the VPWS handler (e.g. ARP). */
        inner = bbl_rx_vxlan_inner(eth);
        if(!(inner && inner->bbl)) return false;
        inner->timestamp = eth->timestamp;
        inner->dst = eth->dst;
        eth = inner;
    }
    if(!eth->bbl) return false;
    stream = bbl_stream_rx(eth, interface->mac);
    if(stream) {
        bbl_stream_rx_interface_set(stream, STREAM_FLAG_NETWORK, interface, eth->timestamp.tv_sec);
        return true;
    }
    return false;
}

static bool
bbl_rx_stream_access(bbl_access_interface_s *interface, 
                     bbl_ethernet_header_s *eth) 
{
    bbl_stream_s *stream;
    if(!eth->bbl) return false;
    stream = bbl_stream_rx(eth, NULL);
    if(stream) {
        bbl_stream_rx_interface_set(stream, STREAM_FLAG_ACCESS, interface, eth->timestamp.tv_sec);
        return true;
    }
    return false;
}

static bool
bbl_rx_stream_a10nsp(bbl_a10nsp_interface_s *interface, 
                     bbl_ethernet_header_s *eth) 
{
    bbl_stream_s *stream;
    if(!eth->bbl) return false;
    stream = bbl_stream_rx(eth, interface->mac);
    if(stream) {
        bbl_stream_rx_interface_set(stream, STREAM_FLAG_A10NSP, interface, eth->timestamp.tv_sec);
        return true;
    }
    return false;
}

/* Network interface by outer VLAN, or by outer and inner VLAN
 * for network interfaces sharing an outer VLAN. The second
 * lookup is done only if the outer VLAN lookup fails. */
static inline bbl_network_interface_s *
bbl_rx_network_interface(bbl_interface_s *interface,
                         bbl_ethernet_header_s *eth)
{
    bbl_network_interface_s **network_inner;
    bbl_network_interface_s *network_interface = interface->network_vlan[eth->vlan_outer];

    if(likely(network_interface != NULL) || likely(interface->network_inner == NULL)) {
        return network_interface;
    }
    network_inner = interface->network_inner[eth->vlan_outer];
    if(network_inner) {
        return network_inner[eth->vlan_inner];
    }
    return NULL;
}

/* Packet of a known unicast stream (not accepted by bbl_stream_rx). */
static inline bool
bbl_rx_stream_known(bbl_ethernet_header_s *eth)
{
    return eth && eth->bbl && eth->bbl->type == BBL_TYPE_UNICAST &&
           bbl_stream_index_get(eth->bbl->flow_id);
}

bool
bbl_rx_thread(bbl_interface_s *interface, 
              bbl_ethernet_header_s *eth)
{
    bbl_network_interface_s *network_interface;
    if(interface->state == INTERFACE_DISABLED) {
        return true;
    }
    if(interface->type == LAG_MEMBER_INTERFACE) {
        /* Access and network interfaces are bound to the LAG. */
        interface = interface->lag->interface;
    }
    /* Same order as in bbl_rx_handler: emulated A10NSP over
     * network interfaces (Ethernet over MPLS) first. */
    if(interface->a10nsp && eth->mpls && eth->type == ETH_TYPE_ETH) {
        /* The inner header has no RX timestamp of its own. */
        ((bbl_ethernet_header_s*)eth->next)->mpls = eth->mpls;
        ((bbl_ethernet_header_s*)eth->next)->timestamp = eth->timestamp;
        if(bbl_rx_stream_a10nsp(interface->a10nsp, (bbl_ethernet_header_s*)eth->next)) return true;
        return bbl_rx_stream_known((bbl_ethernet_header_s*)eth->next);
    }
    network_interface = bbl_rx_network_interface(interface, eth);
    if(network_interface) {
        if(bbl_rx_stream_network(network_interface, eth)) return true;
    } else if(interface->access) {
        if(bbl_rx_stream_access(interface->access, eth)) return true;
    } else if(interface->a10nsp) {
        if(bbl_rx_stream_a10nsp(interface->a10nsp, eth)) return true;
    }
    /* Packets of known unicast streams which are not accepted (e.g. wrong
     * session or sent before stream-reset) are counted by bbl_stream_rx
     * and dropped, the main thread would process them a second time. */
    if(bbl_rx_stream_known(eth)) {
        return true;
    }
    if(eth->type == ETH_TYPE_ETH && eth->mpls) {
        /* Ethernet over MPLS (EVPN or L2VPN), see bbl_rx_stream_network. */
        return bbl_rx_stream_known((bbl_ethernet_header_s*)eth->next) ||
               bbl_rx_stream_known((bbl_ethernet_header_s*)eth->next_cw);
    }
    return bbl_rx_stream_known(bbl_rx_vxlan_inner(eth));
}

void
bbl_rx_handler(bbl_interface_s *interface,
               bbl_ethernet_header_s *eth)
{
    bbl_network_interface_s *network_interface;

    if(interface->state == INTERFACE_DISABLED) {
        return;
    }

    /* Check for link/port protocols like LACP or LLDP */
    switch(eth->type) {
        case ETH_TYPE_LACP:
            bbl_lag_rx_lacp(interface, eth);
            return;
        default:
            break;
    }

    if(interface->type == LAG_MEMBER_INTERFACE) {
        bbl_rx_handler(interface->lag->interface, eth);
        return;
    }

    if(interface->state == INTERFACE_DOWN) {
        return;
    }

    /* Traffic for emulated A10NSP switches (over network interfaces). */
    if(interface->a10nsp && eth->mpls && eth->type == ETH_TYPE_ETH) {
        /* The inner header has no RX timestamp of its own. */
        ((bbl_ethernet_header_s*)eth->next)->mpls = eth->mpls;
        ((bbl_ethernet_header_s*)eth->next)->timestamp = eth->timestamp;
        if(!bbl_rx_stream_a10nsp(interface->a10nsp, (bbl_ethernet_header_s*)eth->next)) {
            bbl_a10nsp_rx_handler(interface->a10nsp, (bbl_ethernet_header_s*)eth->next);
        }
        return;
    }

    network_interface = bbl_rx_network_interface(interface, eth);
    if(network_interface) {
        if(!bbl_rx_stream_network(network_interface, eth)) {
            bbl_network_rx_handler(network_interface, eth);
        }
    } else if(interface->access) {
        if(!bbl_rx_stream_access(interface->access, eth)) {
            bbl_access_rx_handler(interface->access, eth);
        }
    } else if(interface->a10nsp) {
        if(!bbl_rx_stream_a10nsp(interface->a10nsp, eth)) {
            bbl_a10nsp_rx_handler(interface->a10nsp, eth);
        }
    }
}