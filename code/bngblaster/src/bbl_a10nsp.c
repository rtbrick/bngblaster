/*
 * BNG Blaster (BBL) - A10NSP Functions
 *
 * Christian Giese, September 2021
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "bbl.h"
#include "bbl_stream.h"

static uint32_t
bbl_a10nsp_ipv4_address()
{
    static uint32_t index = 0;
    index++;
    if(index > 16000000) {
        index = 1;
    }
    return htobe32(MOCK_IP_LOCAL + index);
}

void
bbl_a10nsp_interface_rate_job(timer_s *timer)
{
    bbl_a10nsp_interface_s *interface = timer->data;
    bbl_compute_avg_rate(&interface->stats.rate_packets_tx, interface->stats.packets_tx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_packets_rx, interface->stats.packets_rx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_bytes_tx, interface->stats.bytes_tx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_bytes_rx, interface->stats.bytes_rx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_stream_tx, interface->stats.stream_tx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_stream_rx, interface->stats.stream_rx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_session_ipv4_tx, interface->stats.session_ipv4_tx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_session_ipv4_rx, interface->stats.session_ipv4_rx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_session_ipv6_tx, interface->stats.session_ipv6_tx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_session_ipv6_rx, interface->stats.session_ipv6_rx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_session_ipv6pd_tx, interface->stats.session_ipv6pd_tx, timer->timestamp);
    bbl_compute_avg_rate(&interface->stats.rate_session_ipv6pd_rx, interface->stats.session_ipv6pd_rx, timer->timestamp);
}

static int
bbl_a10nsp_ari_compare(const void *key1, const void *key2)
{
    return strcmp(key1, key2);
}

static unsigned
bbl_a10nsp_ari_hash(const void *key)
{
    const uint8_t *s = key;
    uint32_t hash = 2166136261U;
    while(*s) {
        hash ^= *s++;
        hash *= 16777619U;
    }
    return hash;
}

/**
 * bbl_a10nsp_ari_add
 *
 * Add session to the agent-remote-id lookup table
 * used by A10NSP interfaces with session-lookup
 * agent-remote-id.
 *
 * @param session session
 */
void
bbl_a10nsp_ari_add(bbl_session_s *session)
{
    dict_insert_result result;

    if(!(g_ctx->a10nsp_ari_dict && session->agent_remote_id)) {
        return;
    }
    result = dict_insert(g_ctx->a10nsp_ari_dict, session->agent_remote_id);
    if(!result.inserted) {
        LOG(ERROR, "A10NSP (ID: %u) Agent-Remote-Id %s already used by session %u\n",
            session->session_id, session->agent_remote_id,
            ((bbl_session_s*)*result.datum_ptr)->session_id);
        return;
    }
    *result.datum_ptr = session;
}

/**
 * bbl_a10nsp_ari_remove
 *
 * Remove session from the agent-remote-id lookup table,
 * required before the agent-remote-id is changed or freed.
 *
 * @param session session
 */
void
bbl_a10nsp_ari_remove(bbl_session_s *session)
{
    void **search;

    if(!(g_ctx->a10nsp_ari_dict && session->agent_remote_id)) {
        return;
    }
    search = dict_search(g_ctx->a10nsp_ari_dict, session->agent_remote_id);
    if(search && *search == session) {
        dict_remove(g_ctx->a10nsp_ari_dict, session->agent_remote_id);
    }
}

/**
 * bbl_a10nsp_interfaces_add
 */
bool
bbl_a10nsp_interfaces_add()
{
    bbl_a10nsp_config_s *a10nsp_config = g_ctx->config.a10nsp_config;
    bbl_a10nsp_interface_s *a10nsp_interface;
    bbl_interface_s *interface;

    while(a10nsp_config) {
        interface = bbl_interface_get(a10nsp_config->interface);
        if(!interface) {
            LOG(ERROR, "Failed to add a10nsp interface %s (interface not found)\n", a10nsp_config->interface);
            return false;
        }
        if(interface->a10nsp) {
            LOG(ERROR, "Failed to add a10nsp interface %s (duplicate)\n", a10nsp_config->interface);
            return false;
        }
        if(interface->access || interface->network) {
            LOG(ERROR, "Failed to add a10nsp interface %s (used)\n", a10nsp_config->interface);
            return false;
        }

        a10nsp_interface = calloc(1, sizeof(bbl_a10nsp_interface_s));
        interface->a10nsp = a10nsp_interface;
        a10nsp_config->a10nsp_interface = a10nsp_interface;

        CIRCLEQ_INSERT_TAIL(&g_ctx->a10nsp_interface_qhead, a10nsp_interface, a10nsp_interface_qnode);

        /* Init interface */
        a10nsp_interface->name = a10nsp_config->interface;
        a10nsp_interface->interface = interface;
        a10nsp_interface->ifindex = interface->ifindex;

        /* Init TXQ */
        a10nsp_interface->txq = bbl_txq_alloc(BBL_TXQ_DEFAULT_SIZE);
        if(!a10nsp_interface->txq) {
            LOG(ERROR, "Failed to add a10nsp interface %s (TXQ allocation failed)\n", a10nsp_config->interface);
            return false;
        }

        /* Init ethernet */
        a10nsp_interface->qinq = a10nsp_config->qinq;

        /* Init session lookup by agent-remote-id */
        if(a10nsp_config->session_lookup_ari) {
            a10nsp_interface->session_lookup_ari = true;
            a10nsp_interface->pppoe_session_table = calloc(UINT16_MAX+1, sizeof(bbl_session_s*));
            a10nsp_interface->pppoe_session_id_next = 1;
            if(!g_ctx->a10nsp_ari_dict) {
                g_ctx->a10nsp_ari_dict = hashtable_dict_new(bbl_a10nsp_ari_compare, bbl_a10nsp_ari_hash, BBL_SESSION_HASHTABLE_SIZE);
            }
            if(!(a10nsp_interface->pppoe_session_table && g_ctx->a10nsp_ari_dict)) {
                LOG(ERROR, "Failed to add a10nsp interface %s (session table allocation failed)\n", a10nsp_config->interface);
                return false;
            }
        }
        if(*(uint32_t*)a10nsp_config->mac) {
            memcpy(a10nsp_interface->mac, a10nsp_config->mac, ETH_ADDR_LEN);
        } else {
            memcpy(a10nsp_interface->mac, interface->mac, ETH_ADDR_LEN);
        }      

        /* TX list init */
        CIRCLEQ_INIT(&a10nsp_interface->session_tx_qhead);

        /* Timer to compute periodic rates */
        timer_add_periodic(&g_ctx->timer_root, &a10nsp_interface->rate_job, "Rate Computation", 1, 0, a10nsp_interface,
                           &bbl_a10nsp_interface_rate_job);
        a10nsp_interface->rate_job->reset = false;
        LOG(DEBUG, "Added a10nsp interface %s\n", a10nsp_config->interface);
        a10nsp_config = a10nsp_config->next;
    }
    return true;
}

/**
 * bbl_a10nsp_interface_get
 *
 * @brief This function returns the A10NSP interface
 * with the given name or the first A10NSP 
 * interface found if name is NULL.
 *
 * @param interface_name interface name
 * @return a10nsp interface
 */
bbl_a10nsp_interface_s*
bbl_a10nsp_interface_get(char *interface_name)
{
    struct bbl_interface_ *interface;

    CIRCLEQ_FOREACH(interface, &g_ctx->interface_qhead, interface_qnode) {
        if(interface_name) {
            if(strcmp(interface->name, interface_name) == 0) {
                return interface->a10nsp;
            }
        } else if(interface->a10nsp) {
            return interface->a10nsp;
        }
    }
    return NULL;
}

void
bbl_a10nsp_session_free(bbl_session_s *session)
{
    bbl_a10nsp_interface_s *interface;

    if(session->a10nsp_session) {
        interface = session->a10nsp_session->a10nsp_interface;
        if(interface->pppoe_session_table &&
           interface->pppoe_session_table[session->a10nsp_session->pppoe_session_id] == session) {
            interface->pppoe_session_table[session->a10nsp_session->pppoe_session_id] = NULL;
        }
        if(session->a10nsp_session->pppoe_aci) {
            free(session->a10nsp_session->pppoe_aci);
        }
        if(session->a10nsp_session->pppoe_ari) {
            free(session->a10nsp_session->pppoe_ari);
        }
        if(session->a10nsp_session->dhcp_aci) {
            free(session->a10nsp_session->dhcp_aci);
        }
        if(session->a10nsp_session->dhcp_ari) {
            free(session->a10nsp_session->dhcp_ari);
        }
        if(session->a10nsp_session->dhcpv6_aci) {
            free(session->a10nsp_session->dhcpv6_aci);
        }
        if(session->a10nsp_session->dhcpv6_ari) {
            free(session->a10nsp_session->dhcpv6_ari);
        }
        free(session->a10nsp_session);
        session->a10nsp_session = NULL;
    }
}
static void
bbl_a10nsp_tx_mpls(bbl_a10nsp_interface_s *interface,
                   bbl_a10nsp_session_s *a10nsp_session,
                   bbl_ethernet_header_s *eth) 
{
    bbl_ethernet_header_s eth_mpls = {0};
    bbl_mpls_s mpls_transport = {0};
    bbl_mpls_s mpls_service = {0};

    eth_mpls.dst = interface->network_interface->gateway6_mac;
    eth_mpls.src = interface->mac;
    eth_mpls.vlan_outer = interface->network_interface->vlan;
    eth_mpls.vlan_inner = interface->network_interface->inner_vlan;
    eth_mpls.qinq = interface->network_interface->qinq;
    eth_mpls.type = ETH_TYPE_ETH;
    eth_mpls.next = eth;
    mpls_service.label = a10nsp_session->label;
    mpls_service.ttl = 64;
    if(interface->tx_label) {
        mpls_transport.label = interface->tx_label;
        mpls_transport.ttl = 64;
        mpls_transport.next = &mpls_service;
        eth_mpls.mpls = &mpls_transport;
    } else {
        eth_mpls.mpls = &mpls_service;
    }
    if(bbl_txq_to_buffer(interface->txq, &eth_mpls) == BBL_TXQ_OK) {
        a10nsp_session->stats.packets_tx++;
    }
}

static void
bbl_a10nsp_tx(bbl_a10nsp_interface_s *interface,
              bbl_a10nsp_session_s *a10nsp_session,
              bbl_ethernet_header_s *eth) 
{
    uint32_t len = eth->length + A10NSP_REPLY_GROWTH;

    /* Replies echo received tags and options and must fit the TXQ slot,
     * over MPLS with the outer ethernet header, 2 labels and 3 VLAN tags. */
    if(interface->network_interface) {
        len += 14 + 5 * sizeof(uint32_t);
    }
    if(len > interface->txq->buffer_len) {
        return;
    }
    if(interface->network_interface) {
        bbl_a10nsp_tx_mpls(interface, a10nsp_session, eth);
    } else if (bbl_txq_to_buffer(interface->txq, eth) == BBL_TXQ_OK) {
        a10nsp_session->stats.packets_tx++;
    }
}

static void
bbl_a10nsp_pppoe_send_ra(bbl_a10nsp_interface_s *interface,
                         bbl_session_s *session,
                         bbl_ethernet_header_s *eth,
                         uint8_t *dst)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    bbl_ipv6_s ipv6 = {0};
    bbl_icmpv6_s icmpv6 = {0};

    pppoes->protocol = PROTOCOL_IPV6;
    pppoes->next = &ipv6;

    if(dst) {
        ipv6.dst = dst;
    } else {
        ipv6.dst = (void*)ipv6_multicast_all_nodes;
    }
    ipv6.src = (void*)ipv6_link_local_address;
    ipv6.protocol = IPV6_NEXT_HEADER_ICMPV6;
    ipv6.ttl = 255;
    ipv6.next = &icmpv6;

    icmpv6.type = IPV6_ICMPV6_ROUTER_ADVERTISEMENT;
    icmpv6.code = 0;
    icmpv6.flags = ICMPV6_FLAGS_OTHER_CONFIG;
    icmpv6.lifetime = 1800;
    memcpy(&icmpv6.prefix, &mock_ipv6_ra_prefix, sizeof(ipv6_prefix));

    bbl_a10nsp_tx(interface, a10nsp_session, eth);
}

/**
 * bbl_a10nsp_pppoe_session_id_alloc
 *
 * Allocate a free PPPoE session-id (1..65534) for sessions
 * on interfaces with session-lookup agent-remote-id, where
 * session packets can't be mapped by the client MAC address.
 */
static bool
bbl_a10nsp_pppoe_session_id_alloc(bbl_a10nsp_interface_s *interface,
                                  bbl_session_s *session)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    uint16_t session_id = a10nsp_session->pppoe_session_id;
    uint32_t i;

    if(a10nsp_session->a10nsp_interface != interface) {
        LOG(PPPOE, "A10NSP (ID: %u) PADR received on %s, but session is bound to %s\n",
            session->session_id, interface->name, a10nsp_session->a10nsp_interface->name);
        return false;
    }
    if(session_id && interface->pppoe_session_table[session_id] == session) {
        /* PADR retry */
        return true;
    }
    for(i = 0; i < 0xfffe; i++) {
        session_id = interface->pppoe_session_id_next;
        interface->pppoe_session_id_next = (session_id % 0xfffe) + 1;
        if(!interface->pppoe_session_table[session_id]) {
            interface->pppoe_session_table[session_id] = session;
            a10nsp_session->pppoe_session_id = session_id;
            return true;
        }
    }
    LOG(ERROR, "A10NSP (ID: %u) No free PPPoE session-id on interface %s\n",
        session->session_id, interface->name);
    return false;
}

static void
bbl_a10nsp_pppoed_handler(bbl_a10nsp_interface_s *interface,
                          bbl_session_s *session,
                          bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_pppoe_discovery_s *pppoed = (bbl_pppoe_discovery_s*)eth->next;
    uint8_t ac_cookie[16];
    uint8_t i;

    /* The peer MAC changes if the session moves
     * to another LAC (session-lookup agent-remote-id). */
    memcpy(a10nsp_session->peer_mac, eth->dst, ETH_ADDR_LEN);

    switch(pppoed->code) {
        case PPPOE_PADI:
            pppoed->code = PPPOE_PADO;
            /* Init random AC-Cookie */
            for(i = 0; i < sizeof(ac_cookie); i++) {
                ac_cookie[i] = rand();
            }
            pppoed->ac_cookie = ac_cookie;
            pppoed->ac_cookie_len = sizeof(ac_cookie);
            if(pppoed->access_line) {
                if(pppoed->access_line->aci) {
                    if(a10nsp_session->pppoe_aci) {
                        free(a10nsp_session->pppoe_aci);
                    }
                    a10nsp_session->pppoe_aci = strdup(pppoed->access_line->aci);
                }
                if(pppoed->access_line->ari) {
                    if(a10nsp_session->pppoe_ari) {
                        free(a10nsp_session->pppoe_ari);
                    }
                    a10nsp_session->pppoe_ari = strdup(pppoed->access_line->ari);
                }
            }
            break;
        case PPPOE_PADR:
            pppoed->code = PPPOE_PADS;
            if(interface->session_lookup_ari) {
                if(!bbl_a10nsp_pppoe_session_id_alloc(interface, session)) {
                    return;
                }
            } else {
                /* Map to 1..65534, 0 and 0xffff are reserved (RFC 2516). */
                a10nsp_session->pppoe_session_id = ((session->session_id - 1) % 0xfffe) + 1;
            }
            pppoed->session_id = a10nsp_session->pppoe_session_id;
            break;
        default:
            return;
    }
    pppoed->access_line = NULL;
    pppoed->service_name = (uint8_t*)A10NSP_PPPOE_SERVICE_NAME;
    pppoed->service_name_len = sizeof(A10NSP_PPPOE_SERVICE_NAME)-1;
    pppoed->ac_name = (uint8_t*)A10NSP_PPPOE_AC_NAME;
    pppoed->ac_name_len = sizeof(A10NSP_PPPOE_AC_NAME)-1;
    bbl_a10nsp_tx(interface, a10nsp_session, eth);
    return;
}

static void
bbl_a10nsp_lcp_handler(bbl_a10nsp_interface_s *interface,
                       bbl_session_s *session,
                       bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    bbl_lcp_s *lcp = (bbl_lcp_s*)pppoes->next;
    static bbl_lcp_s lcp_request = {0};

    switch(lcp->code) {
        case PPP_CODE_CONF_REQUEST:
            lcp->code = PPP_CODE_CONF_ACK;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            memset(&lcp_request, 0x0, sizeof(bbl_lcp_s));
            lcp_request.code = PPP_CODE_CONF_REQUEST;
            lcp_request.identifier = 1;
            lcp_request.auth = PROTOCOL_PAP;
            lcp_request.mru = PPPOE_DEFAULT_MRU;
            lcp_request.magic = lcp->magic+1;
            pppoes->next = &lcp_request;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            break;
        case PPP_CODE_ECHO_REQUEST:
            lcp->code = PPP_CODE_ECHO_REPLY;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            break;
        case PPP_CODE_TERM_REQUEST:
            lcp->code = PPP_CODE_TERM_ACK;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            break;
        default:
            break;
    }
}

static void
bbl_a10nsp_pap_handler(bbl_a10nsp_interface_s *interface,
                       bbl_session_s *session,
                       bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    bbl_pap_s *pap = (bbl_pap_s*)pppoes->next;
    static bbl_pap_s pap_response = {0};

    memset(&pap_response, 0x0, sizeof(bbl_pap_s));
    pap_response.code = PAP_CODE_ACK;
    pap_response.identifier = pap->identifier;
    pap_response.reply_message = A10NSP_REPLY_MESSAGE;
    pap_response.reply_message_len = sizeof(A10NSP_REPLY_MESSAGE)-1;
    pppoes->next = &pap_response;
    bbl_a10nsp_tx(interface, a10nsp_session, eth);
}

static void
bbl_a10nsp_ipcp_handler(bbl_a10nsp_interface_s *interface,
                        bbl_session_s *session,
                        bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    bbl_ipcp_s *ipcp = (bbl_ipcp_s*)pppoes->next;
    static bbl_ipcp_s ipcp_request = {0};

    UNUSED(session);

    switch(ipcp->code) {
        case PPP_CODE_CONF_REQUEST:
            if(ipcp->address != a10nsp_session->ipv4_address) {
                ipcp->options = NULL;
                ipcp->options_len = 0;
                ipcp->code = PPP_CODE_CONF_NAK;
                ipcp->address = a10nsp_session->ipv4_address;
                ipcp->option_address = true;
                if(ipcp->option_dns1) {
                    ipcp->dns1 = MOCK_DNS1;
                }
                if(ipcp->option_dns2) {
                    ipcp->dns2 = MOCK_DNS2;
                }
                bbl_a10nsp_tx(interface, a10nsp_session, eth);
                break;
            }
            /* The own configure-request is sent with the configure-ack
             * only, otherwise each nak would be followed by a further
             * request, which the client must handle as renegotiation
             * once opened (RFC 1661 section 4.1). */
            ipcp->code = PPP_CODE_CONF_ACK;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            memset(&ipcp_request, 0x0, sizeof(bbl_ipcp_s));
            ipcp_request.code = PPP_CODE_CONF_REQUEST;
            ipcp_request.identifier = 1;
            ipcp_request.address = MOCK_IP_LOCAL;
            ipcp_request.option_address = true;
            pppoes->next = &ipcp_request;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            break;
        case PPP_CODE_TERM_REQUEST:
            ipcp->code = PPP_CODE_TERM_ACK;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            break;
        default:
            break;
    }
}

static void
bbl_a10nsp_ip6cp_handler(bbl_a10nsp_interface_s *interface,
                         bbl_session_s *session,
                         bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    bbl_ip6cp_s *ip6cp = (bbl_ip6cp_s*)pppoes->next;
    static bbl_ip6cp_s ip6cp_request = {0};

    UNUSED(session);

    switch(ip6cp->code) {
        case PPP_CODE_CONF_REQUEST:
            ip6cp->code = PPP_CODE_CONF_ACK;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            memset(&ip6cp_request, 0x0, sizeof(bbl_ip6cp_s));
            ip6cp_request.code = PPP_CODE_CONF_REQUEST;
            ip6cp_request.identifier = 1;
            ip6cp_request.ipv6_identifier = 1;
            pppoes->next = &ip6cp_request;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            break;
        case PPP_CODE_CONF_ACK:
            bbl_a10nsp_pppoe_send_ra(interface, session, eth, NULL);
            break;
        case PPP_CODE_TERM_REQUEST:
            ip6cp->code = PPP_CODE_TERM_ACK;
            bbl_a10nsp_tx(interface, a10nsp_session, eth);
            break;
        default:
            break;
    }
}

static void
bbl_a10nsp_pppoe_dhcpv6_handler(bbl_a10nsp_interface_s *interface,
                                bbl_session_s *session,
                                bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    bbl_ipv6_s *ipv6 = (bbl_ipv6_s*)pppoes->next;
    bbl_udp_s *udp = (bbl_udp_s*)ipv6->next;
    bbl_dhcpv6_s *dhcpv6 = (bbl_dhcpv6_s*)udp->next;

    switch(dhcpv6->type) {
        case DHCPV6_MESSAGE_SOLICIT:
            dhcpv6->type = dhcpv6->rapid ? DHCPV6_MESSAGE_REPLY : DHCPV6_MESSAGE_ADVERTISE;
            break;
        case DHCPV6_MESSAGE_REQUEST:
        case DHCPV6_MESSAGE_RENEW:
        case DHCPV6_MESSAGE_REBIND:
        case DHCPV6_MESSAGE_RELEASE:
            dhcpv6->type = DHCPV6_MESSAGE_REPLY;
            break;
        default:
            return;
    }

    ipv6->dst = ipv6->src;
    ipv6->src = (void*)ipv6_link_local_address;
    ipv6->ttl = 255;
    udp->src = DHCPV6_UDP_SERVER;
    udp->dst = DHCPV6_UDP_CLIENT;
    dhcpv6->server_duid = (void*)mock_dhcpv6_server_duid;
    dhcpv6->server_duid_len = sizeof(mock_dhcpv6_server_duid);
    dhcpv6->rapid = false;
    dhcpv6->oro = false;
    dhcpv6->dns1 = NULL;
    dhcpv6->dns2 = NULL;
    if(dhcpv6->ia_na_iaid) {
        dhcpv6->ia_na_option_len = 0;
        dhcpv6->ia_na_address = (void*)&mock_ipv6_ia_na;
        dhcpv6->ia_na_t1 = 300;
        dhcpv6->ia_na_t2 = 600;
        dhcpv6->ia_na_preferred_lifetime = 900;
        dhcpv6->ia_na_valid_lifetime = 1800;
    }
    if(dhcpv6->ia_pd_iaid) {
        dhcpv6->ia_pd_option_len = 0;
        dhcpv6->ia_pd_prefix = (void*)&mock_ipv6_ia_pd;
        dhcpv6->ia_pd_t1 = 300;
        dhcpv6->ia_pd_t2 = 600;
        dhcpv6->ia_pd_preferred_lifetime = 900;
        dhcpv6->ia_pd_valid_lifetime = 1800;
    }
    bbl_a10nsp_tx(interface, a10nsp_session, eth);
}

static void
bbl_a10nsp_pppoe_ipv6_handler(bbl_a10nsp_interface_s *interface,
                              bbl_session_s *session,
                              bbl_ethernet_header_s *eth)
{
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    bbl_ipv6_s *ipv6 = (bbl_ipv6_s*)pppoes->next;
    bbl_icmpv6_s *icmpv6;
    bbl_udp_s *udp;

    if(!ipv6) {
        return;
    }

    switch(ipv6->protocol) {
        case IPV6_NEXT_HEADER_ICMPV6:
            icmpv6 = (bbl_icmpv6_s*)ipv6->next;
            if(icmpv6 && icmpv6->type == IPV6_ICMPV6_ROUTER_SOLICITATION) {
                bbl_a10nsp_pppoe_send_ra(interface, session, eth, ipv6->src);
            }
            break;
        case IPV6_NEXT_HEADER_UDP:
            udp = (bbl_udp_s*)ipv6->next;
            if(udp && udp->next && udp->dst == DHCPV6_UDP_SERVER) {
                bbl_a10nsp_pppoe_dhcpv6_handler(interface, session, eth);
            }
            break;
        default:
            break;
    }
}

static void
bbl_a10nsp_pppoes_handler(bbl_a10nsp_interface_s *interface,
                          bbl_session_s *session,
                          bbl_ethernet_header_s *eth)
{
    bbl_pppoe_session_s *pppoes = (bbl_pppoe_session_s*)eth->next;
    switch(pppoes->protocol) {
        case PROTOCOL_LCP:
            bbl_a10nsp_lcp_handler(interface, session, eth);
            break;
        case PROTOCOL_PAP:
            bbl_a10nsp_pap_handler(interface, session, eth);
            break;
        case PROTOCOL_IPCP:
            bbl_a10nsp_ipcp_handler(interface, session, eth);
            break;
        case PROTOCOL_IP6CP:
            bbl_a10nsp_ip6cp_handler(interface, session, eth);
            break;
        case PROTOCOL_IPV6:
            bbl_a10nsp_pppoe_ipv6_handler(interface, session, eth);
            break;
        default:
            break;
    }
}

static void
bbl_a10nsp_arp_handler(bbl_a10nsp_interface_s *interface,
                       bbl_session_s *session,
                       bbl_ethernet_header_s *eth)
{
    bbl_arp_s *arp = (bbl_arp_s*)eth->next;
    uint32_t target_ip = arp->target_ip;

    if(arp->code == ARP_REQUEST) {
        arp->code = ARP_REPLY;
        arp->target = arp->sender;
        arp->target_ip = arp->sender_ip;
        arp->sender = interface->mac;
        arp->sender_ip = target_ip;
        bbl_a10nsp_tx(interface, session->a10nsp_session, eth);
    }
}

static void
bbl_a10nsp_dhcp_handler(bbl_a10nsp_interface_s *interface,
                        bbl_session_s *session,
                        bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_ipv4_s *ipv4 = (bbl_ipv4_s*)eth->next;
    bbl_udp_s *udp = (bbl_udp_s*)ipv4->next;
    bbl_dhcp_s *dhcp = (bbl_dhcp_s*)udp->next;
    switch(dhcp->type) {
        case DHCP_MESSAGE_DISCOVER:
            dhcp->type = DHCP_MESSAGE_OFFER;
            if(dhcp->access_line) {
                if(dhcp->access_line->aci) {
                    if(a10nsp_session->dhcp_aci) {
                        free(a10nsp_session->dhcp_aci);
                    }
                    a10nsp_session->dhcp_aci = strdup(dhcp->access_line->aci);
                }
                if(dhcp->access_line->ari) {
                    if(a10nsp_session->dhcp_ari) {
                        free(a10nsp_session->dhcp_ari);
                    }
                    a10nsp_session->dhcp_ari = strdup(dhcp->access_line->ari);
                }
            }
            break;
        case DHCP_MESSAGE_REQUEST:
        case DHCP_MESSAGE_RELEASE:
            dhcp->type = DHCP_MESSAGE_ACK;
            break;
        default:
            return;
    }
    ipv4->src = MOCK_IP_LOCAL;
    ipv4->dst = IPV4_BROADCAST;
    udp->src = DHCP_UDP_SERVER;
    udp->dst = DHCP_UDP_CLIENT;
    dhcp->header->op = BOOTREPLY;
    dhcp->header->secs = 0;
    dhcp->header->hops = 0;
    dhcp->header->yiaddr = a10nsp_session->ipv4_address;
    dhcp->header->siaddr = MOCK_IP_LOCAL;
    dhcp->parameter_request_list = false;
    dhcp->client_identifier = NULL;
    dhcp->access_line = NULL;
    dhcp->option_server_identifier = true;
    dhcp->server_identifier = MOCK_IP_LOCAL;
    dhcp->option_address = true;
    dhcp->address = a10nsp_session->ipv4_address;
    dhcp->option_router = true;
    dhcp->router = MOCK_IP_LOCAL;
    dhcp->option_lease_time = true;
    dhcp->lease_time = 120;
    bbl_a10nsp_tx(interface, a10nsp_session, eth);
}

static void
bbl_a10nsp_dhcpv6_handler(bbl_a10nsp_interface_s *interface,
                          bbl_session_s *session,
                          bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_ipv6_s *ipv6 = (bbl_ipv6_s*)eth->next;
    bbl_udp_s *udp = (bbl_udp_s*)ipv6->next;

    bbl_dhcpv6_s *dhcpv6 = (bbl_dhcpv6_s*)udp->next;
    bbl_dhcpv6_s *dhcpv6_outer = dhcpv6;

    if(dhcpv6->type == DHCPV6_MESSAGE_RELAY_FORW) {
        if(!dhcpv6->relay_message) {
            /* Invalid request. */
            return;
        }
        dhcpv6 = dhcpv6->relay_message;
        dhcpv6_outer->type = DHCPV6_MESSAGE_RELAY_REPL;
        udp->dst = DHCPV6_UDP_SERVER;
    } else {
        udp->dst = DHCPV6_UDP_CLIENT;
    }

    switch(dhcpv6->type) {
        case DHCPV6_MESSAGE_SOLICIT:
            if(dhcpv6->rapid) {
                dhcpv6->type = DHCPV6_MESSAGE_REPLY;
            } else {
                dhcpv6->type = DHCPV6_MESSAGE_ADVERTISE;
            }
            break;
        case DHCPV6_MESSAGE_REQUEST:
        case DHCPV6_MESSAGE_RENEW:
        case DHCPV6_MESSAGE_REBIND:
        case DHCPV6_MESSAGE_RELEASE:
            dhcpv6->type = DHCPV6_MESSAGE_REPLY;
            break;
        default:
            return;
    }

    if(dhcpv6_outer->access_line) {
        if(dhcpv6_outer->access_line->aci) {
            if(a10nsp_session->dhcpv6_aci) {
                free(a10nsp_session->dhcpv6_aci);
            }
            a10nsp_session->dhcpv6_aci = strdup(dhcpv6_outer->access_line->aci);
        }
        if(dhcpv6_outer->access_line->ari) {
            if(a10nsp_session->dhcpv6_ari) {
                free(a10nsp_session->dhcpv6_ari);
            }
            a10nsp_session->dhcpv6_ari = strdup(dhcpv6_outer->access_line->ari);
        }
        dhcpv6_outer->access_line = NULL;
    }

    ipv6->dst = ipv6->src;
    ipv6->src = (void*)ipv6_link_local_address;
    ipv6->ttl = 255;
    udp->src = DHCPV6_UDP_SERVER;

    dhcpv6->server_duid = (void*)mock_dhcpv6_server_duid;
    dhcpv6->server_duid_len = sizeof(mock_dhcpv6_server_duid);
    dhcpv6->rapid = false;
    dhcpv6->oro = false;
    dhcpv6->dns1 = NULL;
    dhcpv6->dns2 = NULL;
    if(dhcpv6->ia_na_iaid) {
        dhcpv6->ia_na_option_len = 0;
        dhcpv6->ia_na_address = (void*)&mock_ipv6_ia_na;
        dhcpv6->ia_na_t1 = 300;
        dhcpv6->ia_na_t2 = 600;
        dhcpv6->ia_na_preferred_lifetime = 900;
        dhcpv6->ia_na_valid_lifetime = 1800;
    }
    if(dhcpv6->ia_pd_iaid) {
        dhcpv6->ia_pd_option_len = 0;
        dhcpv6->ia_pd_prefix = (void*)&mock_ipv6_ia_pd;
        dhcpv6->ia_pd_t1 = 300;
        dhcpv6->ia_pd_t2 = 600;
        dhcpv6->ia_pd_preferred_lifetime = 900;
        dhcpv6->ia_pd_valid_lifetime = 1800;
    }
    bbl_a10nsp_tx(interface, a10nsp_session, eth);
}

static void
bbl_a10nsp_icmpv6_handler(bbl_a10nsp_interface_s *interface,
                        bbl_session_s *session,
                        bbl_ethernet_header_s *eth)
{
    bbl_a10nsp_session_s *a10nsp_session = session->a10nsp_session;
    bbl_ipv6_s *ipv6 = (bbl_ipv6_s*)eth->next;
    bbl_icmpv6_s *icmpv6 = (bbl_icmpv6_s*)ipv6->next;

    switch(icmpv6->type) {
        case IPV6_ICMPV6_ROUTER_SOLICITATION:
            icmpv6->type = IPV6_ICMPV6_ROUTER_ADVERTISEMENT;
            icmpv6->flags = ICMPV6_FLAGS_MANAGED | ICMPV6_FLAGS_OTHER_CONFIG;
            icmpv6->mac = interface->mac;
            memcpy(&icmpv6->prefix, &mock_ipv6_ra_prefix, sizeof(ipv6_prefix));
            icmpv6->data_len = 0;
            break;
        default:
            return;
    }

    ipv6->src = (void*)ipv6_link_local_address;
    ipv6->dst = (void*)ipv6_multicast_all_nodes;
    ipv6->ttl = 255;
    bbl_a10nsp_tx(interface, a10nsp_session, eth);
}

static void
bbl_a10nsp_ipv4_handler(bbl_a10nsp_interface_s *interface,
                        bbl_session_s *session,
                        bbl_ethernet_header_s *eth)
{
    bbl_ipv4_s *ipv4 = (bbl_ipv4_s*)eth->next;
    bbl_udp_s *udp;

    switch(ipv4->protocol) {
        case PROTOCOL_IPV4_UDP:
            udp = (bbl_udp_s*)ipv4->next;
            if(udp->protocol == UDP_PROTOCOL_DHCP) {
                bbl_a10nsp_dhcp_handler(interface, session, eth);
            }
            break;
        default:
            break;
    }
}

static void
bbl_a10nsp_ipv6_handler(bbl_a10nsp_interface_s *interface,
                        bbl_session_s *session,
                        bbl_ethernet_header_s *eth)
{
    bbl_ipv6_s *ipv6 = (bbl_ipv6_s*)eth->next;
    bbl_udp_s *udp;

    switch(ipv6->protocol) {
        case IPV6_NEXT_HEADER_UDP:
            udp = (bbl_udp_s*)ipv6->next;
            if(udp->protocol == UDP_PROTOCOL_DHCPV6) {
                bbl_a10nsp_dhcpv6_handler(interface, session, eth);
            }
            break;
        case IPV6_NEXT_HEADER_ICMPV6:
            bbl_a10nsp_icmpv6_handler(interface, session, eth);
            break;
        default:
            break;
    }
}

/**
 * bbl_a10nsp_dynamic
 * 
 * Dynamically changes the A10NSP TX interface for downstream traffic streams.
 * Required when A10NSP is dynamically selected.
 * 
 * This feature is disabled by default and operates only on interfaces 
 * without multithreading enabled.
 * 
 * See GitHub Issue (#343) for details. 
 */
static void
bbl_a10nsp_dynamic(bbl_a10nsp_interface_s *interface,
                   bbl_session_s *session )
{
    bbl_stream_s *stream = session->streams.head;
    bbl_stream_s *stream_next = NULL;
    bbl_stream_s *stream_prev = NULL;

    bbl_lag_s *lag;
    bbl_lag_member_s *member;
    io_handle_s *io_new;
    uint8_t key;

    while(stream) {
        if(stream->direction == BBL_DIRECTION_DOWN && stream->tx_flags & STREAM_FLAG_A10NSP &&
           stream->tx_a10nsp_interface != interface) {
            if((stream->tx_flags & STREAM_FLAG_THREADED) ||
               (interface->interface && interface->interface->io.tx && interface->interface->io.tx->thread) ||
               (interface->interface && interface->interface->lag && interface->interface->lag->tx_threads)) {
                LOG(ERROR, "A10NSP (ID: %u) Failed to change TX interface of stream %u from %s to %s\n",
                    session->session_id, stream->flow_id, stream->tx_a10nsp_interface->name, interface->name);
            } else {
                LOG(DEBUG, "A10NSP (ID: %u) Change TX interface of stream %u from %s to %s\n",
                    session->session_id, stream->flow_id, stream->tx_a10nsp_interface->name, interface->name);

                if(stream->tx_flags & STREAM_FLAG_LAG) {
                    /* Remove stream from LAG interface */
                    lag = stream->tx_a10nsp_interface->interface->lag;
                    stream_next = lag->stream_head;
                    stream_prev = NULL;
                    while(stream_next) {
                        if(stream_next == stream) {
                            if(lag->stream_count) lag->stream_count--;
                            if(stream_prev) {
                                stream_prev->lag_next = stream->lag_next;
                            } else {
                                lag->stream_head = stream->lag_next;
                            }
                            stream->tx_flags &= (uint16_t)~STREAM_FLAG_LAG;
                            stream->lag_next = NULL;
                            stream_next = NULL;
                        } else {
                            stream_prev = stream_next;
                            stream_next = stream_next->lag_next;
                        }
                    }
                }
                stream->tx_a10nsp_interface = interface;

                /* Move stream */
                if(interface->interface->type == LAG_INTERFACE) {
                    lag = interface->interface->lag;
                    stream->tx_flags |= STREAM_FLAG_LAG;
                    stream->lag_next = lag->stream_head;
                    lag->stream_head = stream;
                    lag->stream_count++;
                    if(lag->active_count) {
                        key = rand() % lag->active_count;
                        member = lag->active_list[key];
                    } else {
                        member = CIRCLEQ_FIRST(&lag->lag_member_qhead);
                    }
                    io_new = member->interface->io.tx;
                    stream->tx_interface = lag->interface;
                } else {
                    io_new = interface->interface->io.tx;
                    stream->tx_interface = interface->interface;
                }

                if(io_new && stream->io && io_new != stream->io) {
                    /* IO changed. */
                    stream->io->update_streams = true;
                    stream->io = io_new;
                    stream->update_pps = true;
                } else if(stream->io) {
                    /* IO unchanged. */
                    stream->update_pps = true;
                    stream->io->update_streams = true;
                } else if(io_new) {
                    /* IO was not assigned before. */
                    stream->io = io_new;
                    io_stream_add(io_new, stream);
                }
            }
        }
        stream = stream->session_next;
    }
}

static void
bbl_a10nsp_session_init(bbl_a10nsp_interface_s *interface,
                        bbl_session_s *session,
                        bbl_ethernet_header_s *eth)
{
    bbl_mpls_s *mpls;
    bbl_a10nsp_session_s *a10nsp_session;

    session->a10nsp_interface = interface;

    a10nsp_session = calloc(1, sizeof(bbl_a10nsp_session_s));
    a10nsp_session->session = session;
    a10nsp_session->ipv4_address = bbl_a10nsp_ipv4_address();
    a10nsp_session->a10nsp_interface = interface;
    a10nsp_session->s_vlan = eth->vlan_outer;
    a10nsp_session->c_vlan = eth->vlan_inner;
    a10nsp_session->qinq_received = eth->qinq;
    memcpy(a10nsp_session->peer_mac, eth->src, ETH_ADDR_LEN);
    if(eth->mpls) {
        mpls = eth->mpls;
        while(mpls->next) {
            mpls = mpls->next;
        }
        a10nsp_session->label = mpls->label; 
        LOG(DEBUG, "A10NSP (ID: %u) Session created on interface %s with S-VLAN %d and MPLS label %u\n",
            session->session_id, interface->name, eth->vlan_outer, mpls->label);
    } else {
        LOG(DEBUG, "A10NSP (ID: %u) Session created on interface %s with S-VLAN %d\n",
            session->session_id, interface->name, eth->vlan_outer);

        if(g_ctx->config.a10nsp_dynamic) {
            bbl_a10nsp_dynamic(interface, session);
        }
    }

    session->a10nsp_session = a10nsp_session;
    return;
}

/**
 * bbl_a10nsp_rx
 *
 * This function handles all received session
 * traffic on a10nsp interfaces.
 *
 * @param interface Receiving interface.
 * @param session Client session.
 * @param eth Received ethernet packet.
 */
static void
bbl_a10nsp_rx(bbl_a10nsp_interface_s *interface,
              bbl_session_s *session,
              bbl_ethernet_header_s *eth)
{
    /* Create A10NSP session if not already present */
    if(!session->a10nsp_session) {
        /* The A10NSP session is freed with the termination, frames
         * sent with the termination (e.g. PADT) or received in flight
         * must not create it again with the old interface, VLAN and
         * label, which would be kept for the next connection. */
        if(session->session_state == BBL_TERMINATED ||
           session->session_state == BBL_IDLE ||
           (eth->type == ETH_TYPE_PPPOE_DISCOVERY &&
            ((bbl_pppoe_discovery_s*)eth->next)->code == PPPOE_PADT)) {
            return;
        }
        bbl_a10nsp_session_init(interface, session, eth);
    }
    session->a10nsp_session->stats.packets_rx++;

    /* Swap source/destination MAC addresses for response ... */
    eth->dst = eth->src;
    eth->src = interface->mac;
    eth->qinq = interface->qinq;
    eth->mpls = NULL;
    switch(eth->type) {
        case ETH_TYPE_PPPOE_DISCOVERY:
            bbl_a10nsp_pppoed_handler(interface, session, eth);
            break;
        case ETH_TYPE_PPPOE_SESSION:
            bbl_a10nsp_pppoes_handler(interface, session, eth);
            break;
        case ETH_TYPE_ARP:
            bbl_a10nsp_arp_handler(interface, session, eth);
            break;
        case ETH_TYPE_IPV4:
            bbl_a10nsp_ipv4_handler(interface, session, eth);
            break;
        case ETH_TYPE_IPV6:
            bbl_a10nsp_ipv6_handler(interface, session, eth);
            break;
        default:
            break;
    }
    return;
}

static bbl_session_s *
bbl_a10nsp_session_lookup_pppoe(bbl_a10nsp_interface_s *interface,
                                bbl_ethernet_header_s *eth,
                                uint16_t pppoe_session_id)
{
    bbl_session_s *session = interface->pppoe_session_table[pppoe_session_id];
    if(session && session->a10nsp_session &&
       memcmp(session->a10nsp_session->peer_mac, eth->src, ETH_ADDR_LEN) == 0) {
        return session;
    }
    return NULL;
}

/**
 * bbl_a10nsp_session_lookup_ari
 *
 * Session lookup for PPPoE sessions received with a source
 * MAC address not derived from the session (e.g. LAC translating
 * L2TP to PPPoE). Discovery packets are mapped by agent-remote-id
 * and session packets or PADT by the assigned PPPoE session-id.
 */
static bbl_session_s *
bbl_a10nsp_session_lookup_ari(bbl_a10nsp_interface_s *interface,
                              bbl_ethernet_header_s *eth)
{
    bbl_pppoe_discovery_s *pppoed;
    void **search;

    switch(eth->type) {
        case ETH_TYPE_PPPOE_DISCOVERY:
            pppoed = (bbl_pppoe_discovery_s*)eth->next;
            if(pppoed->code == PPPOE_PADI || pppoed->code == PPPOE_PADR) {
                if(pppoed->access_line && pppoed->access_line->ari) {
                    search = dict_search(g_ctx->a10nsp_ari_dict, pppoed->access_line->ari);
                    if(search) {
                        return *search;
                    }
                }
                return NULL;
            }
            return bbl_a10nsp_session_lookup_pppoe(interface, eth, pppoed->session_id);
        case ETH_TYPE_PPPOE_SESSION:
            return bbl_a10nsp_session_lookup_pppoe(interface, eth,
                ((bbl_pppoe_session_s*)eth->next)->session_id);
        default:
            return NULL;
    }
}

/**
 * bbl_a10nsp_rx_handler
 *
 * This function handles all packets received on a10nsp interfaces.
 *
 * @param interface pointer to A10NSP interface on which packet was received
 * @param eth pointer to ethernet header structure of received packet
 */
void
bbl_a10nsp_rx_handler(bbl_a10nsp_interface_s *interface,
                      bbl_ethernet_header_s *eth)
{
    bbl_session_s *session;
    uint32_t session_id = 0;

    interface->stats.packets_rx++;
    interface->stats.bytes_rx += eth->length;

    if(unlikely(interface->session_lookup_ari)) {
        session = bbl_a10nsp_session_lookup_ari(interface, eth);
        if(session) {
            bbl_a10nsp_rx(interface, session, eth);
        }
        return;
    }

    /* The session-id is mapped into the last 3 bytes of
     * the client MAC address. The original approach using
     * VLAN identifiers was not working reliable as some NIC
     * drivers strip outer VLAN and it is also possible to have
     * multiple session per VLAN (N:1). */
    session_id |= eth->src[5];
    session_id |= eth->src[4] << 8;
    session_id |= eth->src[3] << 16;
    session = bbl_session_get(session_id);
    if(session) {
        bbl_a10nsp_rx(interface, session, eth);
    }
}

static json_t *
bbl_a10nsp_interface_json(bbl_a10nsp_interface_s *interface)
{
    return json_pack("{ss si ss sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI sI}",
                     "name", interface->name,
                     "ifindex", interface->ifindex,
                     "type", "A10NSP",
                     "tx-packets", (json_int_t)interface->stats.packets_tx,
                     "tx-bytes", (json_int_t)interface->stats.bytes_tx, 
                     "tx-pps", (json_int_t)interface->stats.rate_packets_tx.avg,
                     "tx-kbps", (json_int_t)(interface->stats.rate_bytes_tx.avg * 8 / 1000),
                     "rx-packets", (json_int_t)interface->stats.packets_rx, 
                     "rx-bytes", (json_int_t)interface->stats.bytes_rx,
                     "rx-pps", (json_int_t)interface->stats.rate_packets_rx.avg,
                     "rx-kbps", (json_int_t)(interface->stats.rate_bytes_rx.avg * 8 / 1000),
                     "tx-packets-session-ipv4", (json_int_t)interface->stats.session_ipv4_tx,
                     "tx-pps-session-ipv4", (json_int_t)interface->stats.rate_session_ipv4_tx.avg,
                     "rx-packets-session-ipv4", (json_int_t)interface->stats.session_ipv4_rx,
                     "rx-pps-session-ipv4", (json_int_t)interface->stats.rate_session_ipv4_rx.avg,
                     "rx-loss-packets-session-ipv4", (json_int_t)interface->stats.session_ipv4_loss,
                     "tx-packets-session-ipv6", (json_int_t)interface->stats.session_ipv6_tx,
                     "tx-pps-session-ipv6", (json_int_t)interface->stats.rate_session_ipv6_tx.avg,
                     "rx-packets-session-ipv6", (json_int_t)interface->stats.session_ipv6_rx,
                     "rx-pps-session-ipv6", (json_int_t)interface->stats.rate_session_ipv6_rx.avg,
                     "rx-loss-packets-session-ipv6", (json_int_t)interface->stats.session_ipv6_loss,
                     "tx-packets-session-ipv6pd", (json_int_t)interface->stats.session_ipv6pd_tx,
                     "tx-pps-session-ipv6pd", (json_int_t)interface->stats.rate_session_ipv6pd_tx.avg,
                     "rx-packets-session-ipv6pd", (json_int_t)interface->stats.session_ipv6pd_rx,
                     "rx-pps-session-ipv6pd", (json_int_t)interface->stats.rate_session_ipv6pd_rx.avg,
                     "rx-loss-packets-session-ipv6pd", (json_int_t)interface->stats.session_ipv6pd_loss,
                     "tx-packets-streams", (json_int_t)interface->stats.stream_tx,
                     "tx-pps-streams", (json_int_t)interface->stats.rate_stream_tx.avg,
                     "rx-packets-streams", (json_int_t)interface->stats.stream_rx,
                     "rx-pps-streams", (json_int_t)interface->stats.rate_stream_rx.avg,
                     "rx-loss-packets-streams", (json_int_t)interface->stats.stream_loss
                    );
}

/* Control Socket Commands */

int
bbl_a10nsp_ctrl_interfaces(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments __attribute__((unused)))
{
    int result = 0;
    json_t *root, *interfaces;
    bbl_interface_s *interface;

    interfaces = json_array();
    CIRCLEQ_FOREACH(interface, &g_ctx->interface_qhead, interface_qnode) {
        if(interface->a10nsp) {
            json_array_append_new(interfaces, bbl_a10nsp_interface_json(interface->a10nsp));
        }
    }
    root = json_pack("{ss si so}",
                     "status", "ok",
                     "code", 200,
                     "a10nsp-interfaces", interfaces);
    if(root) {
        result = json_dumpfd(root, fd, BBL_JSON_REAL_PRECISION);
        json_decref(root);
    } else {
        result = bbl_ctrl_status(fd, "error", 500, "internal error");
        json_decref(interfaces);
    }
    return result;
}
