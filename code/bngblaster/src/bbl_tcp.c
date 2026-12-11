/*
 * BNG Blaster (BBL) - TCP (lwIP)
 * 
 * Christian Giese, February 2022
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "bbl_tcp.h"
#ifndef BNGBLASTER_TCP_DEBUG
#define BNGBLASTER_TCP_DEBUG 0
#endif

size_t g_netif_count = 0;

/* Generic lwIP tcp_ext_arg id used purely to reach the "passive_open" hook
 * (fires between tcp_alloc() and the SYN-ACK being sent) for listen
 * sockets that set bbl_tcp_ctx_s.pre_accept_cb. Unrelated to the TCP-AO/MD5
 * ext_arg id in bbl_tcp_ao.c. */
static u8_t g_tcp_listen_ext_id = LWIP_TCP_PCB_NUM_EXT_ARG_ID_INVALID;

err_t
bbl_tcp_netif_output_ipv4(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr);

/* Contexts queued by bbl_tcp_ctx_free_deferred(), drained by bbl_tcp_timer(). */
static bbl_tcp_ctx_s *g_tcp_free_list = NULL;

static err_t
bbl_tcp_listen_passive_open(u8_t id, struct tcp_pcb_listen *lpcb, struct tcp_pcb *cpcb)
{
    bbl_tcp_ctx_s *listen_ctx = (bbl_tcp_ctx_s*)lpcb->callback_arg;
    UNUSED(id);
    if(listen_ctx && listen_ctx->pre_accept_cb) {
        if(!listen_ctx->pre_accept_cb(cpcb, listen_ctx->arg)) {
            /* lwIP abandons the new pcb without sending a SYN-ACK. */
            return ERR_ABRT;
        }
    }
    return ERR_OK;
}

static const struct tcp_ext_arg_callbacks bbl_tcp_listen_ext_callbacks = {
    .destroy = NULL,
    .passive_open = bbl_tcp_listen_passive_open,
};

const char *
tcp_err_string(err_t err)
{
    switch(err) {
        case ERR_OK: return "ok";
        case ERR_MEM: return "out of memory error";
        case ERR_BUF: return "buffer error";
        case ERR_TIMEOUT: return "timeout";
        case ERR_RTE: return "routing problem";
        case ERR_INPROGRESS: return "operation in progress";
        case ERR_VAL: return "illegal value";
        case ERR_WOULDBLOCK: return "operation would block";
        case ERR_USE: return "address in use";
        case ERR_ALREADY: return "already connecting";
        case ERR_ISCONN: return "already connected";
        case ERR_CONN: return "not connected";
        case ERR_IF: return "low-level netif error";
        case ERR_ABRT: return "connection aborted";
        case ERR_RST: return "connection reset";
        case ERR_CLSD: return "connection closed";
        case ERR_ARG: return "illegal argument";
        default: return "unknown error";
    }
}

/**
 * bbl_tcp_close 
 * 
 * This function closes the TCP session.
 * 
 * @param tcpc TCP context
 */
void
bbl_tcp_close(bbl_tcp_ctx_s *tcpc)
{
    if(tcpc) {
        if(tcpc->pcb) {
            if(!tcpc->listen) {
                tcp_arg(tcpc->pcb, NULL);
                tcp_sent(tcpc->pcb, NULL);
                tcp_recv(tcpc->pcb, NULL);
                tcp_err(tcpc->pcb, NULL);
                tcp_poll(tcpc->pcb, NULL, 0);
            }
            if(tcp_close(tcpc->pcb) != ERR_OK) {
                /* No memory for the FIN, the pcb would stay open
                 * without any owner. */
                tcp_abort(tcpc->pcb);
            }
        }
        if(tcpc->sp) {
            free(tcpc->sp);
            tcpc->sp = NULL;
            tcpc->sp_len = 0;
        }
        tcpc->state = BBL_TCP_STATE_CLOSED;
        tcpc->pcb = NULL;
    }
}

/**
 * bbl_tcp_pending
 *
 * @param tcpc TCP context
 * @return true if data is not yet sent or acknowledged
 */
bool
bbl_tcp_pending(bbl_tcp_ctx_s *tcpc)
{
    if(!(tcpc && tcpc->pcb) || tcpc->listen) {
        return false;
    }
    return tcpc->state == BBL_TCP_STATE_SENDING || tcpc->pcb->unsent || tcpc->pcb->unacked;
}

/**
 * bbl_tcp_reset
 *
 * This function resets the TCP session (RST) instead of closing
 * it gracefully (FIN), which would be sent only after all pending
 * data, e.g. never if the peer stopped reading.
 *
 * @param tcpc TCP context
 */
void
bbl_tcp_reset(bbl_tcp_ctx_s *tcpc)
{
    struct tcp_pcb *pcb;

    if(!(tcpc && tcpc->pcb) || tcpc->listen) {
        bbl_tcp_close(tcpc);
        return;
    }
    pcb = tcpc->pcb;
    tcp_arg(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_err(pcb, NULL);
    tcp_poll(pcb, NULL, 0);
    /* The RST sent by tcp_abort() uses the next sequence number, which
     * is not accepted by a peer with full receive window (RFC 5961) if
     * data was sent beyond. The sequence number acknowledged by the peer
     * is its next expected one and accepted in any case. */
    if(pcb->state >= ESTABLISHED && pcb->lastack != pcb->snd_nxt) {
        tcp_rst(pcb, pcb->lastack, pcb->rcv_nxt, &pcb->local_ip, &pcb->remote_ip,
                pcb->local_port, pcb->remote_port);
    }
    tcp_abort(pcb);
    if(tcpc->sp) {
        free(tcpc->sp);
        tcpc->sp = NULL;
        tcpc->sp_len = 0;
    }
    tcpc->state = BBL_TCP_STATE_CLOSED;
    tcpc->pcb = NULL;
}

/**
 * bbl_tcp_ctx_free 
 * 
 * This function closes the TCP session (if active)
 * and free the TCP context memory. 
 * 
 * @param tcpc TCP context
 */
void
bbl_tcp_ctx_free(bbl_tcp_ctx_s *tcpc) {
    if(tcpc) {
        if(tcpc->ifname) {
            free(tcpc->ifname);
            tcpc->ifname = NULL;
        }
        if(tcpc->free_buf) {
            /* Segments still queued after a graceful close would keep
             * referencing the buffer, which is freed now. */
            if(bbl_tcp_pending(tcpc)) {
                bbl_tcp_reset(tcpc);
            }
            free(tcpc->free_buf);
            tcpc->free_buf = NULL;
        }
        bbl_tcp_close(tcpc);
        free(tcpc);
    }
}

/**
 * bbl_tcp_ctx_free_deferred
 *
 * Queue a TCP context to be closed and freed from the TCP timer instead of
 * immediately. This is what an application MUST use when tearing a
 * connection down from inside one of that connection's own callbacks
 * (receive/connected/accepted): those callbacks continue to touch the
 * context and its pcb after the application returns, so freeing in place
 * would be a use-after-free. Application callbacks are detached right away,
 * so nothing further is delivered to an owner that considers it gone.
 *
 * @param tcpc TCP context
 */
void
bbl_tcp_ctx_free_deferred(bbl_tcp_ctx_s *tcpc)
{
    if(!tcpc || tcpc->free_pending) {
        return;
    }
    tcpc->accepted_cb = NULL;
    tcpc->pre_accept_cb = NULL;
    tcpc->connected_cb = NULL;
    tcpc->idle_cb = NULL;
    tcpc->receive_cb = NULL;
    tcpc->error_cb = NULL;
    tcpc->poll_cb = NULL;
    tcpc->arg = NULL;

    /* Drop any pending transmit: the owner is free to release that buffer
     * as soon as it hands the context over, while bbl_tcp_sent_cb() stays
     * registered until the close below actually happens. */
    tcpc->tx.buf = NULL;
    tcpc->tx.len = 0;
    tcpc->tx.offset = 0;

    tcpc->free_pending = true;
    tcpc->free_next = g_tcp_free_list;
    g_tcp_free_list = tcpc;
}

static bbl_tcp_ctx_s *
bbl_tcp_ctx_new(bbl_network_interface_s *interface)
{
    bbl_tcp_ctx_s *tcpc;

    /* Init TCP context */
    tcpc = calloc(1, sizeof(bbl_tcp_ctx_s));
    if(!tcpc) {
        return NULL;
    }
    tcpc->interface = interface;

    /* Init TCP PCB */
    tcpc->pcb = tcp_new();
    if(!tcpc->pcb) {
        free(tcpc);
        return NULL;
    }

    /* Bind local network interface */
    tcp_bind_netif(tcpc->pcb, &interface->netif);
    
    /* Add BBL TCP context as argument */
    tcp_arg(tcpc->pcb, tcpc);

    tcpc->ifname = strdup(interface->name);
    return tcpc;
}

static bbl_tcp_ctx_s *
bbl_tcp_ctx_new_session(bbl_session_s *session)
{
    bbl_tcp_ctx_s *tcpc;
    static char s[sizeof("ID: 999999999")] = {0};

    /* Init TCP context */
    tcpc = calloc(1, sizeof(bbl_tcp_ctx_s));
    if(!tcpc) {
        return NULL;
    }
    tcpc->session = session;

    /* Init TCP PCB */
    tcpc->pcb = tcp_new();
    if(!tcpc->pcb) {
        free(tcpc);
        return NULL;
    }

    /* Bind local network interface */
    tcp_bind_netif(tcpc->pcb, &session->netif);
    
    /* Add BBL TCP context as argument */
    tcp_arg(tcpc->pcb, tcpc);

    sprintf(s, "ID: %u", session->session_id);
    tcpc->ifname = strdup(s);
    return tcpc;
}

err_t 
bbl_tcp_sent_cb(void *arg, struct tcp_pcb *tpcb, u16_t len)
{
    bbl_tcp_ctx_s *tcpc = arg;
    uint32_t tx;
    err_t result = ERR_OK;

    UNUSED(len);

    if(tcpc->tx.offset < tcpc->tx.len) {
        /* Sending until the whole buffer is queued, even if lwIP is out
         * of memory (pools shared by all connections). The next ACK or,
         * with nothing in flight, the TCP poll timer retries. */
        tcpc->state = BBL_TCP_STATE_SENDING;
        while(tcpc->tx.offset < tcpc->tx.len) {
            tx = tcp_sndbuf(tpcb);
            if(!tx) {
                result = ERR_MEM;
                break;
            }
            if(tx > UINT16_MAX) {
                /* tcp_write() length is 16 bit. */
                tx = UINT16_MAX;
            }
            /* The remaining length is compared, because offset + tx
             * wraps in 32 bit for buffers close to UINT32_MAX. */
            if(tx > tcpc->tx.len - tcpc->tx.offset) {
                tx = tcpc->tx.len - tcpc->tx.offset;
            }
            result = tcp_write(tpcb, tcpc->tx.buf + tcpc->tx.offset, (u16_t)tx, tcpc->tx.flags);
            if(result != ERR_OK) {
                break;
            }
            tcpc->tx.offset += tx;
        }
    } else if(tcpc->pcb->unacked == NULL && tcpc->pcb->unsent == NULL) {
        /* Idle means that it is save to replace buffer. */
        tcpc->state = BBL_TCP_STATE_IDLE;
        if(tcpc->idle_cb) {
            (tcpc->idle_cb)(tcpc->arg);
        }
    }

    if(result == ERR_MEM) {
        tcp_output(tpcb);
    }
    return result;
}

err_t 
bbl_tcp_recv_cb(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err)
{
    bbl_tcp_ctx_s *tcpc = arg;
    struct pbuf *_p;

    if(p) {
        if(err == ERR_OK) {
            /* Walk the pbuf chain, handing each element to the application.
             * The callback is re-checked every iteration because it may tear
             * this connection down mid-chain (bbl_tcp_ctx_free_deferred()
             * detaches the callbacks). */
            _p = p;
            while(_p && tcpc->receive_cb) {
                (tcpc->receive_cb)(tcpc->arg, _p->payload, _p->len);
                _p = _p->next;
            }
            if(tcpc->receive_cb) {
                /* Signal application that read is finished. */
                (tcpc->receive_cb)(tcpc->arg, NULL, 0);
            }
            tcpc->bytes_rx += p->tot_len;
            if(tcpc->pcb == tpcb) {
                /* Also with deferred free pending, otherwise the
                 * reduced window makes tcp_close() send a RST. */
                tcp_recved(tpcb, p->tot_len);
            }
        }
        pbuf_free(p);
    } else if(err == ERR_OK && tcpc->error_cb) {
        /* FIN received, the connection was closed by the remote host.
         * The pcb remains valid until the application closes it. */
        if(tcpc->af == AF_INET) {
            LOG(TCP, "TCP (%s %s:%u - %s:%u) closed by peer\n",
                tcpc->ifname,
                format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), tcpc->local_port,
                format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr), tcpc->remote_port);
        } else {
            LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) closed by peer\n",
                tcpc->ifname,
                format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), tcpc->local_port,
                format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr), tcpc->remote_port);
        }
        (tcpc->error_cb)(tcpc->arg, ERR_CLSD);
    }
    return err;
}

/** 
 * Called when the pcb receives a RST or is unexpectedly closed for any other reason.
 *
 * @note The corresponding pcb is already freed when this callback is called!
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param err Error code to indicate why the pcb has been closed
 *            ERR_ABRT: aborted through tcp_abort or by a TCP timer
 *            ERR_RST: the connection was reset by the remote host
 */
void 
bbl_tcp_error_cb(void *arg, err_t err)
{
    bbl_tcp_ctx_s *tcpc = arg;
    tcpc->state = BBL_TCP_STATE_CLOSED;
    tcpc->pcb = NULL;
    tcpc->err = err;

    if(tcpc->af == AF_INET) {
        LOG(TCP, "TCP (%s %s:%u - %s:%u) error %d (%s)\n",
            tcpc->ifname,
            format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), tcpc->local_port,
            format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr), tcpc->remote_port,
            err, tcp_err_string(err));
    } else {
        LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) error %d (%s)\n",
            tcpc->ifname,
            format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), tcpc->local_port,
            format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr), tcpc->remote_port,
            err, tcp_err_string(err));
    }

    if(tcpc->error_cb) {
        (tcpc->error_cb)(tcpc->arg, err);
    }
}

/** 
 * Called periodically.
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param tpcb tcp pcb
 * @return ERR_OK: try to send some data by calling tcp_output
 *         Only return ERR_ABRT if you have called tcp_abort from within the
 *         callback function!
 */
err_t
bbl_tcp_poll_cb(void *arg, struct tcp_pcb *tpcb)
{
    bbl_tcp_ctx_s *tcpc = arg;
    if(tcpc->tx.offset < tcpc->tx.len) {
        /* Resume sending stopped by lwIP memory errors. */
        bbl_tcp_sent_cb(tcpc, tpcb, 0);
    }
    if(tcpc->poll_cb) {
        return (tcpc->poll_cb)(tcpc->arg, tpcb);
    }
    return ERR_OK;
}

err_t 
bbl_tcp_connected(void *arg, struct tcp_pcb *tpcb, err_t err)
{
    bbl_tcp_ctx_s *tcpc = arg;

    UNUSED(err); /* TODO!!! */

    /* Add send/receive callback functions. */
    tcp_sent(tpcb, bbl_tcp_sent_cb);
    tcp_recv(tpcb, bbl_tcp_recv_cb);
    tcp_poll(tpcb, bbl_tcp_poll_cb, tcpc->poll_interval ? tcpc->poll_interval : BBL_TCP_POLL_INTERVAL);

    if(tcpc->af == AF_INET) {
        LOG(TCP, "TCP (%s %s:%u - %s:%u) session connected\n",
            tcpc->ifname,
            format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), tcpc->local_port,
            format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr), tcpc->remote_port);
    } else {
        LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) session connected\n",
            tcpc->ifname,
            format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), tcpc->local_port,
            format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr), tcpc->remote_port);
    }

    tcpc->state = BBL_TCP_STATE_IDLE;

    /* Call application TCP connected callback function. */
    if(tcpc->connected_cb) {
        (tcpc->connected_cb)(tcpc->arg);
    }
    if(tcpc->free_pending) {
        /* Torn down from within the callback above (e.g. a BGP connection
         * collision rejected this leg); must not touch it again here. */
        return ERR_OK;
    }
    bbl_tcp_sent_cb(tcpc, tpcb, 0);
    return ERR_OK;
}

err_t
bbl_tcp_listen_accepted(void *arg, struct tcp_pcb *tpcb, err_t err)
{
    bbl_tcp_ctx_s *listen = arg;
    bbl_tcp_ctx_s *tcpc;
    struct netif *netif;

    if(tpcb == NULL || err != ERR_OK) {
        if(listen->af == AF_INET) {
            LOG(TCP, "TCP (%s %s:%u) listen accepted failed with error %d (%s)\n",
                listen->ifname,
                format_ipv4_address(&listen->local_addr.u_addr.ip4.addr), 
                listen->local_port,
                err, tcp_err_string(err));

        } else {
            LOG(TCP, "TCP (%s %s:%u) listen accepted failed with error %d (%s)\n",
                listen->ifname,
                format_ipv6_address((ipv6addr_t*)&listen->local_addr.u_addr.ip6.addr),
                listen->local_port,
                err, tcp_err_string(err));
        }
        return ERR_RST;
    }

    tcpc = calloc(1, sizeof(bbl_tcp_ctx_s));
    if(!tcpc) {
        return ERR_MEM;
    }
    tcpc->interface = listen->interface;
    if(!tcpc->interface && tpcb->netif_idx != NETIF_NO_INDEX) {
        /* Network interface selected by pre_accept_cb. */
        netif = netif_get_by_index(tpcb->netif_idx);
        if(netif && netif->output == bbl_tcp_netif_output_ipv4) {
            tcpc->interface = netif->state;
        }
    }
    tcpc->ifname = strdup(tcpc->interface ? tcpc->interface->name : listen->ifname);
    /* Listen sockets of any address type accept both families. */
    tcpc->af = IP_IS_V6_VAL(tpcb->remote_ip) ? AF_INET6 : AF_INET;
    tcpc->local_port = listen->local_port;
    tcpc->remote_port = tpcb->remote_port;

    tcpc->accepted_cb = listen->accepted_cb;
    tcpc->connected_cb = listen->connected_cb;
    tcpc->idle_cb = listen->idle_cb;
    tcpc->receive_cb = listen->receive_cb;
    tcpc->error_cb = listen->error_cb;
    tcpc->poll_cb = listen->poll_cb;
    tcpc->poll_interval = listen->poll_interval;
    tcpc->arg = listen->arg;

    /* TTL and TOS are copied from the listen socket by lwIP
     * (tcp_listen_input) and may be changed by pre_accept_cb. */

    tcpc->pcb = tpcb;
    tcp_arg(tpcb, tcpc);
    /* TF_NODELAY is not inherited from the listen pcb. */
    tcp_nagle_disable(tpcb);

    /* Add send/receive callback functions. */
    tcp_sent(tpcb, bbl_tcp_sent_cb);
    tcp_recv(tpcb, bbl_tcp_recv_cb);
    tcp_poll(tpcb, bbl_tcp_poll_cb, tcpc->poll_interval ? tcpc->poll_interval : BBL_TCP_POLL_INTERVAL);
    tcp_err(tpcb, bbl_tcp_error_cb);

    if(tcpc->af == AF_INET) {
        tcpc->local_addr.u_addr.ip4.addr = tpcb->local_ip.u_addr.ip4.addr;
        tcpc->remote_addr.u_addr.ip4.addr = tpcb->remote_ip.u_addr.ip4.addr;
        LOG(TCP, "TCP (%s %s:%u - %s:%u) session accepted\n",
            tcpc->ifname,
            format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), tcpc->local_port,
            format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr), tcpc->remote_port);
    } else {
        memcpy(&tcpc->local_addr.u_addr.ip6.addr, &tpcb->local_ip.u_addr.ip6.addr, IPV6_ADDR_LEN);
        memcpy(&tcpc->remote_addr.u_addr.ip6.addr, &tpcb->remote_ip.u_addr.ip6.addr, IPV6_ADDR_LEN);
        LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) session accepted\n",
            tcpc->ifname,
            format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), tcpc->local_port,
            format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr), tcpc->remote_port);
    }

    /* Call application TCP accepted callback function. */
    if(listen->accepted_cb) {
        if((listen->accepted_cb)(tcpc, listen->arg) != ERR_OK) {
            /* Rejected by the application. Detach our callbacks before
             * aborting so the abort cannot dispatch into a context we are
             * about to free, then drop the context (the pcb belongs to lwIP
             * and is reset here). Without this the context and its ifname
             * leaked on every rejected inbound connection. */
            tcp_arg(tpcb, NULL);
            tcp_sent(tpcb, NULL);
            tcp_recv(tpcb, NULL);
            tcp_err(tpcb, NULL);
            tcp_poll(tpcb, NULL, 0);
            tcpc->pcb = NULL;
            bbl_tcp_ctx_free(tcpc);
            tcp_abort(tpcb);
            return ERR_ABRT;
        };
    }

    tcpc->state = BBL_TCP_STATE_IDLE;

    /* Call application TCP connected callback function. */
    if(tcpc->connected_cb) {
        (tcpc->connected_cb)(tcpc->arg);
    }
    if(tcpc->free_pending) {
        /* Torn down from within the callback above; nothing more to do here
         * (the TCP timer owns it now). */
        return ERR_OK;
    }
    bbl_tcp_sent_cb(tcpc, tpcb, 0);
    return ERR_OK;
}

/**
 * bbl_tcp_ipv4_listen 
 * 
 * @param interface interface
 * @param address local address
 * @param port local port
 * @param ttl TTL
 * @param tos TOS
 * @return TCP context
 */
bbl_tcp_ctx_s *
bbl_tcp_ipv4_listen(bbl_network_interface_s *interface, ipv4addr_t *address,
                     uint16_t port, uint8_t ttl, uint8_t tos)
{
    bbl_tcp_ctx_s *tcpc;
    struct tcp_pcb *lpcb;

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return NULL;
    }

    tcpc = bbl_tcp_ctx_new(interface);
    if(!tcpc) {
        return NULL;
    }

    /* Bind local IP address and port */
    tcpc->local_addr.u_addr.ip4.addr = *address;
    if(tcp_bind(tcpc->pcb, &tcpc->local_addr, port) != ERR_OK) {
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }

    lpcb = tcp_listen(tcpc->pcb);
    if(!lpcb) {
        /* The bound pcb is not freed by tcp_listen(). */
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcpc->pcb = lpcb;

    tcp_accept(tcpc->pcb, bbl_tcp_listen_accepted);
    if(g_tcp_listen_ext_id != LWIP_TCP_PCB_NUM_EXT_ARG_ID_INVALID) {
        tcp_ext_arg_set_callbacks(tcpc->pcb, g_tcp_listen_ext_id, &bbl_tcp_listen_ext_callbacks);
    }

    tcpc->listen = true;
    tcpc->af = AF_INET;
    tcpc->local_port = port;
    tcpc->pcb->local_ip.type = IPADDR_TYPE_V4;
    tcpc->pcb->remote_ip.type = IPADDR_TYPE_V4;
    if(ttl) {
        tcpc->pcb->ttl = ttl;
    }
    tcpc->pcb->tos = tos;
    tcpc->state = BBL_TCP_STATE_LISTEN;
    LOG(TCP, "TCP (%s %s:%u) listen\n",
        tcpc->ifname,
        format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), 
        tcpc->local_port);

    return tcpc;
}

/**
 * bbl_tcp_ipv6_listen 
 * 
 * @param interface interface
 * @param address local address
 * @param port local port
 * @param ttl TTL
 * @param tos TOS
 * @return TCP context
 */
bbl_tcp_ctx_s *
bbl_tcp_ipv6_listen(bbl_network_interface_s *interface, ipv6addr_t *address,
                     uint16_t port, uint8_t ttl, uint8_t tos)
{
    bbl_tcp_ctx_s *tcpc;
    struct tcp_pcb *lpcb;

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return NULL;
    }

    tcpc = bbl_tcp_ctx_new(interface);
    if(!tcpc) {
        return NULL;
    }

    /* Bind local IP address and port */
    memcpy(&tcpc->local_addr.u_addr.ip6.addr, address, sizeof(ip6_addr_t));
    tcpc->local_addr.type = IPADDR_TYPE_V6;
    if(tcp_bind(tcpc->pcb, &tcpc->local_addr, port) != ERR_OK) {
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }

    lpcb = tcp_listen(tcpc->pcb);
    if(!lpcb) {
        /* The bound pcb is not freed by tcp_listen(). */
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcpc->pcb = lpcb;

    tcp_accept(tcpc->pcb, bbl_tcp_listen_accepted);
    if(g_tcp_listen_ext_id != LWIP_TCP_PCB_NUM_EXT_ARG_ID_INVALID) {
        tcp_ext_arg_set_callbacks(tcpc->pcb, g_tcp_listen_ext_id, &bbl_tcp_listen_ext_callbacks);
    }

    tcpc->listen = true;
    tcpc->af = AF_INET6;
    tcpc->local_port = port;
    tcpc->remote_addr.type = IPADDR_TYPE_V6;
    tcpc->pcb->local_ip.type = IPADDR_TYPE_V6;
    tcpc->pcb->remote_ip.type = IPADDR_TYPE_V6;
    if(ttl) {
        tcpc->pcb->ttl = ttl;
    }
    tcpc->pcb->tos = tos;
    tcpc->state = BBL_TCP_STATE_LISTEN;
    LOG(TCP, "TCP (%s %s:%u) listen\n",
        tcpc->ifname,
        format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), 
        tcpc->local_port);

    return tcpc;
}

/**
 * bbl_tcp_listen_any
 *
 * Listen on all local IPv4 and IPv6 addresses of all network
 * interfaces. The pre_accept_cb must bind accepted connections
 * to the network interface (tcp_bind_netif) used for sending.
 *
 * @param port local port
 * @return TCP context
 */
bbl_tcp_ctx_s *
bbl_tcp_listen_any(uint16_t port)
{
    bbl_tcp_ctx_s *tcpc;
    struct tcp_pcb *lpcb;

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return NULL;
    }

    tcpc = calloc(1, sizeof(bbl_tcp_ctx_s));
    if(!tcpc) {
        return NULL;
    }
    tcpc->ifname = strdup("any");
    tcpc->pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
    if(!tcpc->pcb) {
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcp_arg(tcpc->pcb, tcpc);

    if(tcp_bind(tcpc->pcb, IP_ANY_TYPE, port) != ERR_OK) {
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    lpcb = tcp_listen(tcpc->pcb);
    if(!lpcb) {
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcpc->pcb = lpcb;

    tcp_accept(tcpc->pcb, bbl_tcp_listen_accepted);
    if(g_tcp_listen_ext_id != LWIP_TCP_PCB_NUM_EXT_ARG_ID_INVALID) {
        tcp_ext_arg_set_callbacks(tcpc->pcb, g_tcp_listen_ext_id, &bbl_tcp_listen_ext_callbacks);
    }

    tcpc->listen = true;
    tcpc->local_port = port;
    tcpc->state = BBL_TCP_STATE_LISTEN;
    LOG(TCP, "TCP (any:%u) listen\n", port);

    return tcpc;
}

/**
 * bbl_tcp_ipv4_connect
 *
 * @param interface interface
 * @param src source address
 * @param dst destination address
 * @param port destination port
 * @param ttl TTL
 * @param tos TOS
 * @return TCP context
 */
bbl_tcp_ctx_s *
bbl_tcp_ipv4_connect(bbl_network_interface_s *interface, ipv4addr_t *src, ipv4addr_t *dst,
                     uint16_t port, uint8_t ttl, uint8_t tos, bbl_tcp_ao_key_s *ao)
{
    bbl_tcp_ctx_s *tcpc;
    err_t err = ERR_OK;

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return NULL;
    }

    tcpc = bbl_tcp_ctx_new(interface);
    if(!tcpc) {
        return NULL;
    }

    if(ao && !bbl_tcp_ao_enable(tcpc->pcb, ao)) {
        LOG(TCP, "TCP (%s) failed to enable TCP-AO\n", tcpc->ifname);
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }

    /* Bind local IP address and port */
    tcpc->local_addr.u_addr.ip4.addr = *src;
    tcp_bind(tcpc->pcb, &tcpc->local_addr, 0);

    /* Disable nagle algorithm */
    tcp_nagle_disable(tcpc->pcb);

    /* Set TTL and TOS */
    if(ttl) {
        tcpc->pcb->ttl = ttl;
    }
    tcpc->pcb->tos = tos;

    /* Connect session */
    tcpc->remote_addr.u_addr.ip4.addr = *dst;
    err = tcp_connect(tcpc->pcb, &tcpc->remote_addr, port, bbl_tcp_connected);
    if(err != ERR_OK) {
        LOG(TCP, "TCP (%s %s:%u - %s:%u) connect error %d (%s)\n",
            tcpc->ifname,
            format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), 
            tcpc->local_port,
            format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr),
            port,
            err, tcp_err_string(err));

        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcp_err(tcpc->pcb, bbl_tcp_error_cb);

    tcpc->af = AF_INET;
    tcpc->local_port = tcpc->pcb->local_port;
    tcpc->remote_port = port;
    tcpc->pcb->local_ip.type = IPADDR_TYPE_V4;
    tcpc->pcb->remote_ip.type = IPADDR_TYPE_V4;
    tcpc->state = BBL_TCP_STATE_CONNECTING;
    LOG(TCP, "TCP (%s %s:%u - %s:%u) connect\n",
        tcpc->ifname,
        format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), 
        tcpc->local_port,
        format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr),
        tcpc->remote_port);

    return tcpc;
}

/**
 * bbl_tcp_ipv4_connect_session 
 * 
 * @param session session
 * @param src source address
 * @param dst destination address
 * @param port destination port
 * @return TCP context
 */
bbl_tcp_ctx_s *
bbl_tcp_ipv4_connect_session(bbl_session_s *session, ipv4addr_t *src, ipv4addr_t *dst, 
                             uint16_t port)
{
    bbl_tcp_ctx_s *tcpc;
    err_t err = ERR_OK;

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return NULL;
    }

    tcpc = bbl_tcp_ctx_new_session(session);
    if(!tcpc) {
        return NULL;
    }

    if(!src) {
        src = &session->ip_address;
    }

    /* Bind local IP address and port */
    tcpc->local_addr.u_addr.ip4.addr = *src;
    tcp_bind(tcpc->pcb, &tcpc->local_addr, 0);

    /* Disable nagle algorithm */
    tcp_nagle_disable(tcpc->pcb);

    /* Connect session */
    tcpc->remote_addr.u_addr.ip4.addr = *dst;
    err = tcp_connect(tcpc->pcb, &tcpc->remote_addr, port, bbl_tcp_connected);
    if(err != ERR_OK) {
        LOG(TCP, "TCP (%s %s:%u - %s:%u) connect error %d (%s)\n",
            tcpc->ifname,
            format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), 
            tcpc->local_port,
            format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr),
            port,
            err, tcp_err_string(err));

        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcp_err(tcpc->pcb, bbl_tcp_error_cb);

    tcpc->af = AF_INET;
    tcpc->local_port = tcpc->pcb->local_port;
    tcpc->remote_port = port;
    tcpc->pcb->local_ip.type = IPADDR_TYPE_V4;
    tcpc->pcb->remote_ip.type = IPADDR_TYPE_V4;
    tcpc->state = BBL_TCP_STATE_CONNECTING;
    LOG(TCP, "TCP (%s %s:%u - %s:%u) connect\n",
        tcpc->ifname,
        format_ipv4_address(&tcpc->local_addr.u_addr.ip4.addr), 
        tcpc->local_port,
        format_ipv4_address(&tcpc->remote_addr.u_addr.ip4.addr),
        tcpc->remote_port);

    return tcpc;
}

/**
 * bbl_tcp_ipv6_connect 
 * 
 * @param interface interface
 * @param src source address
 * @param dst destination address
 * @param port destination port
 * @param ttl TTL
 * @param tos TOS
 * @return TCP context
 */
bbl_tcp_ctx_s *
bbl_tcp_ipv6_connect(bbl_network_interface_s *interface, ipv6addr_t *src, ipv6addr_t *dst,
                     uint16_t port, uint8_t ttl, uint8_t tos, bbl_tcp_ao_key_s *ao)
{
    bbl_tcp_ctx_s *tcpc;
    err_t err = ERR_OK;

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return NULL;
    }

    tcpc = bbl_tcp_ctx_new(interface);
    if(!tcpc) {
        return NULL;
    }

    if(ao && !bbl_tcp_ao_enable(tcpc->pcb, ao)) {
        LOG(TCP, "TCP (%s) failed to enable TCP-AO\n", tcpc->ifname);
        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }

    /* Bind local IP address and port */
    memcpy(&tcpc->local_addr.u_addr.ip6.addr, src, sizeof(ip6_addr_t));
    tcpc->local_addr.type = IPADDR_TYPE_V6;
    tcp_bind(tcpc->pcb, &tcpc->local_addr, 0);

    /* Disable nagle algorithm */
    tcp_nagle_disable(tcpc->pcb);

    /* Set TTL and TOS */
    if(ttl) {
        tcpc->pcb->ttl = ttl;
    }
    tcpc->pcb->tos = tos;

    /* Connect session */
    memcpy(&tcpc->remote_addr.u_addr.ip6.addr, dst, sizeof(ip6_addr_t));
    tcpc->remote_addr.type = IPADDR_TYPE_V6;
    err = tcp_connect(tcpc->pcb, &tcpc->remote_addr, port, bbl_tcp_connected);
    if(err != ERR_OK) {
        LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) connect error %d (%s)\n",
            tcpc->ifname,
            format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), 
            tcpc->local_port,
            format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr),
            port,
            err, tcp_err_string(err));

        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcp_err(tcpc->pcb, bbl_tcp_error_cb);

    tcpc->af = AF_INET6;
    tcpc->local_port = tcpc->pcb->local_port;
    tcpc->remote_port = port;
    tcpc->pcb->local_ip.type = IPADDR_TYPE_V6;
    tcpc->pcb->remote_ip.type = IPADDR_TYPE_V6;
    tcpc->state = BBL_TCP_STATE_CONNECTING;
    LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) connect\n",
        tcpc->ifname,
        format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), 
        tcpc->local_port,
        format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr),
        tcpc->remote_port);

    return tcpc;
}

/**
 * bbl_tcp_ipv6_connect_session 
 * 
 * @param session session
 * @param src source address
 * @param dst destination address
 * @param port destination port
 * @return TCP context
 */
bbl_tcp_ctx_s *
bbl_tcp_ipv6_connect_session(bbl_session_s *session, ipv6addr_t *src, ipv6addr_t *dst, 
                             uint16_t port)
{
    bbl_tcp_ctx_s *tcpc;
    err_t err = ERR_OK;

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return NULL;
    }

    tcpc = bbl_tcp_ctx_new_session(session);
    if(!tcpc) {
        return NULL;
    }

    if(!src) {
        src = &session->ipv6_address;
    }

    /* Bind local IP address and port */
    memcpy(&tcpc->local_addr.u_addr.ip6.addr, src, sizeof(ip6_addr_t));
    tcpc->local_addr.type = IPADDR_TYPE_V6;
    tcp_bind(tcpc->pcb, &tcpc->local_addr, 0);

    /* Disable nagle algorithm */
    tcp_nagle_disable(tcpc->pcb);

    /* Connect session */
    memcpy(&tcpc->remote_addr.u_addr.ip6.addr, dst, sizeof(ip6_addr_t));
    tcpc->remote_addr.type = IPADDR_TYPE_V6;
    err = tcp_connect(tcpc->pcb, &tcpc->remote_addr, port, bbl_tcp_connected);
    if(err != ERR_OK) {
        LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) connect error %d (%s)\n",
            tcpc->ifname,
            format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), 
            tcpc->local_port,
            format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr),
            port,
            err, tcp_err_string(err));

        bbl_tcp_ctx_free(tcpc);
        return NULL;
    }
    tcp_err(tcpc->pcb, bbl_tcp_error_cb);

    tcpc->af = AF_INET6;
    tcpc->local_port = tcpc->pcb->local_port;
    tcpc->remote_port = port;
    tcpc->pcb->local_ip.type = IPADDR_TYPE_V6;
    tcpc->pcb->remote_ip.type = IPADDR_TYPE_V6;
    tcpc->state = BBL_TCP_STATE_CONNECTING;
    LOG(TCP, "TCP (%s [%s]:%u - [%s]:%u) connect\n",
        tcpc->ifname,
        format_ipv6_address((ipv6addr_t*)&tcpc->local_addr.u_addr.ip6.addr), 
        tcpc->local_port,
        format_ipv6_address((ipv6addr_t*)&tcpc->remote_addr.u_addr.ip6.addr),
        tcpc->remote_port);

    return tcpc;
}

/**
 * bbl_tcp_ipv4_rx 
 * 
 * @param eth ethernet packet received
 * @param ipv4 ipv4 header received
 * @param interface receiving interface
 */
void
bbl_tcp_ipv4_rx(bbl_network_interface_s *interface, bbl_ethernet_header_s *eth, bbl_ipv4_s *ipv4) {
    struct pbuf *pbuf;
    bbl_tcp_s *tcp;
    ldp_session_s *ldp_session;
    bgp_session_s *bgp_session;

    UNUSED(eth);

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return;
    }
    interface->stats.tcp_rx++;

    tcp = (bbl_tcp_s*)ipv4->next;

#if BNGBLASTER_TCP_DEBUG
    LOG(DEBUG, "TCP (%s %s:%u - %s:%u) packet received\n",
        interface->name,
        format_ipv4_address(&ipv4->dst), tcp->dst,
        format_ipv4_address(&ipv4->src), tcp->src);
#endif

    if(tcp->dst == BGP_PORT || tcp->src == BGP_PORT) {
        bgp_session = bgp_session_find_ipv4(ipv4->dst, ipv4->src);
        if(bgp_session) {
            interface = bgp_session->interface;
        }
    }
    if(tcp->dst == LDP_PORT || tcp->src == LDP_PORT) {
        ldp_session = ldp_session_find_ipv4(ipv4->dst, ipv4->src);
        if(ldp_session && ldp_session->interface) {
            interface = ldp_session->interface;
        }
    }

    ip_data.current_netif = &interface->netif;
    ip_data.current_input_netif = &interface->netif;
    ip_data.current_iphdr_dest.type = IPADDR_TYPE_V4;
    ip_data.current_iphdr_dest.u_addr.ip4.addr = ipv4->dst;
    ip_data.current_iphdr_src.type = IPADDR_TYPE_V4;
    ip_data.current_iphdr_src.u_addr.ip4.addr = ipv4->src;

    pbuf = pbuf_alloc_reference(ipv4->payload, ipv4->payload_len, PBUF_ROM);
    if(!pbuf) {
        return;
    }
    tcp_input(pbuf, &interface->netif);
}

/**
 * bbl_tcp_ipv4_rx_session 
 * 
 * @param ipv4 ipv4 header received
 * @param session receiving session
 */
void
bbl_tcp_ipv4_rx_session(bbl_session_s *session, bbl_ipv4_s *ipv4)
{
    struct pbuf *pbuf;

    if(!(g_ctx->tcp && session->netif.state)) {
        /* TCP not enabled! */
        return;
    }

#if BNGBLASTER_TCP_DEBUG
    bbl_tcp_s *tcp = (bbl_tcp_s*)ipv4->next;
    LOG(DEBUG, "TCP (ID: %u %s:%u - %s:%u) packet received\n",
        session->session_id,
        format_ipv4_address(&ipv4->dst), tcp->dst,
        format_ipv4_address(&ipv4->src), tcp->src);
#endif

    ip_data.current_netif = &session->netif;
    ip_data.current_input_netif = &session->netif;
    ip_data.current_iphdr_dest.type = IPADDR_TYPE_V4;
    ip_data.current_iphdr_dest.u_addr.ip4.addr = ipv4->dst;
    ip_data.current_iphdr_src.type = IPADDR_TYPE_V4;
    ip_data.current_iphdr_src.u_addr.ip4.addr = ipv4->src;

    pbuf = pbuf_alloc_reference(ipv4->payload, ipv4->payload_len, PBUF_ROM);
    if(!pbuf) {
        return;
    }
    tcp_input(pbuf, &session->netif);
}

/**
 * bbl_tcp_ipv6_rx 
 * 
 * @param eth ethernet packet received
 * @param ipv6 ipv6 header received
 * @param interface receiving interface
 */
void
bbl_tcp_ipv6_rx(bbl_network_interface_s *interface, bbl_ethernet_header_s *eth, bbl_ipv6_s *ipv6)
{
    struct pbuf *pbuf;
    bbl_tcp_s *tcp;
    ldp_session_s *ldp_session;
    bgp_session_s *bgp_session;

    UNUSED(eth);

    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return;
    }
    interface->stats.tcp_rx++;

    tcp = (bbl_tcp_s*)ipv6->next;

#if BNGBLASTER_TCP_DEBUG
    LOG(DEBUG, "TCP (%s [%s]:%u - [%s]:%u) packet received\n",
        interface->name,
        format_ipv6_address((ipv6addr_t*)ipv6->dst), tcp->dst,
        format_ipv6_address((ipv6addr_t*)ipv6->src), tcp->src);
#endif

    if(tcp->dst == BGP_PORT || tcp->src == BGP_PORT) {
        bgp_session = bgp_session_find_ipv6((ipv6addr_t*)ipv6->dst, (ipv6addr_t*)ipv6->src);
        if(bgp_session) {
            interface = bgp_session->interface;
        }
    }
    if(tcp->dst == LDP_PORT || tcp->src == LDP_PORT) {
        ldp_session = ldp_session_find_ipv6((ipv6addr_t*)ipv6->dst, (ipv6addr_t*)ipv6->src);
        if(ldp_session && ldp_session->interface) {
            interface = ldp_session->interface;
        }
    }

    ip_data.current_netif = &interface->netif;
    ip_data.current_input_netif = &interface->netif;
    memcpy(&ip_data.current_iphdr_dest.u_addr.ip6.addr, ipv6->dst, sizeof(ip6_addr_t));
    ip_data.current_iphdr_dest.type = IPADDR_TYPE_V6;
    memcpy(&ip_data.current_iphdr_src.u_addr.ip6.addr, ipv6->src, sizeof(ip6_addr_t));
    ip_data.current_iphdr_src.type = IPADDR_TYPE_V6;

    pbuf = pbuf_alloc_reference(ipv6->payload, ipv6->payload_len, PBUF_ROM);
    if(!pbuf) {
        return;
    }
    tcp_input(pbuf, &interface->netif);
}

/**
 * bbl_tcp_ipv6_rx_session 
 * 
 * @param ipv6 ipv6 header received
 * @param session receiving session
 */
void
bbl_tcp_ipv6_rx_session(bbl_session_s *session, bbl_ipv6_s *ipv6)
{
    struct pbuf *pbuf;

    if(!(g_ctx->tcp && session->netif.state)) {
        /* TCP not enabled! */
        return;
    }

#if BNGBLASTER_TCP_DEBUG
    bbl_tcp_s *tcp = (bbl_tcp_s*)ipv6->next;
    LOG(DEBUG, "TCP (ID: %u [%s]:%u - [%s]:%u) packet received\n",
        session->session_id,
        format_ipv6_address((ipv6addr_t*)ipv6->dst), tcp->dst,
        format_ipv6_address((ipv6addr_t*)ipv6->src), tcp->src);
#endif

    ip_data.current_netif = &session->netif;
    ip_data.current_input_netif = &session->netif;
    memcpy(&ip_data.current_iphdr_dest.u_addr.ip6.addr, ipv6->dst, sizeof(ip6_addr_t));
    ip_data.current_iphdr_dest.type = IPADDR_TYPE_V6;
    memcpy(&ip_data.current_iphdr_src.u_addr.ip6.addr, ipv6->src, sizeof(ip6_addr_t));
    ip_data.current_iphdr_src.type = IPADDR_TYPE_V6;

    pbuf = pbuf_alloc_reference(ipv6->payload, ipv6->payload_len, PBUF_ROM);
    if(!pbuf) {
        return;
    }
    tcp_input(pbuf, &session->netif);
}

/**
 * bbl_tcp_send 
 * 
 * @param tcp 
 * @param buf 
 * @param len
 * @return true if successful
 */
bool
bbl_tcp_send(bbl_tcp_ctx_s *tcpc, uint8_t *buf, uint32_t len)
{
    if(tcpc->state == BBL_TCP_STATE_SENDING) {
        return false;
    }

    tcpc->tx.buf = buf;
    tcpc->tx.len = len;
    tcpc->tx.offset = 0;

    if(tcpc->state == BBL_TCP_STATE_IDLE) {
        bbl_tcp_sent_cb(tcpc, tcpc->pcb, 0);
        /* Send now instead of with the next TCP timer. This is
         * ignored by lwIP while processing input for this pcb,
         * which is followed by output anyway. */
        tcp_output(tcpc->pcb);
    }
    return true;
}

/**
 * bbl_tcp_send_copy
 *
 * Queue a small message copied by lwIP, also behind data still
 * sent or not yet acknowledged, as long as the pending transmit
 * buffer is fully queued (e.g. a NOTIFICATION behind an OPEN).
 *
 * @param tcpc TCP context
 * @param buf data (may be released after return)
 * @param len data length
 * @return true if queued
 */
bool
bbl_tcp_send_copy(bbl_tcp_ctx_s *tcpc, uint8_t *buf, uint16_t len)
{
    if(!(tcpc && tcpc->pcb) || tcpc->listen) {
        return false;
    }
    if(tcpc->state == BBL_TCP_STATE_SENDING && tcpc->tx.offset < tcpc->tx.len) {
        return false;
    }
    if(tcp_write(tcpc->pcb, buf, len, TCP_WRITE_FLAG_COPY) != ERR_OK) {
        return false;
    }
    tcp_output(tcpc->pcb);
    return true;
}

/**
 * bbl_tcp_txq_resume
 *
 * Resend TCP segments that could not be sent because the
 * TXQ was full, once this TXQ is drained.
 *
 * @param txq TXQ
 */
void
bbl_tcp_txq_resume(bbl_txq_s *txq)
{
    if(txq->tcp_blocked && bbl_txq_is_empty(txq)) {
        txq->tcp_blocked = false;
        tcp_txnow();
    }
}

/* Ethernet with three VLAN tags plus PPPoE and PPP header */
#define BBL_TCP_L2_HDR_MAX (14 + 3*4 + 8)

static err_t
bbl_tcp_txq_output(bbl_txq_s *txq, bbl_ethernet_header_s *eth, struct pbuf *p)
{
    if(p->tot_len + BBL_TCP_L2_HDR_MAX > txq->buffer_len) {
        /* The encoder copies the pbuf chain without bound. */
        txq->stats.encode_error++;
        return ERR_IF;
    }
    switch(bbl_txq_to_buffer(txq, eth)) {
        case BBL_TXQ_OK:
            return ERR_OK;
        case BBL_TXQ_FULL:
            /* lwIP keeps the segment, see bbl_tcp_txq_resume(). */
            txq->tcp_blocked = true;
            return ERR_IF;
        default:
            return ERR_IF;
    }
}

/**
 * Function of type netif_output_fn
 */
err_t 
bbl_tcp_netif_output_ipv4(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    bbl_network_interface_s *interface = netif->state;
    bbl_ethernet_header_s eth = {0};
    UNUSED(ipaddr);

    eth.dst = interface->gateway_mac;
    eth.src = interface->mac;
    eth.vlan_outer = interface->vlan;
    eth.vlan_inner = interface->inner_vlan;
    eth.qinq = interface->qinq;
    eth.type = ETH_TYPE_IPV4;
    eth.lwip = true;
    eth.next = p;
    if(bbl_tcp_txq_output(interface->txq, &eth, p) != ERR_OK) {
        return ERR_IF;
    }
    interface->stats.tcp_tx++;
    return ERR_OK;
}

/**
 * Function of type netif_output_fn
 */
err_t 
bbl_tcp_netif_output_ipv4_session(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    bbl_session_s *session = netif->state;

    bbl_ethernet_header_s eth = {0};
    bbl_pppoe_session_s pppoe = {0};

    UNUSED(ipaddr);

    if(session->session_state != BBL_ESTABLISHED) {
        return ERR_IF;
    }

    eth.src = session->client_mac;
    eth.dst = session->server_mac;
    eth.qinq = session->access_config->qinq;
    eth.vlan_outer = session->vlan_key.outer_vlan_id;
    eth.vlan_inner = session->vlan_key.inner_vlan_id;
    eth.vlan_three = session->access_third_vlan;
    if(session->access_type == ACCESS_TYPE_PPPOE) {
        eth.type = ETH_TYPE_PPPOE_SESSION;
        eth.vlan_outer_priority = g_ctx->config.pppoe_vlan_priority;
        eth.next = &pppoe;
        pppoe.session_id = session->pppoe_session_id;
        pppoe.protocol = PROTOCOL_IPV4;
        pppoe.lwip = true;
        pppoe.next = p;
    } else {
        /* IPoE */
        eth.type = ETH_TYPE_IPV4;
        eth.vlan_outer_priority = g_ctx->config.ipoe_vlan_priority;
        eth.lwip = true;
        eth.next = p;
    }
    eth.vlan_inner_priority = eth.vlan_outer_priority;

    if(bbl_tcp_txq_output(session->access_interface->txq, &eth, p) != ERR_OK) {
        return ERR_IF;
    }
    return ERR_OK;
}

/**
 * Function of type netif_output_ip6_fn
 */
err_t 
bbl_tcp_netif_output_ipv6(struct netif *netif, struct pbuf *p, const ip6_addr_t *ipaddr)
{
    bbl_network_interface_s *interface = netif->state;
    bbl_ethernet_header_s eth = {0};
    UNUSED(ipaddr);

    eth.dst = interface->gateway6_mac;
    eth.src = interface->mac;
    eth.vlan_outer = interface->vlan;
    eth.vlan_inner = interface->inner_vlan;
    eth.qinq = interface->qinq;
    eth.type = ETH_TYPE_IPV6;
    eth.lwip = true;
    eth.next = p;
    if(bbl_tcp_txq_output(interface->txq, &eth, p) != ERR_OK) {
        return ERR_IF;
    }
    interface->stats.tcp_tx++;
    return ERR_OK;
}

/**
 * Function of type netif_output_ip6_fn
 */
err_t 
bbl_tcp_netif_output_ipv6_session(struct netif *netif, struct pbuf *p, const ip6_addr_t *ipaddr)
{
    bbl_session_s *session = netif->state;

    bbl_ethernet_header_s eth = {0};
    bbl_pppoe_session_s pppoe = {0};

    UNUSED(ipaddr);

    if(session->session_state != BBL_ESTABLISHED) {
        return ERR_IF;
    }

    eth.src = session->client_mac;
    eth.dst = session->server_mac;
    eth.qinq = session->access_config->qinq;
    eth.vlan_outer = session->vlan_key.outer_vlan_id;
    eth.vlan_inner = session->vlan_key.inner_vlan_id;
    eth.vlan_three = session->access_third_vlan;
    if(session->access_type == ACCESS_TYPE_PPPOE) {
        eth.type = ETH_TYPE_PPPOE_SESSION;
        eth.vlan_outer_priority = g_ctx->config.pppoe_vlan_priority;
        eth.next = &pppoe;
        pppoe.session_id = session->pppoe_session_id;
        pppoe.protocol = PROTOCOL_IPV6;
        pppoe.lwip = true;
        pppoe.next = p;
    } else {
        /* IPoE */
        eth.type = ETH_TYPE_IPV6;
        eth.vlan_outer_priority = g_ctx->config.ipoe_vlan_priority;
        eth.lwip = true;
        eth.next = p;
    }
    eth.vlan_inner_priority = eth.vlan_outer_priority;

    if(bbl_tcp_txq_output(session->access_interface->txq, &eth, p) != ERR_OK) {
        return ERR_IF;
    }
    return ERR_OK;
}

err_t 
bbl_tcp_netif_init(struct netif *netif)
{
    netif->output = bbl_tcp_netif_output_ipv4;
    netif->output_ip6 = bbl_tcp_netif_output_ipv6;
    netif_set_up(netif);
    return ERR_OK;
}

err_t 
bbl_tcp_netif_init_session(struct netif *netif)
{
    netif->output = bbl_tcp_netif_output_ipv4_session;
    netif->output_ip6 = bbl_tcp_netif_output_ipv6_session;
    netif_set_up(netif);
    return ERR_OK;
}

/**
 * bbl_tcp_network_interface_init
 * 
 * Init TCP (LwIP) network interface.  
 * 
 * @param interface network interface
 * @param config network interface configuration
 * @return return true if successfully
 */
bool
bbl_tcp_network_interface_init(bbl_network_interface_s *interface, bbl_network_config_s *config)
{
    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return true;
    }

    if(interface->netif.state) {
        /* Already initialised! */
        return true;
    }

    if(!(g_netif_count < BBL_TCP_NETIF_MAX)) {
        LOG(ERROR, "Failed to init TCP for network interface %s (max 255 TCP interfaces supported)\n", interface->name);
        return false;
    }
    if(!netif_add(&interface->netif, NULL, NULL, NULL, interface, bbl_tcp_netif_init, ip_input))  {
        return false;
    }
    g_netif_count++;

    interface->netif.state = interface;
    interface->netif.mtu = config->mtu;
    interface->netif.mtu6 = config->mtu;

    return true;
}

/**
 * bbl_tcp_session_init
 * 
 * Init TCP (LwIP) session.  
 * 
 * @param session session
 * @return return true if successfully
 */
bool
bbl_tcp_session_init(bbl_session_s *session)
{
    if(!(g_ctx->tcp && session->access_config->tcp)) {
        /* TCP not enabled! */
        return true;
    }

    if(session->netif.state) {
        /* Already initialised! */
        return true;
    }

    if(!(g_netif_count < BBL_TCP_NETIF_MAX)) {
        LOG(ERROR, "Failed to init TCP for session %u (max 255 TCP interfaces supported)\n", session->session_id);
        return false;
    }
    if(!netif_add(&session->netif, NULL, NULL, NULL, session, bbl_tcp_netif_init_session, ip_input))  {
        return false;
    }
    g_netif_count++;

    session->netif.state = session;
    session->netif.mtu = 1280;
    session->netif.mtu6 = 1280;
    return true;
}

void
bbl_tcp_timer(timer_s *timer)
{
    bbl_tcp_ctx_s *tcpc;

    UNUSED(timer);
    sys_check_timeouts();

    /* Close/free contexts torn down from inside their own callbacks. This
     * runs outside any lwIP callback, so it is safe here. */
    while(g_tcp_free_list) {
        tcpc = g_tcp_free_list;
        g_tcp_free_list = tcpc->free_next;
        bbl_tcp_ctx_free(tcpc);
    }
}

bool
bbl_tcp_deferred_free_pending(void)
{
    return g_tcp_free_list != NULL;
}

/**
 * bbl_tcp_init
 * 
 * Init TCP (LwIP) and start global TCP timer job. 
 */
void
bbl_tcp_init()
{
    if(!g_ctx->tcp) {
        /* TCP not enabled! */
        return;
    }

    lwip_init();
    bbl_tcp_ao_init();
    g_tcp_listen_ext_id = tcp_ext_arg_alloc_id();

    /* Start TCP timer */
    timer_add_periodic(&g_ctx->timer_root, &g_ctx->tcp_timer, "TCP",
                       0, BBL_TCP_INTERVAL, g_ctx, &bbl_tcp_timer);
}