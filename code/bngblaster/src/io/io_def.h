/*
 * BNG Blaster (BBL) - IO Definitions
 *
 * Christian Giese, August 2022
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef __BBL_IO_DEF_H__
#define __BBL_IO_DEF_H__

#define IO_JUMBO_BLOCK_SIZE 12288

/* Packets processed per RX job run in the main thread, so that
 * other timers (TX, protocols, control socket) are not starved. */
#define IO_RX_BUDGET        8192

typedef struct io_handle_ io_handle_s;
typedef struct io_thread_ io_thread_s;

typedef enum io_result_ {
    IO_SUCCESS,
    IO_REDIRECT,
    IO_ERROR,
    IO_DECODE_ERROR,
    IO_ENCODE_ERROR,
    IO_FULL,
    IO_EMPTY
} __attribute__ ((__packed__)) io_result_t;

typedef enum {
    IO_DISABLED = 0,
    IO_INGRESS  = 1,
    IO_EGRESS   = 2,
    IO_DUPLEX   = 3
} __attribute__ ((__packed__)) io_direction_t;

typedef enum {
    IO_MODE_DISABLED = 0,
    IO_MODE_PACKET_MMAP_RAW,    /* packet_mmap ring (RX) and raw sockets (TX) */
    IO_MODE_PACKET_MMAP,        /* packet_mmap ring */
    IO_MODE_RAW,                /* raw sockets */
    IO_MODE_DPDK,               /* DPDK */
    IO_MODE_AF_XDP,             /* AF_XDP */
    IO_MODE_LOOPBACK            /* in-memory loopback between two links */
} __attribute__ ((__packed__)) io_mode_t;

typedef struct io_bucket_ {
    double pps;
    uint64_t nsec;
    uint64_t base;

    struct io_bucket_ *next;

    bbl_stream_s *stream_head;
    bbl_stream_s *stream_cur;
    bbl_stream_s *stream_prefetch; /* Prefetch lookahead, ahead of stream_cur */
    uint32_t stream_count;
} io_bucket_s;

typedef struct io_handle_ {
    io_mode_t mode;
    io_direction_t direction;

    int id;
    int fd;
    int fanout_id;
    int fanout_type;
    struct tpacket_req req;
    struct sockaddr_ll addr;

    volatile bool update_streams;
    /* Pause handshake between the main thread (pause) and the thread
     * owning this IO (paused), see io_stream_pause(). */
    volatile bool pause;
    volatile bool paused;

#ifdef BNGBLASTER_DPDK
    struct rte_mempool *mbuf_pool;
    struct rte_mbuf *mbuf;
    uint16_t queue;
#endif

#ifdef BNGBLASTER_AF_XDP
    /* Shared per (interface, queue) AF_XDP context. The RX and TX
     * io_handle_s of a given queue point to the same context, since
     * AF_XDP binds RX and TX rings to a single combined socket. */
    struct io_af_xdp_queue_ *af_xdp_queue;
    uint16_t af_xdp_queue_id;
    struct timer_ *af_xdp_rx_job; /* RX job of a combined queue */
#endif

    /* Loopback rings, exactly one for TX and
     * one or more for RX IO handles. */
    struct io_loopback_ring_ **loopback_rings;
    uint16_t loopback_ring_count;

    uint8_t *ring; /* ring buffer */
    unsigned int cursor; /* ring buffer cursor */
    unsigned int queued;
    uint16_t tx_max_len; /* max untagged frame length accepted by the kernel (packet_mmap) */
    uint64_t tx_max_len_refresh; /* next MTU read (nsec) */

    io_thread_s *thread;

    io_bucket_s *bucket_head;
    io_bucket_s *bucket_cur;

    bbl_interface_s *interface;
    bbl_ethernet_header_s *eth;

    uint8_t *buf;
    uint16_t buf_len;
    uint16_t vlan_tci;
    uint16_t vlan_tpid; /* stripped outer VLAN if not zero */

    uint32_t stream_count;
    double stream_pps;
    
    struct timespec timestamp; /* user space timestamps */

    struct {
        uint64_t packets;
        uint64_t bytes;
        uint64_t unknown;
        uint64_t protocol_errors;
        uint64_t io_errors;
        uint64_t to_long;
        uint64_t no_buffer;
        uint64_t polled;
        uint64_t dropped;
    } stats;

    /* Previous counters of the IO diagnostics (see io_diag.c). */
    struct {
        uint64_t packets;
        uint64_t kernel[4];
    } diag;

    struct io_handle_ *next;
} io_handle_s;

typedef void (*io_thread_cb_fn)(io_thread_s *thread);

typedef struct io_thread_ {
    pthread_t thread;
    pthread_mutex_t mutex;
    volatile bool active;
    volatile bool stopped;
    bool started;

    bool set_cpu_affinity;
    bool cpu_auto; /* CPU selected by automatic CPU placement */
    bool cpu_shared; /* CPU shared with a thread of this or another instance */
    int selected_cpu;
    cpu_set_t cpuset;
    volatile pid_t tid; /* Linux thread ID */

    io_thread_cb_fn setup_fn;
    io_thread_cb_fn run_fn;
    io_thread_cb_fn teardown_fn;

    uint8_t *sp;

    io_handle_s *io;
    bbl_txq_s *txq;
    struct io_capture_ *capture; /* stream capture queue */
    timer_s *capture_job;

    struct io_thread_ *next;
} io_thread_s;

#endif
