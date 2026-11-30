/*
 * BNG Blaster (BBL) - LAG Functions
 *
 * Christian Giese, August 2022
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __BBL_LAG_H__
#define __BBL_LAG_H__

#define LAG_MEMBER_ACTIVE_MAX 64
#define LAG_MONKEY_INTERVAL 30

/* IEEE 802.1AX timer values in seconds */
#define LACP_FAST_PERIODIC_TIME 1
#define LACP_SLOW_PERIODIC_TIME 30
#define LACP_SHORT_TIMEOUT_TIME 3
#define LACP_LONG_TIMEOUT_TIME  90

typedef struct bbl_lag_
{
    uint8_t id;
    bbl_interface_s *interface;
    bbl_lag_config_s *config;

    uint8_t active_count;
    bbl_lag_member_s *active_list[LAG_MEMBER_ACTIVE_MAX];
    bbl_stream_s *stream_head;
    uint32_t stream_count;
    bool tx_threads; /* any member with TX threads */

    struct timer_ *monkey_timer;

    CIRCLEQ_ENTRY(bbl_lag_) lag_qnode;
    CIRCLEQ_HEAD(lag_member_, bbl_lag_member_ ) lag_member_qhead; /* list of member interfaces */
} bbl_lag_s;

typedef struct bbl_lag_member_
{
    bbl_lag_s *lag;
    bbl_interface_s *interface;
    lacp_state_t lacp_state;

    /* The "primary" link is used for
     * all control traffic. */
    bool primary;

    /* LACP timer with an interval of one second, driving
     * the periodic transmission and the receive timeout. */
    struct timer_ *lacp_timer;
    uint32_t timeout; /* seconds since last LACP PDU received */
    uint32_t periodic; /* seconds since last periodic LACP PDU */

    uint8_t     actor_system_id[ETH_ADDR_LEN];
    uint16_t    actor_system_priority;
    uint16_t    actor_key;
    uint16_t    actor_port_priority;
    uint16_t    actor_port_id;
    uint8_t     actor_state;

    uint8_t     partner_system_id[ETH_ADDR_LEN];
    uint16_t    partner_system_priority;
    uint16_t    partner_key;
    uint16_t    partner_port_priority;
    uint16_t    partner_port_id;
    uint8_t     partner_state;

    CIRCLEQ_ENTRY(bbl_lag_member_) lag_member_qnode;
    struct {
        uint32_t lacp_rx;
        uint32_t lacp_tx;
        uint32_t lacp_dropped;
    } stats;
} bbl_lag_member_s;

bbl_lag_s *
bbl_lag_get(uint8_t id);

bool
bbl_lag_add();

bool
bbl_lag_interface_add(bbl_interface_s *interface, bbl_link_config_s *link_config);

void
bbl_lag_member_lacp_reset(bbl_interface_s *interface);

void
bbl_lag_member_enable(bbl_interface_s *interface);

void
bbl_lag_member_disable(bbl_interface_s *interface);

void
bbl_lag_member_link(bbl_interface_s *interface);

void
bbl_lag_rx_lacp(bbl_interface_s *interface, bbl_ethernet_header_s *eth);

int
bbl_lag_ctrl_info(int fd, uint32_t session_id __attribute__((unused)), json_t *arguments);

#endif