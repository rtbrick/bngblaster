/*
 * BNG Blaster (BBL) - ANCP access node
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef __BBL_ANCP_H__
#define __BBL_ANCP_H__

#define ANCP_PROTOCOL_ID 0x880C
#define ANCP_VERSION 50
#define ANCP_MESSAGE_ADJACENCY 10
#define ANCP_MESSAGE_PORT_MANAGEMENT 32
#define ANCP_MESSAGE_PORT_UP 80
#define ANCP_MESSAGE_PORT_DOWN 81
#define ANCP_CODE_SYN 1
#define ANCP_CODE_SYNACK 2
#define ANCP_CODE_ACK 3
#define ANCP_CODE_RSTACK 4
#define ANCP_CAPABILITY_DSL_TOPOLOGY 1
#define ANCP_CAPABILITY_DSL_REMOTE_LOOPBACK 4
#define ANCP_FUNCTION_REMOTE_LOOPBACK 9
#define ANCP_TECHNOLOGY_DSL 5
#define ANCP_RESULT_NACK 1
#define ANCP_RESULT_SUCCESS 3
#define ANCP_RESULT_FAILURE 4
#define ANCP_RESULT_CODE_PORT_NOT_FOUND 0x500
#define ANCP_RESULT_CODE_REQUEST_NOT_SUPPORTED 0x51
#define ANCP_RESULT_CODE_MANDATORY_TLV_MISSING 0x54
#define ANCP_RESULT_CODE_MALFORMED_MESSAGE 0x53
#define ANCP_RESULT_CODE_INVALID_TLV 0x55
#define ANCP_RESULT_CODE_INVALID_TEST_PARAMETER 0x509
#define ANCP_RESULT_CODE_LINE_SHOWTIME 0x503
#define ANCP_ADJACENCY_TIMER 250
#define ANCP_GENERAL_HEADER_LEN 12
#define ANCP_TLV_STATUS_INFO 0x0106
#define ANCP_MAX_MESSAGE (UINT16_MAX + 4)
#define ANCP_RECONNECT_SECONDS 5
#define ANCP_TEARDOWN_TIMEOUT 10

typedef struct {
    const uint8_t *circuit_id;
    uint16_t circuit_id_len;
    uint32_t loopback_parameters_offset;
    /* TLV reported in Status-Info for result codes 0x54 and 0x55. */
    uint32_t status_tlv_offset;
    uint32_t status_tlv_size;
    uint16_t missing_tlv_type;
    bool has_loopback_parameters;
    bool has_opaque_data;
} ancp_oam_request_s;

typedef enum {
    ANCP_STATE_IDLE,
    ANCP_STATE_CONNECTING,
    ANCP_STATE_SYNSENT,
    ANCP_STATE_SYNRCVD,
    ANCP_STATE_ESTABLISHED
} ancp_state_t;

struct bbl_ancp_connection_
{
    bbl_ancp_config_s *config;
    bbl_tcp_ctx_s *tcpc;
    timer_s *timer;
    ancp_state_t state;
    uint8_t peer_name[6];
    uint32_t peer_port;
    uint32_t peer_instance;
    uint32_t local_instance;
    uint8_t adjacency_timer;
    uint8_t p_flag;
    uint8_t partition_id;
    bool peer_oam_capability;
    uint32_t rx_len;
    uint32_t rx_expected;
    uint8_t rx_buffer[ANCP_MAX_MESSAGE];
    time_t last_tx;
    time_t last_rx;
    time_t extra_adjacency_tx;
    time_t reconnect_at;
    time_t established_at;
    bool admin_down;
    bool port_up_triggered;
    bool teardown;
    bool teardown_timed_out;
    struct timespec teardown_started;
    bbl_session_s *sessions_head;
    bbl_session_s *sessions_tail;
    TAILQ_HEAD(ancp_pending_, bbl_session_) pending;
    uint32_t sessions_bound;
    uint32_t sessions_established;
    uint32_t ports_up;
};

bool bbl_ancp_init(void);
bool bbl_ancp_sessions_validate(void);
bool bbl_ancp_teardown_complete(void);
void bbl_ancp_session_bind(bbl_session_s *session);
void bbl_ancp_session_state_change(bbl_session_s *session, session_state_t old_state,
                                  session_state_t new_state);
bool bbl_ancp_session_ready(bbl_session_s *session);

int bbl_ancp_ctrl_sessions(int fd, uint32_t session_id, json_t *arguments);
int bbl_ancp_ctrl_port_up(int fd, uint32_t session_id, json_t *arguments);
int bbl_ancp_ctrl_port_down(int fd, uint32_t session_id, json_t *arguments);
int bbl_ancp_ctrl_port_auto(int fd, uint32_t session_id, json_t *arguments);
int bbl_ancp_ctrl_adjacency_up(int fd, uint32_t session_id, json_t *arguments);
int bbl_ancp_ctrl_adjacency_down(int fd, uint32_t session_id, json_t *arguments);

bool bbl_ancp_add_tlv(uint8_t *buf, size_t capacity, size_t *len, uint16_t type,
                   const uint8_t *value, uint16_t value_len);
bool bbl_ancp_build_port_message(bbl_session_s *session, uint8_t message_type,
                             uint8_t *buf, uint16_t *message_len);
bool bbl_ancp_has_capability(const uint8_t *packet, uint32_t packet_len, uint16_t capability);
bool bbl_ancp_has_topology_capability(const uint8_t *packet, uint32_t packet_len);
bool bbl_ancp_parse_oam_request(const uint8_t *packet, uint32_t packet_len,
                            ancp_oam_request_s *request, uint16_t *result_code);
bool bbl_ancp_build_oam_response(const uint8_t *packet, uint32_t packet_len,
                             const ancp_oam_request_s *request, uint8_t result,
                             uint16_t result_code, uint8_t **response, uint16_t *response_len);
bool bbl_ancp_port_up_trigger_reached(bbl_ancp_connection_s *connection,
                                 time_t now, uint32_t sessions_bound);
bool bbl_ancp_port_desired(bbl_ancp_connection_s *connection,
                       bbl_session_s *session, bool teardown);
bool bbl_ancp_access_type_supported(access_type_t access_type);
void bbl_ancp_connection_sync(bbl_ancp_connection_s *connection);
void bbl_ancp_handle_packet(bbl_ancp_connection_s *connection,
                            const uint8_t *packet, uint32_t packet_len);
void bbl_ancp_connection_set_down(bbl_ancp_connection_s *connection);

#endif
