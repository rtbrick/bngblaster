/*
 * BNG Blaster (BBL) - ANCP OAM Tests
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <cmocka.h>

#include "../src/bbl.h"

bbl_ctx_s *g_ctx;
volatile bool g_teardown;
WINDOW *log_win;
bool g_interactive;
char *g_log_buf;

char *
format_mac_address(uint8_t *mac)
{
    static char buffer[18];
    snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buffer;
}
uint8_t g_log_buf_cur;
keyval_t log_names[] = {{ INFO, "info" }, { ERROR, "error" }, { 0, NULL }};

static unsigned sent_messages;
static unsigned sent_rstack;
static unsigned sent_adjacency;
static uint8_t last_rstack[48];
static uint8_t last_adjacency_code;
static unsigned sent_oam;
static uint16_t last_oam_result;
static uint8_t last_oam[256];
static uint16_t last_oam_len;
static unsigned deferred_frees;
static unsigned ctrl_code;
static bool send_failure;
static bool rstack_failure;
static bbl_session_s *lookup_session;

bool
bbl_tcp_send_copy(bbl_tcp_ctx_s *tcpc, uint8_t *buf, uint16_t len)
{
    assert_true(len >= 8);
    if(buf[5] == ANCP_MESSAGE_ADJACENCY) {
        if((buf[7] & 0x7F) != ANCP_CODE_RSTACK) {
            sent_adjacency++;
            last_adjacency_code = buf[7] & 0x7F;
            return true;
        }
        if(rstack_failure) {
            return false;
        }
        memcpy(last_rstack, buf, len < sizeof(last_rstack) ? len : sizeof(last_rstack));
        sent_rstack++;
        return true;
    }
    if(buf[5] == ANCP_MESSAGE_PORT_MANAGEMENT) {
        sent_oam++;
        last_oam_result = ((uint16_t)buf[6] << 8) | buf[7];
        last_oam_len = len < sizeof(last_oam) ? len : sizeof(last_oam);
        memcpy(last_oam, buf, last_oam_len);
        return true;
    }
    assert_true(buf[5] == ANCP_MESSAGE_PORT_UP || buf[5] == ANCP_MESSAGE_PORT_DOWN);
    if(send_failure) {
        return false;
    }
    assert_true(tcpc->pcb->snd_buf >= len);
    tcpc->pcb->snd_buf -= len;
    sent_messages++;
    return true;
}

bbl_tcp_ctx_s *
bbl_tcp_ipv4_connect(bbl_network_interface_s *interface, ipv4addr_t *src, ipv4addr_t *dst,
                     uint16_t port, uint8_t ttl, uint8_t tos, bbl_tcp_ao_key_s *ao)
{
    (void)interface; (void)src; (void)dst; (void)port; (void)ttl; (void)tos; (void)ao;
    fail_msg("Unexpected TCP connect");
    return NULL;
}

void
bbl_tcp_ctx_free_deferred(bbl_tcp_ctx_s *tcpc)
{
    (void)tcpc;
    deferred_frees++;
}

void
bbl_tcp_reset(bbl_tcp_ctx_s *tcpc)
{
    tcpc->pcb = NULL;
}

bool
bbl_txq_is_empty(bbl_txq_s *txq)
{
    return txq->read == txq->write;
}

bbl_network_interface_s *
bbl_network_interface_get(char *name)
{
    (void)name;
    fail_msg("Unexpected network interface lookup");
    return NULL;
}

bbl_session_s *
bbl_session_get(uint32_t session_id)
{
    return lookup_session && lookup_session->session_id == session_id ? lookup_session : NULL;
}

int
bbl_ctrl_status(int fd, const char *status, uint32_t code, const char *message)
{
    (void)fd; (void)status; (void)message;
    ctrl_code = code;
    return 0;
}

void
timer_add_periodic(timer_root_s *root, timer_s **timer, char *name,
                    time_t sec, long nsec, void *data, void (*cb)(timer_s *))
{
    (void)root; (void)timer; (void)name; (void)sec; (void)nsec; (void)data; (void)cb;
    fail_msg("Unexpected timer registration");
}

static uint16_t
ancp_get_u16(const uint8_t *buf)
{
    return ((uint16_t)buf[0] << 8) | buf[1];
}

static uint32_t
ancp_get_u32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | buf[3];
}

static void
ancp_put_u16(uint8_t *buf, uint16_t value)
{
    buf[0] = value >> 8;
    buf[1] = value;
}

static uint32_t
make_oam_request(uint8_t *packet, bool include_circuit_id, uint8_t loop_count)
{
    uint8_t parameters[2] = {loop_count, 5};
    uint8_t opaque[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t circuit_id[] = "line-1";
    size_t tlv_length = 0;
    uint16_t tlv_count = 0;
    uint32_t packet_len;

    memset(packet, 0, 128);
    ancp_put_u16(packet, ANCP_PROTOCOL_ID);
    packet[4] = ANCP_VERSION;
    packet[5] = ANCP_MESSAGE_PORT_MANAGEMENT;
    ancp_put_u16(packet + 6, 0x2000);
    packet[12] = 0x80;
    packet[13] = 1;
    packet[30] = ANCP_FUNCTION_REMOTE_LOOPBACK;
    packet[37] = ANCP_MESSAGE_PORT_MANAGEMENT;

    if(include_circuit_id) {
        assert_true(bbl_ancp_add_tlv(packet + 44, 84, &tlv_length, 0x0001,
                                 circuit_id, sizeof(circuit_id) - 1));
        tlv_count++;
    }
    assert_true(bbl_ancp_add_tlv(packet + 44, 84, &tlv_length, 0x0007,
                             parameters, sizeof(parameters)));
    assert_true(bbl_ancp_add_tlv(packet + 44, 84, &tlv_length, 0x0008,
                             opaque, sizeof(opaque)));
    tlv_count += 2;
    ancp_put_u16(packet + 40, tlv_count);
    ancp_put_u16(packet + 42, tlv_length);
    packet_len = 44 + tlv_length;
    ancp_put_u16(packet + 2, packet_len - 4);
    ancp_put_u16(packet + 14, packet_len - 4);
    return packet_len;
}

static void
test_adjacency_capabilities(void **state)
{
    uint8_t packet[48] = {0};
    (void)state;

    packet[37] = 2;
    ancp_put_u16(packet + 38, 8);
    ancp_put_u16(packet + 40, ANCP_CAPABILITY_DSL_TOPOLOGY);
    ancp_put_u16(packet + 44, ANCP_CAPABILITY_DSL_REMOTE_LOOPBACK);

    assert_true(bbl_ancp_has_topology_capability(packet, sizeof(packet)));
    assert_true(bbl_ancp_has_capability(packet, sizeof(packet),
                                    ANCP_CAPABILITY_DSL_REMOTE_LOOPBACK));
    ancp_put_u16(packet + 46, 4);
    assert_false(bbl_ancp_has_capability(packet, sizeof(packet),
                                     ANCP_CAPABILITY_DSL_REMOTE_LOOPBACK));
}

static void
test_ancp_access_types(void **state)
{
    (void)state;

    assert_true(bbl_ancp_access_type_supported(ACCESS_TYPE_IPOE));
    assert_true(bbl_ancp_access_type_supported(ACCESS_TYPE_PPPOE));
    assert_false(bbl_ancp_access_type_supported(ACCESS_TYPE_PPPOL2TP));
}

static void
test_pppoe_port_up_uses_access_circuit_id_and_profile(void **state)
{
    bbl_ancp_session_s ancp = {0};
    bbl_session_s session = {.ancp = &ancp};
    bbl_access_line_profile_s profile = {0};
    uint8_t packet[2092];
    uint16_t packet_len;
    uint32_t offset;
    bool found_circuit_id = false;
    bool found_actual_rate = false;
    bool found_expected_rate = false;
    bool found_down_status = false;
    (void)state;

    session.access_type = ACCESS_TYPE_PPPOE;
    session.agent_circuit_id = "line-pppoe";
    session.ancp->line_profile = &profile;
    session.rate_up = 1000;
    session.rate_down = 2000;
    session.dsl_type = 1;
    profile.act_up = 10240;
    profile.act_down = 50000;
    profile.dsl_type = 5;
    profile.etr_up = 9000;

    assert_true(bbl_ancp_build_port_message(&session, ANCP_MESSAGE_PORT_UP,
                                        packet, &packet_len));
    assert_int_equal(packet[5], ANCP_MESSAGE_PORT_UP);
    assert_int_equal(packet[38], ANCP_TECHNOLOGY_DSL);

    offset = 44;
    while(offset < packet_len) {
        uint16_t type = ancp_get_u16(packet + offset);
        uint16_t value_len = ancp_get_u16(packet + offset + 2);
        uint32_t value_offset = offset + 4;
        uint32_t value_end = value_offset + value_len;
        uint32_t padded_len = (value_len + 3u) & ~3u;

        if(type == 0x0001) {
            found_circuit_id = value_len == strlen("line-pppoe") &&
                               memcmp(packet + value_offset, "line-pppoe",
                                      value_len) == 0;
        } else if(type == 0x0004) {
            while(value_offset + 4 <= value_end) {
                uint16_t line_type = ancp_get_u16(packet + value_offset);
                uint16_t line_len = ancp_get_u16(packet + value_offset + 2);
                if(line_type == 0x0081) {
                    found_actual_rate = line_len == 4 &&
                        ancp_get_u32(packet + value_offset + 4) == 10240;
                } else if(line_type == 0x009B) {
                    found_expected_rate = line_len == 4 &&
                        ancp_get_u32(packet + value_offset + 4) == 9000;
                }
                value_offset += 4 + ((line_len + 3u) & ~3u);
            }
        }
        offset += 4 + padded_len;
    }

    assert_true(found_circuit_id);
    assert_true(found_actual_rate);
    assert_true(found_expected_rate);

    assert_true(bbl_ancp_build_port_message(&session, ANCP_MESSAGE_PORT_DOWN,
                                        packet, &packet_len));
    assert_int_equal(packet[5], ANCP_MESSAGE_PORT_DOWN);
    offset = 44;
    while(offset < packet_len) {
        uint16_t type = ancp_get_u16(packet + offset);
        uint16_t value_len = ancp_get_u16(packet + offset + 2);
        uint32_t value_offset = offset + 4;
        uint32_t value_end = value_offset + value_len;
        uint32_t padded_len = (value_len + 3u) & ~3u;

        if(type == 0x0004) {
            while(value_offset + 4 <= value_end) {
                uint16_t line_type = ancp_get_u16(packet + value_offset);
                uint16_t line_len = ancp_get_u16(packet + value_offset + 2);
                if(line_type == 0x008F) {
                    found_down_status = line_len == 4 &&
                        ancp_get_u32(packet + value_offset + 4) == 2;
                }
                value_offset += 4 + ((line_len + 3u) & ~3u);
            }
        }
        offset += 4 + padded_len;
    }
    assert_true(found_down_status);
}

static void
test_oam_success_response(void **state)
{
    uint8_t request_packet[128];
    uint32_t request_len;
    ancp_oam_request_s request;
    uint16_t result_code;
    uint8_t *response_packet;
    uint16_t response_len;
    uint32_t offset;
    bool found_circuit_id = false;
    bool found_parameters = false;
    bool found_opaque = false;
    bool found_response_string = false;
    (void)state;

    request_len = make_oam_request(request_packet, true, 2);
    assert_true(bbl_ancp_parse_oam_request(request_packet, request_len,
                                       &request, &result_code));
    assert_int_equal(result_code, 0);
    assert_true(request.circuit_id != NULL);
    assert_true(bbl_ancp_build_oam_response(request_packet, request_len, &request,
                                        ANCP_RESULT_SUCCESS,
                                        ANCP_RESULT_CODE_LINE_SHOWTIME,
                                        &response_packet, &response_len));

    assert_int_equal(ancp_get_u16(response_packet + 6), 0x3503);
    assert_int_equal(ancp_get_u16(response_packet + 2), response_len - 4);
    assert_int_equal(ancp_get_u16(response_packet + 14), response_len - 4);
    assert_int_equal(ancp_get_u16(response_packet + 40), 3);

    offset = 44;
    while(offset < response_len) {
        uint16_t type = ancp_get_u16(response_packet + offset);
        uint16_t value_len = ancp_get_u16(response_packet + offset + 2);
        uint32_t padded_len = (value_len + 3u) & ~3u;
        if(type == 0x0001) {
            found_circuit_id = value_len == 6 &&
                               memcmp(response_packet + offset + 4,
                                      "line-1", 6) == 0;
        } else if(type == 0x0007) {
            found_parameters = true;
        } else if(type == 0x0008) {
            found_opaque = value_len == 8 &&
                           response_packet[offset + 11] == 8;
        } else if(type == 0x0009) {
            static const char expected[] =
                "BNG Blaster: OAM simulated locally; no physical loopback was performed.";
            found_response_string = value_len == sizeof(expected) - 1 &&
                                    memcmp(response_packet + offset + 4,
                                           expected, value_len) == 0;
        }
        offset += 4 + padded_len;
    }
    assert_true(found_circuit_id);
    assert_false(found_parameters);
    assert_true(found_opaque);
    assert_true(found_response_string);
    free(response_packet);
}

static void
test_oam_request_accepts_zero_message_type_subfield(void **state)
{
    uint8_t request_packet[128];
    uint32_t request_len;
    ancp_oam_request_s request;
    uint16_t result_code;
    (void)state;

    request_len = make_oam_request(request_packet, true, 2);
    request_packet[37] = 0;
    assert_true(bbl_ancp_parse_oam_request(request_packet, request_len,
                                       &request, &result_code));
    assert_int_equal(result_code, 0);

    request_packet[37] = 1;
    assert_false(bbl_ancp_parse_oam_request(request_packet, request_len,
                                        &request, &result_code));
}

static void
test_oam_request_accepts_padded_tlv_lengths(void **state)
{
    uint8_t request_packet[128];
    uint32_t request_len;
    ancp_oam_request_s request;
    uint16_t result_code;
    (void)state;

    request_len = make_oam_request(request_packet, true, 2);
    request_packet[37] = 0;
    ancp_put_u16(request_packet + 14, 12);
    ancp_put_u16(request_packet + 46, 8);
    ancp_put_u16(request_packet + 58, 4);

    assert_true(bbl_ancp_parse_oam_request(request_packet, request_len,
                                       &request, &result_code));
    assert_int_equal(result_code, 0);
    assert_int_equal(request.circuit_id_len, 6);
}

static void
test_oam_failure_preserves_request_tlvs(void **state)
{
    uint8_t request_packet[128];
    uint32_t request_len;
    ancp_oam_request_s request;
    uint16_t result_code;
    uint8_t *response_packet;
    uint16_t response_len;
    (void)state;

    request_len = make_oam_request(request_packet, true, 2);
    assert_true(bbl_ancp_parse_oam_request(request_packet, request_len,
                                       &request, &result_code));
    assert_true(bbl_ancp_build_oam_response(request_packet, request_len, &request,
                                        ANCP_RESULT_FAILURE,
                                        ANCP_RESULT_CODE_PORT_NOT_FOUND,
                                        &response_packet, &response_len));

    assert_int_equal(response_len, request_len);
    assert_int_equal(ancp_get_u16(response_packet + 6), 0x4500);
    assert_memory_equal(response_packet, request_packet, 6);
    assert_memory_equal(response_packet + 8, request_packet + 8,
                        request_len - 8);
    free(response_packet);
}

static void
test_oam_invalid_count_and_missing_circuit_id(void **state)
{
    uint8_t packet[128];
    uint32_t packet_len;
    ancp_oam_request_s request;
    uint16_t result_code;
    (void)state;

    packet_len = make_oam_request(packet, true, 33);
    assert_true(bbl_ancp_parse_oam_request(packet, packet_len, &request,
                                       &result_code));
    assert_int_equal(result_code, ANCP_RESULT_CODE_INVALID_TEST_PARAMETER);

    packet_len = make_oam_request(packet, false, 1);
    assert_true(bbl_ancp_parse_oam_request(packet, packet_len, &request,
                                       &result_code));
    assert_int_equal(result_code, ANCP_RESULT_CODE_MANDATORY_TLV_MISSING);
}

static void
test_port_up_trigger_and_desired_state(void **state)
{
    bbl_ancp_config_s config = {0};
    bbl_ancp_connection_s connection = {0};
    bbl_ancp_session_s ancp = {0};
    bbl_session_s session = {.ancp = &ancp};
    (void)state;

    connection.config = &config;
    session.ancp->config = &config;
    config.connection = &connection;

    /* Default trigger adjacency: Port-Up with adjacency, before PPPoE. */
    assert_true(bbl_ancp_port_up_trigger_reached(&connection, 0, 4));
    assert_false(bbl_ancp_port_desired(&connection, &session, false));
    connection.state = ANCP_STATE_ESTABLISHED;
    connection.port_up_triggered = true;
    assert_true(bbl_ancp_port_desired(&connection, &session, false));
    assert_false(bbl_ancp_port_desired(&connection, &session, true));
    session.ancp->port_admin = ANCP_PORT_ADMIN_DOWN;
    assert_false(bbl_ancp_port_desired(&connection, &session, false));

    config.port_up_trigger = ANCP_PORT_UP_TRIGGER_COUNT;
    config.port_up_count = 2;
    connection.sessions_established = 1;
    assert_false(bbl_ancp_port_up_trigger_reached(&connection, 0, 4));
    connection.sessions_established = 2;
    assert_true(bbl_ancp_port_up_trigger_reached(&connection, 0, 4));

    config.port_up_trigger = ANCP_PORT_UP_TRIGGER_ALL_ESTABLISHED;
    assert_false(bbl_ancp_port_up_trigger_reached(&connection, 0, 4));
    connection.sessions_established = 4;
    assert_true(bbl_ancp_port_up_trigger_reached(&connection, 0, 4));

    config.port_up_trigger = ANCP_PORT_UP_TRIGGER_DELAY;
    config.port_up_delay = 30;
    connection.established_at = 100;
    assert_false(bbl_ancp_port_up_trigger_reached(&connection, 129, 4));
    assert_true(bbl_ancp_port_up_trigger_reached(&connection, 130, 4));

    /* Trigger established follows the session state, API overrides it. */
    config.port_up_trigger = ANCP_PORT_UP_TRIGGER_ESTABLISHED;
    session.ancp->port_admin = ANCP_PORT_ADMIN_AUTO;
    assert_false(bbl_ancp_port_up_trigger_reached(&connection, 130, 4));
    assert_false(bbl_ancp_port_desired(&connection, &session, false));
    session.session_state = BBL_ESTABLISHED;
    assert_true(bbl_ancp_port_desired(&connection, &session, false));
    session.session_state = BBL_IDLE;
    session.ancp->port_admin = ANCP_PORT_ADMIN_UP;
    assert_true(bbl_ancp_port_desired(&connection, &session, false));
}

static void
test_session_start_waits_for_adjacency(void **state)
{
    bbl_ancp_config_s config = {0};
    bbl_ancp_connection_s connection = {0};
    bbl_session_s session = {0};
    bbl_ancp_session_s ancp = {0};
    (void)state;

    assert_true(bbl_ancp_session_ready(&session));
    session.ancp = &ancp;
    connection.config = &config;
    config.connection = &connection;
    session.ancp->config = &config;

    assert_false(bbl_ancp_session_ready(&session));
    connection.state = ANCP_STATE_ESTABLISHED;
    assert_false(bbl_ancp_session_ready(&session));
    session.ancp->port_up = true;
    assert_true(bbl_ancp_session_ready(&session));

    session.ancp->port_up = false;
    session.ancp->port_admin = ANCP_PORT_ADMIN_DOWN;
    assert_true(bbl_ancp_session_ready(&session));

    session.ancp->port_admin = ANCP_PORT_ADMIN_AUTO;
    config.port_up_trigger = ANCP_PORT_UP_TRIGGER_ALL_ESTABLISHED;
    assert_true(bbl_ancp_session_ready(&session));
    connection.state = ANCP_STATE_SYNSENT;
    assert_false(bbl_ancp_session_ready(&session));
}

static int
setup_context(void **state)
{
    static bbl_ctx_s context;
    (void)state;
    memset(&context, 0, sizeof(context));
    g_ctx = &context;
    /* No global session array: ANCP must use its adjacency-local lists. */
    g_ctx->sessions = 1000000;
    CIRCLEQ_INIT(&g_ctx->sessions_idle_qhead);
    g_teardown = false;
    sent_messages = 0;
    sent_rstack = 0;
    sent_adjacency = 0;
    last_adjacency_code = 0;
    sent_oam = 0;
    last_oam_result = 0;
    last_oam_len = 0;
    deferred_frees = 0;
    ctrl_code = 0;
    send_failure = false;
    rstack_failure = false;
    lookup_session = NULL;
    return 0;
}

static void
test_port_sync_resumes_after_backpressure(void **state)
{
    enum { COUNT = 8192 };
    bbl_ancp_config_s config = {0};
    bbl_ancp_connection_s connection = {0};
    bbl_access_line_profile_s profile = {0};
    struct tcp_pcb pcb = {0};
    bbl_tcp_ctx_s tcpc = {.pcb = &pcb};
    bbl_session_s *sessions = calloc(COUNT, sizeof(*sessions));
    bbl_ancp_session_s *ancp = calloc(COUNT, sizeof(*ancp));
    unsigned i;
    (void)state;

    assert_non_null(sessions);
    assert_non_null(ancp);
    config.connection = &connection;
    connection.config = &config;
    connection.tcpc = &tcpc;
    connection.state = ANCP_STATE_ESTABLISHED;
    TAILQ_INIT(&connection.pending);
    for(i = 0; i < COUNT; i++) {
        sessions[i].ancp = &ancp[i];
        sessions[i].ancp->config = &config;
        sessions[i].ancp->line_profile = &profile;
        sessions[i].agent_circuit_id = "line";
        sessions[i].session_state = BBL_IDLE;
        bbl_ancp_session_bind(&sessions[i]);
        bbl_session_idle_queue_add(&sessions[i]);
    }
    assert_true(CIRCLEQ_EMPTY(&g_ctx->sessions_idle_qhead));
    for(i = 0; i < COUNT; i++) {
        pcb.snd_buf = 4096;
        bbl_ancp_connection_sync(&connection);
        assert_int_equal(sent_messages, i + 1);
        assert_int_equal(connection.ports_up, i + 1);
        assert_true(sessions[i].ancp->port_up);
        if(i + 1 < COUNT) {
            assert_ptr_equal(TAILQ_FIRST(&connection.pending), &sessions[i+1]);
        }
    }
    assert_true(TAILQ_EMPTY(&connection.pending));
    assert_ptr_equal(CIRCLEQ_LAST(&g_ctx->sessions_idle_qhead), &sessions[COUNT-1]);
    for(i = 0; i < 10; i++) {
        bbl_ancp_connection_sync(&connection);
    }
    assert_int_equal(sent_messages, COUNT);
    connection.state = ANCP_STATE_IDLE;
    bbl_ancp_connection_set_down(&connection);
    assert_true(CIRCLEQ_EMPTY(&g_ctx->sessions_idle_qhead));
    assert_int_equal(connection.ports_up, 0);
    assert_true(TAILQ_EMPTY(&connection.pending));
    /* Reconnect and verify that no ports are lost or duplicated. */
    connection.state = ANCP_STATE_ESTABLISHED;
    for(i = 0; i < COUNT; i++) {
        pcb.snd_buf = 4096;
        bbl_ancp_connection_sync(&connection);
    }
    assert_int_equal(sent_messages, 2 * COUNT);
    assert_int_equal(connection.ports_up, COUNT);
    free(sessions);
    free(ancp);
}

static void
test_pending_port_override_retry_and_teardown(void **state)
{
    bbl_ancp_config_s config = {0};
    bbl_ancp_connection_s connection = {0};
    bbl_access_line_profile_s profile = {0};
    struct tcp_pcb pcb = {0};
    bbl_tcp_ctx_s tcpc = {.pcb = &pcb};
    bbl_network_interface_s interface = {0};
    bbl_ancp_session_s ancp = {.config = &config, .line_profile = &profile};
    bbl_session_s session = {
        .ancp = &ancp,
        .agent_circuit_id = "line", .session_id = 1, .session_state = BBL_IDLE,
    };
    json_t *arguments = json_object();
    (void)state;

    config.connection = &connection;
    config.interface = &interface;
    connection.config = &config;
    connection.tcpc = &tcpc;
    connection.state = ANCP_STATE_ESTABLISHED;
    connection.peer_instance = 1;
    connection.local_instance = 2;
    connection.peer_port = 1;
    connection.peer_name[0] = 1;
    connection.adjacency_timer = ANCP_ADJACENCY_TIMER;
    TAILQ_INIT(&connection.pending);
    bbl_ancp_session_bind(&session);
    lookup_session = &session;
    bbl_ancp_connection_sync(&connection);
    assert_true(session.ancp->pending);
    bbl_ancp_ctrl_port_down(-1, 1, arguments);
    assert_int_equal(ctrl_code, 200);
    assert_false(session.ancp->pending);
    assert_ptr_equal(CIRCLEQ_FIRST(&g_ctx->sessions_idle_qhead), &session);

    bbl_ancp_ctrl_port_auto(-1, 1, arguments);
    assert_true(CIRCLEQ_EMPTY(&g_ctx->sessions_idle_qhead));
    assert_true(session.ancp->pending);
    send_failure = true;
    pcb.snd_buf = 4096;
    bbl_ancp_connection_sync(&connection);
    assert_true(session.ancp->pending);
    assert_false(session.ancp->port_up);
    send_failure = false;
    bbl_ancp_connection_sync(&connection);
    assert_false(session.ancp->pending);
    assert_true(session.ancp->port_up);
    assert_int_equal(sent_messages, 1);

    g_teardown = true;
    pcb.snd_buf = 4096;
    rstack_failure = true;
    bbl_ancp_connection_sync(&connection);
    assert_false(session.ancp->port_up);
    assert_int_equal(connection.ports_up, 0);
    assert_int_equal(sent_messages, 2);
    assert_int_equal(sent_rstack, 0);
    assert_ptr_equal(connection.tcpc, &tcpc);
    assert_int_equal(deferred_frees, 0);
    rstack_failure = false;
    bbl_ancp_connection_sync(&connection);
    assert_int_equal(sent_messages, 2);
    assert_int_equal(sent_rstack, 1);
    assert_null(connection.tcpc);
    assert_int_equal(connection.state, ANCP_STATE_IDLE);
    assert_int_equal(deferred_frees, 1);
    json_decref(arguments);
}

static void
test_idle_queue_isolates_waiting_adjacencies(void **state)
{
    bbl_ancp_config_s configs[2] = {0};
    bbl_ancp_connection_s connections[2] = {0};
    bbl_session_s sessions[3] = {0};
    bbl_ancp_session_s ancp[2] = {0};
    unsigned i;
    (void)state;

    for(i = 0; i < 2; i++) {
        sessions[i].ancp = &ancp[i];
        configs[i].connection = &connections[i];
        configs[i].port_up_trigger = ANCP_PORT_UP_TRIGGER_ALL_ESTABLISHED;
        connections[i].config = &configs[i];
        TAILQ_INIT(&connections[i].pending);
        sessions[i].ancp->config = &configs[i];
        sessions[i].session_state = BBL_IDLE;
        bbl_ancp_session_bind(&sessions[i]);
    }
    sessions[2].session_state = BBL_IDLE;
    bbl_session_idle_queue_add(&sessions[0]);
    bbl_session_idle_queue_add(&sessions[1]);
    bbl_session_idle_queue_add(&sessions[2]);
    assert_ptr_equal(CIRCLEQ_FIRST(&g_ctx->sessions_idle_qhead), &sessions[2]);
    connections[1].state = ANCP_STATE_ESTABLISHED;
    sessions[1].session_state = BBL_ESTABLISHED;
    bbl_ancp_session_state_change(&sessions[1], BBL_IDLE, BBL_ESTABLISHED);
    /* Re-enter idle as on subscriber reconnect. */
    sessions[1].session_state = BBL_IDLE;
    bbl_session_idle_queue_add(&sessions[1]);
    assert_ptr_equal(CIRCLEQ_LAST(&g_ctx->sessions_idle_qhead), &sessions[1]);
    assert_null(CIRCLEQ_PREV(&sessions[0], session_idle_qnode));
    connections[1].state = ANCP_STATE_IDLE;
    bbl_ancp_connection_set_down(&connections[1]);
    assert_ptr_equal(CIRCLEQ_FIRST(&g_ctx->sessions_idle_qhead), &sessions[2]);
    assert_ptr_equal(CIRCLEQ_LAST(&g_ctx->sessions_idle_qhead), &sessions[2]);
}

static void
test_duplicate_circuit_ids_warn_across_adjacencies(void **state)
{
    bbl_ancp_config_s configs[2] = {0};
    bbl_ancp_connection_s connections[2] = {0};
    bbl_session_s sessions[3] = {0};
    bbl_ancp_session_s ancp[3] = {0};
    char log[1024] = {0};
    unsigned i;
    (void)state;

    configs[0].next = &configs[1];
    g_ctx->config.ancp_config = &configs[0];
    for(i = 0; i < 2; i++) {
        configs[i].ancp_session_id = i + 1;
        configs[i].connection = &connections[i];
        connections[i].config = &configs[i];
    }
    for(i = 0; i < 3; i++) {
        sessions[i].ancp = &ancp[i];
        sessions[i].ancp->config = &configs[i % 2];
        sessions[i].session_id = i + 1;
        sessions[i].agent_circuit_id = "duplicate-line";
        bbl_ancp_session_bind(&sessions[i]);
    }
    g_log_fp = tmpfile();
    assert_non_null(g_log_fp);
    log_id[INFO].enable = 1;
    assert_true(bbl_ancp_sessions_validate());
    rewind(g_log_fp);
    assert_true(fread(log, 1, sizeof(log)-1, g_log_fp) > 0);
    assert_non_null(strstr(log, "Warning: Duplicate ANCP agent-circuit-id"));
    assert_non_null(strstr(log, "ANCP sessions"));
    log_id[INFO].enable = 0;
    fclose(g_log_fp);
    g_log_fp = NULL;
}

static void
test_teardown_timeout_resets_blocked_peer(void **state)
{
    bbl_ancp_config_s config = {.ancp_session_id = 1};
    bbl_ancp_connection_s connection = {.config = &config};
    bbl_access_line_profile_s profile = {0};
    bbl_ancp_session_s ancp = {
        .config = &config, .line_profile = &profile, .port_up = true,
    };
    bbl_session_s session = {
        .ancp = &ancp, .agent_circuit_id = "line", .session_state = BBL_ESTABLISHED,
    };
    struct tcp_pcb pcb = {0};
    bbl_tcp_ctx_s tcpc = {.pcb = &pcb};
    (void)state;

    config.connection = &connection;
    g_ctx->config.ancp_config = &config;
    connection.tcpc = &tcpc;
    connection.state = ANCP_STATE_ESTABLISHED;
    connection.ports_up = 1;
    TAILQ_INIT(&connection.pending);
    bbl_ancp_session_bind(&session);
    g_teardown = true;
    bbl_ancp_connection_sync(&connection);
    assert_true(ancp.pending);
    assert_false(bbl_ancp_teardown_complete());
    assert_int_equal(deferred_frees, 0);
    connection.teardown_started.tv_sec -= ANCP_TEARDOWN_TIMEOUT + 1;
    assert_true(bbl_ancp_teardown_complete());
    assert_null(tcpc.pcb);
    assert_null(connection.tcpc);
    assert_false(ancp.pending);
    assert_int_equal(deferred_frees, 1);
    assert_int_equal(sent_messages, 0);
}

static void
test_teardown_waits_for_network_tx_queue(void **state)
{
    bbl_ctx_s ctx = {0};
    bbl_txq_s txq = {.write = 1};
    bbl_network_interface_s interface = {.txq = &txq};
    bbl_ancp_config_s config = {.ancp_session_id = 1, .interface = &interface};
    bbl_ancp_connection_s connection = {.config = &config, .teardown = true};
    (void)state;

    config.connection = &connection;
    ctx.config.ancp_config = &config;
    g_ctx = &ctx;
    clock_gettime(CLOCK_MONOTONIC, &connection.teardown_started);
    assert_false(bbl_ancp_teardown_complete());
    txq.read = txq.write;
    assert_true(bbl_ancp_teardown_complete());
    txq.write++;
    connection.teardown_started.tv_sec -= ANCP_TEARDOWN_TIMEOUT + 1;
    assert_true(bbl_ancp_teardown_complete());
    g_ctx = NULL;
}

static void
test_adjacency_down_sends_rstack(void **state)
{
    static const uint8_t local_mac[ETH_ADDR_LEN] = {2, 0, 0, 0, 0, 1};
    static const uint8_t peer_mac[ETH_ADDR_LEN] = {2, 0, 0, 0, 0, 9};
    bbl_network_interface_s interface = {.mac = {2, 0, 0, 0, 0, 1}};
    bbl_ancp_config_s config = {.ancp_session_id = 1, .interface = &interface};
    bbl_ancp_connection_s connection = {.config = &config};
    struct tcp_pcb pcb = {0};
    bbl_tcp_ctx_s tcpc = {.pcb = &pcb};
    json_t *arguments = json_pack("{si}", "ancp-session-id", 1);
    (void)state;

    config.connection = &connection;
    g_ctx->config.ancp_config = &config;
    connection.tcpc = &tcpc;
    connection.state = ANCP_STATE_ESTABLISHED;
    memcpy(connection.peer_name, peer_mac, ETH_ADDR_LEN);
    connection.peer_port = 0x01020304;
    connection.peer_instance = 0x070809;
    connection.local_instance = 0x0A0B0C;
    TAILQ_INIT(&connection.pending);
    bbl_ancp_ctrl_adjacency_down(-1, 0, arguments);
    assert_int_equal(ctrl_code, 200);
    assert_int_equal(sent_rstack, 1);
    /* Sender fields describe this node, receiver fields the peer. */
    assert_memory_equal(last_rstack + 8, local_mac, ETH_ADDR_LEN);
    assert_memory_equal(last_rstack + 14, peer_mac, ETH_ADDR_LEN);
    assert_int_equal(ancp_get_u32(last_rstack + 20), 0);
    assert_int_equal(ancp_get_u32(last_rstack + 24), 0x01020304);
    assert_int_equal(ancp_get_u32(last_rstack + 28) & 0x00FFFFFF, 0x0A0B0C);
    assert_int_equal(ancp_get_u32(last_rstack + 32) & 0x00FFFFFF, 0x070809);
    assert_int_equal(deferred_frees, 1);
    assert_true(connection.admin_down);
    assert_null(connection.tcpc);
    bbl_ancp_ctrl_adjacency_down(-1, 0, arguments);
    assert_int_equal(sent_rstack, 1);
    json_decref(arguments);
}

static void
test_port_selectors_and_count_validation(void **state)
{
    bbl_ancp_config_s config = {
        .ancp_session_id = 1, .port_up_trigger = ANCP_PORT_UP_TRIGGER_COUNT,
        .port_up_count = 2,
    };
    bbl_ancp_connection_s connection = {.config = &config};
    bbl_ancp_session_s ancp = {.config = &config};
    bbl_session_s session = {.ancp = &ancp, .agent_circuit_id = "line", .session_id = 1};
    int (*commands[])(int, uint32_t, json_t *) = {
        bbl_ancp_ctrl_port_up, bbl_ancp_ctrl_port_down, bbl_ancp_ctrl_port_auto,
    };
    json_t *arguments = json_pack("{si}", "ancp-session-id", 2);
    unsigned i;
    (void)state;

    config.connection = &connection;
    g_ctx->config.ancp_config = &config;
    TAILQ_INIT(&connection.pending);
    bbl_ancp_session_bind(&session);
    lookup_session = &session;
    for(i = 0; i < sizeof(commands)/sizeof(commands[0]); i++) {
        commands[i](-1, 1, arguments);
        assert_int_equal(ctrl_code, 400);
        assert_false(ancp.pending);
    }
    json_object_set_new(arguments, "ancp-session-id", json_integer(1));
    bbl_ancp_ctrl_port_up(-1, 1, arguments);
    assert_int_equal(ctrl_code, 200);
    assert_int_equal(ancp.port_admin, ANCP_PORT_ADMIN_UP);
    assert_false(bbl_ancp_sessions_validate());
    config.port_up_count = 1;
    assert_true(bbl_ancp_sessions_validate());
    connection.sessions_bound = 0;
    assert_false(bbl_ancp_sessions_validate());
    json_decref(arguments);
}

static void
test_pon_draft_codepoints(void **state)
{
    const uint8_t versions[] = {DRAFT_LIHAWI_00, DRAFT_LIHAWI_04};
    const uint16_t types[] = {0x0092, 0x0097};
    const uint16_t rates[] = {0x0093, 0x00B0};
    bbl_access_line_profile_s profile = {
        .pon_type = 4, .ont_onu_avg_down = 100, .ont_onu_peak_down = 200,
        .ont_onu_max_up = 300, .ont_onu_ass_up = 400,
        .pon_max_up = 500, .pon_max_down = 600,
    };
    bbl_ancp_session_s ancp = {.line_profile = &profile};
    bbl_session_s session = {.agent_circuit_id = "line", .ancp = &ancp};
    uint8_t packet[2092];
    uint16_t length;
    unsigned i, j;
    (void)state;

    for(i = 0; i < 2; i++) {
        profile.pon_access_line_version = versions[i];
        assert_true(bbl_ancp_build_port_message(&session, ANCP_MESSAGE_PORT_UP, packet, &length));
        assert_int_equal(packet[38], 1);
        assert_int_equal(ancp_get_u16(packet + 52), 0x0012);
        assert_int_equal(ancp_get_u16(packet + 56), types[i]);
        assert_int_equal(ancp_get_u32(packet + 60), 4);
        for(j = 0; j < 6; j++) {
            assert_int_equal(ancp_get_u16(packet + 64 + j*8), rates[i] + j);
            assert_int_equal(ancp_get_u32(packet + 68 + j*8), (j+1)*100);
        }
        assert_int_equal(length, 112);
    }
}

static const uint8_t *
find_line_attribute(const uint8_t *packet, uint16_t packet_len, uint16_t type,
                    uint16_t *value_len)
{
    uint32_t offset = 44;

    while(offset + 4 <= packet_len) {
        uint16_t tlv_len = ancp_get_u16(packet + offset + 2);
        if(ancp_get_u16(packet + offset) == 0x0004) {
            uint32_t sub = offset + 4;
            uint32_t end = sub + tlv_len;
            while(sub + 4 <= end) {
                uint16_t sub_len = ancp_get_u16(packet + sub + 2);
                if(ancp_get_u16(packet + sub) == type) {
                    *value_len = sub_len;
                    return packet + sub + 4;
                }
                sub += 4 + ((sub_len + 3u) & ~3u);
            }
        }
        offset += 4 + ((tlv_len + 3u) & ~3u);
    }
    return NULL;
}

static void
test_data_link_encaps_matches_pppoe_octets(void **state)
{
    static const uint8_t expected[] = {0x01, 0x02, 0x00};
    bbl_access_line_profile_s profile = {.dsl_type = 5, .data_link_encaps = 0x010200};
    bbl_ancp_session_s ancp = {.line_profile = &profile};
    bbl_session_s session = {
        .access_type = ACCESS_TYPE_PPPOE, .agent_circuit_id = "line", .ancp = &ancp,
    };
    uint8_t packet[2092];
    uint16_t packet_len;
    uint16_t value_len = 0;
    const uint8_t *value;
    (void)state;

    assert_true(bbl_ancp_build_port_message(&session, ANCP_MESSAGE_PORT_UP,
                                            packet, &packet_len));
    value = find_line_attribute(packet, packet_len, 0x0090, &value_len);
    assert_non_null(value);
    assert_int_equal(value_len, 3);
    assert_memory_equal(value, expected, sizeof(expected));
}

static void
test_oam_request_ignores_reserved_bytes(void **state)
{
    uint8_t packet[128];
    uint32_t packet_len;
    ancp_oam_request_s request;
    uint16_t result_code;
    (void)state;

    packet_len = make_oam_request(packet, true, 1);
    packet[39] = 0xFF;
    assert_true(bbl_ancp_parse_oam_request(packet, packet_len, &request, &result_code));
    assert_int_equal(result_code, 0);
    packet[38] = ANCP_TECHNOLOGY_DSL;
    assert_true(bbl_ancp_parse_oam_request(packet, packet_len, &request, &result_code));
    assert_int_equal(result_code, 0);
}

static void
assert_status_info_response(const uint8_t *request, uint32_t request_len,
                            uint16_t result_code, const uint8_t *reported,
                            uint16_t reported_len)
{
    ancp_oam_request_s parsed;
    uint16_t parsed_code;
    uint8_t *response;
    uint16_t response_len;
    const uint8_t *status;

    assert_true(bbl_ancp_parse_oam_request(request, request_len, &parsed, &parsed_code));
    assert_int_equal(parsed_code, result_code);
    assert_true(bbl_ancp_build_oam_response(request, request_len, &parsed,
                                            ANCP_RESULT_FAILURE, parsed_code,
                                            &response, &response_len));
    assert_int_equal(response_len, request_len + 8 + reported_len);
    assert_int_equal(ancp_get_u16(response + 2), response_len - 4);
    assert_int_equal(ancp_get_u16(response + 6), 0x4000 | result_code);
    assert_int_equal(ancp_get_u16(response + 14), response_len - 4);
    assert_int_equal(ancp_get_u16(response + 40), ancp_get_u16(request + 40) + 1);
    assert_int_equal(ancp_get_u16(response + 42), response_len - 44);
    assert_memory_equal(response + 44, request + 44, request_len - 44);
    status = response + request_len;
    assert_int_equal(ancp_get_u16(status), ANCP_TLV_STATUS_INFO);
    assert_int_equal(ancp_get_u16(status + 2), 4 + reported_len);
    assert_int_equal(status[4], 0);
    assert_int_equal(status[5], ANCP_MESSAGE_PORT_MANAGEMENT);
    assert_int_equal(ancp_get_u16(status + 6), 0);
    assert_memory_equal(status + 8, reported, reported_len);
    free(response);
}

static void
test_oam_failure_status_info(void **state)
{
    static const uint8_t missing_circuit_id[] = {0x00, 0x01, 0x00, 0x00};
    uint8_t packet[128];
    uint8_t invalid_opaque[8];
    uint32_t packet_len;
    uint32_t opaque_offset;
    ancp_oam_request_s request;
    uint16_t result_code;
    uint8_t *response;
    uint16_t response_len;
    (void)state;

    packet_len = make_oam_request(packet, false, 1);
    assert_status_info_response(packet, packet_len, ANCP_RESULT_CODE_MANDATORY_TLV_MISSING,
                                missing_circuit_id, sizeof(missing_circuit_id));

    /* Opaque-Data with 4 instead of 8 bytes. */
    packet_len = make_oam_request(packet, true, 1);
    opaque_offset = packet_len - 12;
    ancp_put_u16(packet + opaque_offset + 2, 4);
    packet_len -= 4;
    ancp_put_u16(packet + 2, packet_len - 4);
    ancp_put_u16(packet + 14, packet_len - 4);
    ancp_put_u16(packet + 42, packet_len - 44);
    memcpy(invalid_opaque, packet + opaque_offset, sizeof(invalid_opaque));
    assert_status_info_response(packet, packet_len, ANCP_RESULT_CODE_INVALID_TLV,
                                invalid_opaque, sizeof(invalid_opaque));

    /* TLV framing errors are malformed messages without Status-Info. */
    packet_len = make_oam_request(packet, true, 1);
    ancp_put_u16(packet + 40, ancp_get_u16(packet + 40) + 1);
    assert_true(bbl_ancp_parse_oam_request(packet, packet_len, &request, &result_code));
    assert_int_equal(result_code, ANCP_RESULT_CODE_MALFORMED_MESSAGE);
    assert_true(bbl_ancp_build_oam_response(packet, packet_len, &request,
                                            ANCP_RESULT_FAILURE, result_code,
                                            &response, &response_len));
    assert_int_equal(response_len, packet_len);
    free(response);
}

static void
test_oam_nack_responds_only_on_failure(void **state)
{
    bbl_ancp_config_s config = {.ancp_session_id = 1};
    bbl_ancp_connection_s connection = {0};
    struct tcp_pcb pcb = {0};
    bbl_tcp_ctx_s tcpc = {.pcb = &pcb};
    bbl_ancp_session_s ancp = {.config = &config, .port_up = true};
    bbl_session_s session = {.ancp = &ancp, .agent_circuit_id = "line-1"};
    uint8_t packet[128];
    uint32_t packet_len;
    (void)state;

    config.connection = &connection;
    connection.config = &config;
    connection.tcpc = &tcpc;
    connection.state = ANCP_STATE_ESTABLISHED;
    connection.peer_oam_capability = true;
    connection.sessions_head = &session;

    packet_len = make_oam_request(packet, true, 1);
    bbl_ancp_handle_packet(&connection, packet, packet_len);
    assert_int_equal(sent_oam, 1);
    assert_int_equal(last_oam_result, 0x3000 | ANCP_RESULT_CODE_LINE_SHOWTIME);

    ancp_put_u16(packet + 6, ANCP_RESULT_NACK << 12);
    bbl_ancp_handle_packet(&connection, packet, packet_len);
    assert_int_equal(sent_oam, 1);

    ancp.port_up = false;
    bbl_ancp_handle_packet(&connection, packet, packet_len);
    assert_int_equal(sent_oam, 2);
    assert_int_equal(last_oam_result, 0x4000 | ANCP_RESULT_CODE_PORT_NOT_FOUND);
}

static void
test_adjacency_state_table_responses(void **state)
{
    bbl_ancp_config_s config = {.ancp_session_id = 1};
    bbl_ancp_connection_s connection = {0};
    struct tcp_pcb pcb = {0};
    bbl_tcp_ctx_s tcpc = {.pcb = &pcb};
    bbl_network_interface_s interface = {.mac = {2, 0, 0, 0, 0, 1}};
    uint8_t oam[128];
    uint32_t oam_len;
    uint8_t synack[44] = {0};
    (void)state;

    config.interface = &interface;
    config.connection = &connection;
    connection.config = &config;
    connection.tcpc = &tcpc;
    connection.adjacency_timer = ANCP_ADJACENCY_TIMER;
    connection.local_instance = 2;
    TAILQ_INIT(&connection.pending);

    /* Non-adjacency messages before ESTAB re-send SYN/SYNACK, rate limited. */
    oam_len = make_oam_request(oam, true, 1);
    connection.state = ANCP_STATE_SYNSENT;
    bbl_ancp_handle_packet(&connection, oam, oam_len);
    assert_int_equal(sent_adjacency, 1);
    assert_int_equal(last_adjacency_code, ANCP_CODE_SYN);
    bbl_ancp_handle_packet(&connection, oam, oam_len);
    assert_int_equal(sent_adjacency, 1);
    connection.state = ANCP_STATE_SYNRCVD;
    connection.extra_adjacency_tx = 0;
    bbl_ancp_handle_packet(&connection, oam, oam_len);
    assert_int_equal(sent_adjacency, 2);
    assert_int_equal(last_adjacency_code, ANCP_CODE_SYNACK);
    assert_int_equal(sent_oam, 0);

    /* SYNACK not matching the recorded state in ESTAB is answered with ACK. */
    connection.state = ANCP_STATE_ESTABLISHED;
    connection.extra_adjacency_tx = 0;
    connection.peer_name[0] = 1;
    connection.peer_port = 1;
    connection.peer_instance = 1;
    ancp_put_u16(synack, ANCP_PROTOCOL_ID);
    ancp_put_u16(synack + 2, 40);
    synack[4] = ANCP_VERSION;
    synack[5] = ANCP_MESSAGE_ADJACENCY;
    synack[6] = ANCP_ADJACENCY_TIMER;
    synack[7] = ANCP_CODE_SYNACK;
    synack[8] = 9;
    memcpy(synack + 14, interface.mac, ETH_ADDR_LEN);
    synack[28] = 1;
    synack[31] = 7;
    synack[35] = 2;
    synack[37] = 1;
    ancp_put_u16(synack + 38, 4);
    ancp_put_u16(synack + 40, ANCP_CAPABILITY_DSL_TOPOLOGY);
    bbl_ancp_handle_packet(&connection, synack, sizeof(synack));
    assert_int_equal(sent_rstack, 0);
    assert_int_equal(sent_adjacency, 3);
    assert_int_equal(last_adjacency_code, ANCP_CODE_ACK);
    assert_int_equal(connection.state, ANCP_STATE_ESTABLISHED);
    assert_int_equal(connection.peer_instance, 1);
    bbl_ancp_handle_packet(&connection, synack, sizeof(synack));
    assert_int_equal(sent_adjacency, 3);
    assert_int_equal(sent_rstack, 0);
}

int
main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_adjacency_capabilities),
        cmocka_unit_test(test_ancp_access_types),
        cmocka_unit_test(test_pppoe_port_up_uses_access_circuit_id_and_profile),
        cmocka_unit_test(test_oam_success_response),
        cmocka_unit_test(test_oam_request_accepts_zero_message_type_subfield),
        cmocka_unit_test(test_oam_request_accepts_padded_tlv_lengths),
        cmocka_unit_test(test_oam_failure_preserves_request_tlvs),
        cmocka_unit_test(test_oam_invalid_count_and_missing_circuit_id),
        cmocka_unit_test(test_port_up_trigger_and_desired_state),
        cmocka_unit_test(test_session_start_waits_for_adjacency),
        cmocka_unit_test_setup(test_port_sync_resumes_after_backpressure, setup_context),
        cmocka_unit_test_setup(test_pending_port_override_retry_and_teardown, setup_context),
        cmocka_unit_test_setup(test_idle_queue_isolates_waiting_adjacencies, setup_context),
        cmocka_unit_test_setup(test_duplicate_circuit_ids_warn_across_adjacencies, setup_context),
        cmocka_unit_test_setup(test_teardown_timeout_resets_blocked_peer, setup_context),
        cmocka_unit_test(test_teardown_waits_for_network_tx_queue),
        cmocka_unit_test_setup(test_adjacency_down_sends_rstack, setup_context),
        cmocka_unit_test_setup(test_port_selectors_and_count_validation, setup_context),
        cmocka_unit_test(test_pon_draft_codepoints),
        cmocka_unit_test(test_data_link_encaps_matches_pppoe_octets),
        cmocka_unit_test(test_oam_request_ignores_reserved_bytes),
        cmocka_unit_test(test_oam_failure_status_info),
        cmocka_unit_test_setup(test_oam_nack_responds_only_on_failure, setup_context),
        cmocka_unit_test_setup(test_adjacency_state_table_responses, setup_context),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
