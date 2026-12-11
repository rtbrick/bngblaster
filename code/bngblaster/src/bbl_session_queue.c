/*
 * BNG Blaster (BBL) - Session idle queue
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "bbl.h"

void
bbl_session_idle_queue_add(bbl_session_s *session)
{
    if(session->session_state == BBL_IDLE &&
       !CIRCLEQ_PREV(session, session_idle_qnode) &&
       bbl_ancp_session_ready(session)) {
        CIRCLEQ_INSERT_TAIL(&g_ctx->sessions_idle_qhead, session, session_idle_qnode);
    }
}

void
bbl_session_idle_queue_remove(bbl_session_s *session)
{
    if(CIRCLEQ_PREV(session, session_idle_qnode)) {
        CIRCLEQ_REMOVE(&g_ctx->sessions_idle_qhead, session, session_idle_qnode);
        CIRCLEQ_NEXT(session, session_idle_qnode) = NULL;
        CIRCLEQ_PREV(session, session_idle_qnode) = NULL;
    }
}
