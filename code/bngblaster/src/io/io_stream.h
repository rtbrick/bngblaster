/*
 * BNG Blaster (BBL) - IO Stream
 *
 * Christian Giese, January 2024
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef __BBL_IO_STREAM_H__
#define __BBL_IO_STREAM_H__

void
io_stream_add(io_handle_s *io, bbl_stream_s *stream);

void
io_stream_clear(io_handle_s *io);

void
io_stream_smear(io_handle_s *io);

void
io_stream_smear_all();

void
io_stream_update_pps(io_handle_s *io);

void
io_stream_pause(io_handle_s *io);

void
io_stream_pause_wait(io_handle_s *io);

void
io_stream_resume(io_handle_s *io);

#endif