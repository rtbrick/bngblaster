/*
 * BNG Blaster (BBL) - IO
 *
 * Christian Giese, August 2022
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef __BBL_IO_H__
#define __BBL_IO_H__

#include <assert.h>

#include "../bbl.h"
#include "../bbl_pcap.h"
#include "../bbl_stream.h"
#include "../bbl_rx.h"
#include "../bbl_tx.h"
#include "../bbl_txq.h"

#include "io_def.h"
#include "io_stream.h"
#include "io_socket.h"
#include "io_interface.h"
#include "io_thread.h"
#include "io_capture.h"
#include "io_irq.h"
#include "io_diag.h"

#include "io_raw.h"
#include "io_packet_mmap.h"
#include "io_loopback.h"

#ifdef BNGBLASTER_DPDK
#include "io_dpdk.h"
#endif

#ifdef BNGBLASTER_AF_XDP
#include "io_af_xdp.h"
#endif

#endif