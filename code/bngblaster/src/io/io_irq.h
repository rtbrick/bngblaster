/*
 * BNG Blaster (BBL) - IO Interrupt Affinity
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef __BBL_IO_IRQ_H__
#define __BBL_IO_IRQ_H__

typedef struct io_irq_info_ {
    unsigned int irq;
    int queue; /* NIC queue from the interrupt name or -1 */
    char name[64];
} io_irq_info_s;

bool
io_irq_cpu_shares(int cpu, const char *leaf, int other);

int
io_irq_queue(const char *name);

bool
io_irq_has_device(bbl_interface_s *interface);

uint16_t
io_irq_discover(bbl_interface_s *interface, io_irq_info_s **irqs);

bool
io_irq_io_queue(io_handle_s *io, int queue);

void
io_irq_auto_affinity(io_thread_s *thread);

void
io_irq_apply();

int
io_irq_pinned_cpu(unsigned int irq);

void
io_irq_cpus(bool *irq_cpus);

void
io_irq_restore();

#endif
