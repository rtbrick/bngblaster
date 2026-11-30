/*
 * BNG Blaster (BBL) - IO Bucket
 *
 * Christian Giese, January 2024
 *
 * Copyright (C) 2020-2026, RtBrick, Inc.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "io.h"

static io_bucket_s *
bucket_new(io_handle_s *io, double pps) 
{
    io_bucket_s *iter_bucket;
    io_bucket_s *io_bucket = calloc(1, sizeof(io_bucket_s));
    io_bucket->pps = pps;
    /* Limit the interval to about 31 years, as converting
     * larger values to integer is undefined behaviour. */
    io_bucket->nsec = SEC / pps > 1e18 ? 1e18 : SEC / pps;

    iter_bucket = io->bucket_head;
    if(iter_bucket && iter_bucket->pps > pps) {
        while(iter_bucket) {
            if(iter_bucket->next && iter_bucket->pps > pps) {
                iter_bucket = iter_bucket->next;
            } else {
                io_bucket->next = iter_bucket->next;
                iter_bucket->next = io_bucket;
                break;
            }
        }
    } else {
        io_bucket->next = io->bucket_head;
        io->bucket_head = io_bucket;
        io->bucket_cur = io_bucket;
    }
    return io_bucket;
}

static void
bucket_stream_add(io_bucket_s *io_bucket, bbl_stream_s *stream)
{
    stream->io_next = io_bucket->stream_head;
    io_bucket->stream_head = stream;
    io_bucket->stream_count++;
}

static void
bucket_shuffle(io_bucket_s *io_bucket)
{
    bbl_stream_s *stream;
    bbl_stream_s *next;

    if(!io_bucket) return;

    if(io_bucket->stream_count) {
        stream = io_bucket->stream_head;
        while(stream) {
            next = stream->io_next;
            if(next && next->flow_id%3==0) {
                stream->io_next = next->io_next;
                stream = next->io_next;
                next->io_next = io_bucket->stream_head;
                io_bucket->stream_head = next;
            } else {
                stream = next;
            }
        }
    }
    io_bucket->stream_cur = NULL;
}

static void
bucket_smear(io_bucket_s *io_bucket)
{
    uint64_t nsec = 0;
    uint64_t step_nsec;
    bbl_stream_s *stream;
    bbl_stream_s *trail;
    uint32_t i = 0;

    if(io_bucket && io_bucket->stream_count) {
        step_nsec = io_bucket->nsec / io_bucket->stream_count;
        io_bucket->base = 0;
        io_bucket->stream_cur = NULL;
        io_bucket->stream_prefetch = NULL;
        stream = io_bucket->stream_head;
        trail = stream;
        while(stream) {
            nsec += step_nsec;
            stream->expired = nsec;
            /* Set prefetch skip pointers (see bbl_stream_io_prefetch_next). */
            if(i < STREAM_TX_PREFETCH_DISTANCE) {
                i++;
            } else {
                trail->io_skip = stream;
                trail = trail->io_next;
            }
            stream = stream->io_next;
        }
        while(trail) {
            trail->io_skip = NULL;
            trail = trail->io_next;
        }
    }
}

void
io_stream_add(io_handle_s *io, bbl_stream_s *stream)
{
    io_bucket_s *io_bucket = io->bucket_head;

    stream->io = io;
    io->stream_pps += stream->pps;
    io->stream_count++;
    while(io_bucket) {
        if(io_bucket->pps == stream->pps) {
            bucket_stream_add(io_bucket, stream);
            return;
        }
        io_bucket = io_bucket->next;
    }

    io_bucket = bucket_new(io, stream->pps);
    bucket_stream_add(io_bucket, stream);
}

void
io_stream_clear(io_handle_s *io)
{
    io_bucket_s *io_bucket = io->bucket_head;
    io->stream_pps = 0;
    io->stream_count = 0;
    while(io_bucket) {
        io_bucket->stream_count = 0;
        io_bucket->stream_head = NULL;
        io_bucket->stream_cur = NULL;
        io_bucket = io_bucket->next;
    }
}

void
io_stream_smear(io_handle_s *io)
{
    io_bucket_s *io_bucket = io->bucket_head;
    while(io_bucket) {
        bucket_shuffle(io_bucket);
        bucket_smear(io_bucket);
        io_bucket = io_bucket->next;
    }
}

void
io_stream_smear_all()
{
    bbl_interface_s *interface;
    io_handle_s *io;
    CIRCLEQ_FOREACH(interface, &g_ctx->interface_qhead, interface_qnode) {
        io = interface->io.tx;
        while(io) {
            io_stream_smear(io);
            io = io->next;
        }
    }
}

/* The IO thread is running and must be paused
 * before the main thread changes its streams. */
static bool
io_stream_thread_running(io_handle_s *io)
{
    io_thread_s *thread = io->thread;
    return thread && thread->started && thread->active && !thread->stopped;
}

/**
 * io_stream_pause
 *
 * @brief Request the thread owning the IO handle to pause, which
 * allows the main thread to change the streams of this IO handle
 * (e.g. LAG member selection) until io_stream_resume. The request
 * is handled with the update_streams check of the IO loop, so that
 * there is no extra cost per loop. IO handles of the main thread or
 * threads not running are not paused. Pause all IO handles first and
 * wait for them with io_stream_pause_wait, so that they pause in
 * parallel.
 *
 * @param io IO handle
 */
void
io_stream_pause(io_handle_s *io)
{
    if(!io_stream_thread_running(io)) {
        return;
    }
    /* Wait until the thread has left the previous pause. */
    while(__atomic_load_n(&io->paused, __ATOMIC_ACQUIRE) && io_stream_thread_running(io)) {
        sched_yield();
    }
    __atomic_store_n(&io->pause, true, __ATOMIC_RELEASE);
    __atomic_store_n(&io->update_streams, true, __ATOMIC_RELEASE);
}

void
io_stream_pause_wait(io_handle_s *io)
{
    if(!__atomic_load_n(&io->pause, __ATOMIC_RELAXED)) {
        return;
    }
    while(!__atomic_load_n(&io->paused, __ATOMIC_ACQUIRE) && io_stream_thread_running(io)) {
        sched_yield();
    }
}

void
io_stream_resume(io_handle_s *io)
{
    if(__atomic_load_n(&io->pause, __ATOMIC_RELAXED)) {
        __atomic_store_n(&io->pause, false, __ATOMIC_RELEASE);
    }
}

void
io_stream_update_pps(io_handle_s *io)
{
    io_bucket_s *io_bucket;
    bbl_stream_s *stream;
    bbl_stream_s *stream_next;
    bbl_stream_s *stream_prev;
    bbl_stream_s *update_head = NULL;
    io_bucket_s *bucket_prev;
    io_bucket_s *bucket_next;

    /* Clear the request before the walk, so that a request for a
     * stream already passed is handled with the next call. The
     * exchange synchronizes with the request, so that a pause
     * requested before is seen below. */
    (void)__atomic_exchange_n(&io->update_streams, false, __ATOMIC_ACQ_REL);

    if(unlikely(__atomic_load_n(&io->pause, __ATOMIC_ACQUIRE))) {
        /* The main thread changes the streams of this IO
         * handle until the pause is released. */
        __atomic_store_n(&io->paused, true, __ATOMIC_RELEASE);
        while(__atomic_load_n(&io->pause, __ATOMIC_ACQUIRE)) {
            sched_yield();
        }
        __atomic_store_n(&io->paused, false, __ATOMIC_RELEASE);
    }

    io_bucket = io->bucket_head;

    /* Unlink all updated streams first and add them back after
     * the walk, as adding a stream to the bucket being walked
     * (same pps) would corrupt the list. */
    while(io_bucket) {
        stream_next = io_bucket->stream_head;
        stream_prev = NULL;
        while(stream_next) {
            stream = stream_next;
            stream_next = stream->io_next;
            if(__atomic_load_n(&stream->update_pps, __ATOMIC_ACQUIRE)) {
                /* Clear before reading the new pps, a newer
                 * request sets the flag again. */
                __atomic_store_n(&stream->update_pps, false, __ATOMIC_RELAXED);
                /* Remove stream from bucket. */
                if(stream_prev) {
                    stream_prev->io_next = stream_next;
                } else {
                    io_bucket->stream_head = stream_next;
                }
                io_bucket->stream_count--;
                io_bucket->stream_cur = io_bucket->stream_head;
                io->stream_count--;
                /* The stream has the new pps already. */
                io->stream_pps -= io_bucket->pps;
                if(io == stream->io) {
                    LOG(DEBUG, "Update stream %s flow-id %u pps from %0.2lf to %0.2lf\n", 
                        stream->config->name, stream->flow_id,
                        io_bucket->pps, stream->pps);
                } else {
                    LOG(DEBUG, "Update stream %s flow-id %u IO interface from %s to %s\n", 
                        stream->config->name, stream->flow_id,
                        io->interface->name, stream->io->interface->name);
                }
                stream->io_next = update_head;
                update_head = stream;
            } else {
                stream_prev = stream;
            }
        }
        io_bucket = io_bucket->next;
    }

    /* Add streams to new bucket. */
    while(update_head) {
        stream = update_head;
        update_head = stream->io_next;
        stream->io_next = NULL;
        if(io == stream->io) {
            io_stream_add(io, stream);
        } else {
            stream->io->update_streams = true;
            io_stream_add(stream->io, stream);
        }
        if(stream->pps < 1.0) {
            if(stream->rate_packets_rx) stream->rate_packets_rx->avg = 0;
            if(stream->rate_packets_tx) stream->rate_packets_tx->avg = 0;
        }
    }

    /* Remove empty buckets (owning thread), keeping bucket_cur valid. */
    bucket_prev = NULL;
    io_bucket = io->bucket_head;
    while(io_bucket) {
        bucket_next = io_bucket->next;
        if(io_bucket->stream_count == 0 && !io_bucket->stream_head) {
            if(bucket_prev) {
                bucket_prev->next = bucket_next;
            } else {
                io->bucket_head = bucket_next;
            }
            if(io->bucket_cur == io_bucket) {
                io->bucket_cur = io->bucket_head;
            }
            free(io_bucket);
        } else {
            bucket_prev = io_bucket;
        }
        io_bucket = bucket_next;
    }
    io_stream_smear(io);
}
