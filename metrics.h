/*
 * Copyright (c) 2026 The Board of Trustees of Carnegie Mellon University.
 *
 *  Author: Chris Rapier <rapier@psc.edu>
 *
 * This library or code is free software; you can redistribute it and/or
 * modify it under the terms of the BSD 2 Clause License.
 *
 * This code is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the BSD 2-Clause License
 * for more details.
 *
 * You should have received a copy of the BSD 2-Clause License along with this
 * code, if not, see https://opensource.org/license/bsd-2-clause.
 *
 */

#ifndef METRICS_H
#define METRICS_H

#include "binn.h"

/* Linux, FreeBSD, NetBSD and OpenBSD have tcp_info structs, OpenBSD only
 * in releases where configure finds one. Other systems get a null struct
 * and no polling. */
#if defined __linux__ || defined __FreeBSD__ || defined __NetBSD__ || \
    (defined __OpenBSD__ && defined HAVE_STRUCT_TCP_INFO_TCPI_SND_CWND)
/* HPN: the feature test. TCP_INFO stays the socket option number, from
 * the system header below. */
#define HPN_HAVE_TCP_INFO 1
#if defined __linux__
#include <linux/tcp.h>
#else
#include <netinet/tcp.h>
#endif
#else
/* make a null struct for tcp_info on systems that don't support it */
typedef struct tcp_info {
	void     *dummy;
} tcp_info;
#endif

/* size of the output buffer metrics_read_binn_object fills */
#define METRICS_STRING_LEN	2048

void metrics_write_binn_object(struct tcp_info *, socklen_t,
    struct binn_struct *);
void metrics_read_binn_object(void *, char *);
void metrics_print_header(FILE *, char *, void *);

#endif /* METRICS_H */
