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

/* linux, freebsd, and netbsd have tcp_info structs.
 * I don't know about other systems so we disable this
 * functionality for them */
#if defined __linux__ || defined __FreeBSD__ || defined __NetBSD__
#define TCP_INFO 1
#if defined __linux__
#include <linux/tcp.h>
#else
#include <netinet/tcp.h>
#endif
#else
/* make a null struct for tcp_info on systems that don't support it*/
typedef struct tcp_info {
	void     *dummy;
} tcp_info;
#endif

/* size of the output buffer metrics_read_binn_object fills */
#define METRICS_STRING_LEN	2048

void metrics_write_binn_object(struct tcp_info *, socklen_t, struct binn_struct *);
void metrics_read_binn_object(void *, char *);
void metrics_print_header(FILE *, char *, void *);


#endif /* define metrics_h */
