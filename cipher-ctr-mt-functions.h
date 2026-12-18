/*
 * OpenSSH Multi-threaded AES-CTR Cipher, as an OpenSSL 3 provider and as
 * an OpenSSL 1.1 EVP cipher
 *
 * Author: Benjamin Bennett <ben@psc.edu>
 * Author: Mike Tasota <tasota@gmail.com>
 * Author: Chris Rapier <rapier@psc.edu>
 * Copyright (c) 2008-2022 Pittsburgh Supercomputing Center. All rights reserved.
 *
 * Based on original OpenSSH AES-CTR cipher. Small portions remain unchanged,
 * Copyright (c) 2003 Markus Friedl <markus@openbsd.org>
 *
 * Markus Friedl's portions are distributed under the following notice:
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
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

#ifndef CTR_MT_FUNCS
#define CTR_MT_FUNCS

/* includes */
#include "includes.h" /* needed to get version number */
#include <sys/types.h>
#include <pthread.h>
#include "cipher-aesctr.h"

#ifdef WITH_OPENSSL

/*-------------------- TUNABLES --------------------*/
/* Fixed keystream producer-thread count and queue count. Testing on loopback
 * (the maximum-throughput regime, since a networked path can only be slower)
 * showed one producer thread already keeps the queues full at any rate ssh
 * can reach, so this is a compile-time constant, not a runtime knob. NUMKQ
 * must stay >= 2: the consumer drains one queue while a producer fills the
 * next (numkq = threads + 1). The queue hand-off in thread_loop and
 * aes_mt_crypt assumes one producer thread. More than one would need a
 * new queue model. */
#define SSH_CIPHER_THREADS 1
#define NUMKQ              (SSH_CIPHER_THREADS + 1)

/* one queue holds 8192 * 4 * 16B (512KB) of key data
 * being that the queues are destroyed after a rekey
 * and at least one has to be fully filled prior to
 * enciphering data we don't want this to be too large */
#define KQLEN (8192 * 4)

/* Processor cacheline length */
#define CACHELINE_LEN	64

/* context states */
#define HAVE_NONE       0
#define HAVE_KEY        1
#define HAVE_IV         2

/* Keystream Queue state */
enum {
	KQINIT,
	KQEMPTY,
	KQFILLING,
	KQFULL,
	KQDRAINING
};

/* structs */

#ifdef WITH_OPENSSL3
/* provider struct */
struct provider_ctx_st {
	const OSSL_CORE_HANDLE	       *core_handle;
	struct proverr_functions_st    *proverr_handle;
};
#endif /* WITH_OPENSSL3 */

/* Keystream Queue struct */
struct kq {
	u_char		keys[KQLEN][AES_BLOCK_SIZE];	/* [32768][16B] */
	u_char		ctr[AES_BLOCK_SIZE];	/* 16B */
	u_char		pad0[CACHELINE_LEN];
	pthread_mutex_t	lock;
	pthread_cond_t	cond;
	int		qstate;
	u_char		pad1[CACHELINE_LEN];
};

/* AES MT context struct */
struct aes_mt_ctx_st {
	struct provider_ctx_st *provctx;	/* OpenSSL 3 provider only */
	long unsigned int	struct_id;
	int			keylen;	/* bits */
	int			state;
	int			qidx;
	int			ridx;
	u_char			key[256 / 8];	/* the largest AES key */
	u_char			aes_counter[AES_BLOCK_SIZE];	/* 16B */
	pthread_t		tid[SSH_CIPHER_THREADS];
	/* each pregen thread's EVP context, freed after its join */
	EVP_CIPHER_CTX	       *thread_evp[SSH_CIPHER_THREADS];
	pthread_rwlock_t	tid_lock;
	struct kq		q[NUMKQ];
	pthread_rwlock_t	stop_lock;
	int			exit_flag;
	/* the process that started the pregen threads */
	pid_t			mainpid;
};

#ifdef WITH_OPENSSL3
/* the OpenSSL 3 provider front end, for cipher-ctr-mt-provider.c */
int aes_mt_do_cipher(void *, u_char *, size_t *, size_t, const u_char *,
    size_t);
int aes_mt_start_threads(void *, const u_char *, size_t, const u_char *,
    size_t, const OSSL_PARAM *);
void aes_mt_freectx(void *);
void *aes_mt_newctx_256(void *);
void *aes_mt_newctx_192(void *);
void *aes_mt_newctx_128(void *);
#else
/* the OpenSSL 1.1 front end, for cipher.c */
const EVP_CIPHER *evp_aes_ctr_mt(void);
#endif /* WITH_OPENSSL3 */

#endif /* WITH_OPENSSL */
#endif /* CTR_MT_FUNCS */
