/*
 * OpenSSH Multi-threaded AES-CTR Cipher
 *
 * Author: Benjamin Bennett <ben@psc.edu>
 * Author: Mike Tasota <tasota@gmail.com>
 * Author: Chris Rapier <rapier@psc.edu>
 * Copyright (c) 2008-2021 Pittsburgh Supercomputing Center. All rights reserved.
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
#include "includes.h"

#if defined(WITH_OPENSSL) && !defined(WITH_OPENSSL3)
#include <sys/types.h>

#include <stdarg.h>
#include <string.h>

#include <openssl/evp.h>

#include "xmalloc.h"
#include "log.h"
#include <unistd.h>

/* compatibility with old or broken OpenSSL versions */
#include "openbsd-compat/openssl-compat.h"

#ifndef USE_BUILTIN_RIJNDAEL
#include <openssl/aes.h>
#endif

#include <pthread.h>

#ifdef __APPLE__
#include <sys/types.h>
#include <sys/sysctl.h>
#endif

/* note regarding threads and queues */
/* initially this cipher was written in a way that
 * the key stream was generated in a per cipher block
 * loop. For example, if the key stream queue length was
 * 16k and the cipher block size was 16 bytes it would
 * fill the queue 16 bytes at a time. Mitch Dorrell pointed
 * out that we could fill the queue in once call eliminating
 * loop and multiple calls to EVP_EncryptUpdate. Doing so
 * dramatically reduced CPU load in the threads and indicated
 * that we could also eliminate most of the threads and queues
 * as it would take far less time for a queue to enter KQ_FULL
 * state. As such, we've reduced the number of threads and queues from 2 and 8
 * (respectively) to 1 and 2. We've also elimnated the need to determine the
 * physical number of cores on the system. cjr 10/19/2022
 * Update 2026-07-03: the thread and queue counts are now fixed compile-time
 * constants (SSH_CIPHER_THREADS / NUMKQ = threads + 1).  Testing on loopback -
 * the maximum-throughput regime, since a networked path can only be slower -
 * confirmed one producer thread keeps the queues full at any rate ssh reaches,
 * so the runtime override (SSH_CIPHER_THREADS env var) was removed. */

/*-------------------- TUNABLES --------------------*/
/* Fixed keystream producer-thread count and queue count (compile-time
 * constants; the SSH_CIPHER_THREADS env override was removed 2026-07-03 after
 * testing showed one thread keeps the queues full at the maximum achievable
 * throughput).  NUMKQ must stay >= 2 (consumer drains one queue while a
 * producer fills the next). */
#define SSH_CIPHER_THREADS 1
#define NUMKQ              (SSH_CIPHER_THREADS + 1)

/* Length of a keystream queue */
/* one queue holds 512KB (1024 * 32 * 16) of key data
 * being that the queues are destroyed after a rekey
 * and at leats one has to be fully filled prior to
 * enciphering data we don't want this to be too large */
#define KQLEN (1024 * 32)

/* Processor cacheline length */
#define CACHELINE_LEN	64

/* Can the system do unaligned loads natively? */
#if defined(__aarch64__) || \
    defined(__i386__)    || \
    defined(__powerpc__) || \
    defined(__x86_64__)
# define CIPHER_UNALIGNED_OK
#endif
#if defined(__SIZEOF_INT128__)
# define CIPHER_INT128_OK
#endif

/* Pregen thread stack size. glibc's default thread stack is the process
 * stack limit, so without this a large ulimit -s makes every pregen thread
 * reserve that much address space. thread_loop needs little stack now that
 * mynull is not on it. The threads ran on musl's default of about 128KB, so
 * 256KB leaves headroom. */
#define STACK_SIZE (256 * 1024)

/* Size of the mynull zeros. fill_keystream encrypts them this many bytes
 * at a time, so the size sets the binary cost and the number of calls per
 * refill, not the keystream. A queue must be a whole number of pieces. */
#define MYNULL_LEN (16 * 1024)
#if (KQLEN * AES_BLOCK_SIZE) % MYNULL_LEN != 0
#error "a keystream queue must be a whole number of MYNULL_LEN pieces"
#endif
/*-------------------- END TUNABLES --------------------*/

#define HAVE_NONE       0
#define HAVE_KEY        1
#define HAVE_IV         2

const EVP_CIPHER *evp_aes_ctr_mt(void);

/* Keystream Queue state */
enum {
	KQINIT,
	KQEMPTY,
	KQFILLING,
	KQFULL,
	KQDRAINING
};

/* Keystream Queue struct */
struct kq {
	u_char		keys[KQLEN][AES_BLOCK_SIZE]; /* [32768][16B] */
	u_char		ctr[AES_BLOCK_SIZE]; /* 16B */
	u_char          pad0[CACHELINE_LEN];
	pthread_mutex_t	lock;
	pthread_cond_t	cond;
	int             qstate;
	u_char          pad1[CACHELINE_LEN];
};

/* Context struct */
struct ssh_aes_ctr_ctx_mt
{
	long unsigned int struct_id;
	int               keylen;
	int		  state;
	int		  qidx;
	int		  ridx;
	int               id[SSH_CIPHER_THREADS];
	AES_KEY           aes_key;
	const u_char     *orig_key;
	u_char		  aes_counter[AES_BLOCK_SIZE]; /* 16B */
	pthread_t	  tid[SSH_CIPHER_THREADS];
	/* each pregen thread's EVP context, freed after its join */
	EVP_CIPHER_CTX   *thread_evp[SSH_CIPHER_THREADS];
	pthread_rwlock_t  tid_lock;
	struct kq	  q[NUMKQ];
#ifdef __APPLE__
	pthread_rwlock_t  stop_lock;
	int		  exit_flag;
#endif /* __APPLE__ */
};

/* globals */
/* how we increment the id the structs we create */
long unsigned int global_struct_id = 0;

/* Zeros the pregen threads encrypt to get the keystream, since zeros XOR
 * keystream is the keystream. Shared by all threads and only read. const
 * puts them in read-only .rodata, so a stray write faults instead of
 * silently changing every later keystream. */
static const u_char mynull[MYNULL_LEN];

/*
 * Add num to counter 'ctr'
 */
static void
ssh_ctr_add(u_char *ctr, uint32_t num, u_int len)
{
	int i;
	uint16_t n;

	for (n = 0, i = len - 1; i >= 0 && (num || n); i--) {
		n = ctr[i] + (num & 0xff) + n;
		num >>= 8;
		ctr[i] = n & 0xff;
		n >>= 8;
	}
}

/*
 * Threads may be cancelled in a pthread_cond_wait, we must free the mutex
 */
static void
thread_loop_cleanup(void *x)
{
	pthread_mutex_unlock((pthread_mutex_t *)x);
}

#ifdef __APPLE__
/* Check if we should exit, we are doing both cancel and exit condition
 * since on OSX threads seem to occasionally fail to notice when they have
 * been cancelled. We want to have a backup to make sure that we won't hang
 * when the main process join()-s the cancelled thread.
 */
static void
thread_loop_check_exit(struct ssh_aes_ctr_ctx_mt *c)
{
	int exit_flag;

	pthread_rwlock_rdlock(&c->stop_lock);
	exit_flag = c->exit_flag;
	pthread_rwlock_unlock(&c->stop_lock);

	if (exit_flag)
		pthread_exit(NULL);
}
#else
# define thread_loop_check_exit(s)
#endif /* __APPLE__ */

/*
 * Helper function to terminate the helper threads
 */
static void
stop_and_join_pregen_threads(struct ssh_aes_ctr_ctx_mt *c)
{
	int i;

#ifdef __APPLE__
	/* notify threads that they should exit */
	pthread_rwlock_wrlock(&c->stop_lock);
	c->exit_flag = TRUE;
	pthread_rwlock_unlock(&c->stop_lock);
#endif /* __APPLE__ */

	/* Cancel pregen threads */
	for (i = 0; i < SSH_CIPHER_THREADS; i++) {
		debug_f ("Canceled %lu (%lu,%d)", c->tid[i], c->struct_id, c->id[i]);
		pthread_cancel(c->tid[i]);
	}
        for (i = 0; i < NUMKQ; i++) {
		pthread_mutex_lock(&c->q[i].lock);
		pthread_cond_broadcast(&c->q[i].cond);
		pthread_mutex_unlock(&c->q[i].lock);
        }
	for (i = 0; i < SSH_CIPHER_THREADS; i++) {
		if (pthread_kill(c->tid[i], 0) != 0)
			debug3_f("AES-CTR MT pthread_join failure: Invalid thread id %lu",
			    c->tid[i]);
		else {
			debug_f ("Joining %lu (%lu, %d)", c->tid[i], c->struct_id, c->id[i]);
			pthread_join(c->tid[i], NULL);
			pthread_mutex_destroy(&c->q[i].lock);
			pthread_cond_destroy(&c->q[i].cond);
			/* the thread cannot free its own EVP context, since it may be
			 * cancelled, so it is freed here once the thread is gone */
			EVP_CIPHER_CTX_free(c->thread_evp[i]);
			c->thread_evp[i] = NULL;
		}
        }
	pthread_rwlock_destroy(&c->tid_lock);
}

/* Fill one keystream queue by encrypting the mynull zeros MYNULL_LEN bytes
 * at a time. CTR mode carries the counter from one call to the next, so
 * the result is the same as one call over the whole queue. */
static void
fill_keystream(EVP_CIPHER_CTX *evp_ctx, u_char *out)
{
	int done, outlen;

	for (done = 0; done < KQLEN * AES_BLOCK_SIZE; done += MYNULL_LEN) {
		if (!EVP_EncryptUpdate(evp_ctx, out + done, &outlen, mynull,
		    MYNULL_LEN))
			fatal_f("EVP_EncryptUpdate failed");
	}
}

/*
 * The life of a pregen thread:
 *    Find empty keystream queues and fill them using their counter.
 *    When done, update counter for the next fill.
 */
/* previously this used the low level interface which is, sadly,
 * slower than the EVP interface by a long shot. The original ctx (from the
 * body of the code) isn't passed in here but we have the key and the counter
 * which means we should be able to create the exact same ctx and use that to
 * fill the keystream queues. I'm concerned about additional overhead but the
 * additional speed from AESNI should make up for it.  */
/* The above comment was made when I thought I needed to do a new EVP init for
 * each counter increment. Turns out not to be the case -cjr 10/15/21*/

static void *
thread_loop(void *x)
{
	EVP_CIPHER_CTX * volatile aesni_ctx;
	struct ssh_aes_ctr_ctx_mt *c = x;
	struct kq *q;
	int qidx;
	pthread_t first_tid;
	int slot;

	/* get the thread id to see if this is the first one, and find this
	 * thread's slot in tid[] */
	pthread_rwlock_rdlock(&c->tid_lock);
	first_tid = c->tid[0];
	for (slot = 0; slot < SSH_CIPHER_THREADS; slot++)
		if (pthread_equal(pthread_self(), c->tid[slot]))
			break;
	pthread_rwlock_unlock(&c->tid_lock);
	if (slot == SSH_CIPHER_THREADS)
		fatal_f("pregen thread not found in its context");

	/* create the context for this thread. Keep the pointer in the
	 * context struct so stop_and_join_pregen_threads can free it. */
	aesni_ctx = EVP_CIPHER_CTX_new();
	if (aesni_ctx == NULL)
		fatal_f("EVP_CIPHER_CTX_new failed");
	c->thread_evp[slot] = aesni_ctx;

	/* initialize the cipher ctx with the key provided
	 * determine which cipher to use based on the key size */
	const EVP_CIPHER *type;
	if (c->keylen == 256)
		type = EVP_aes_256_ctr();
	else if (c->keylen == 128)
		type = EVP_aes_128_ctr();
	else if (c->keylen == 192)
		type = EVP_aes_192_ctr();
	else
		fatal_f("Invalid key length of %d in AES CTR MT. Exiting", c->keylen);
	if (!EVP_EncryptInit_ex(aesni_ctx, type, NULL, c->orig_key, NULL))
		fatal_f("EVP_EncryptInit_ex (key) failed");

	/*
	 * Handle the special case of startup, one thread must fill
	 * the first KQ then mark it as draining. Lock held throughout.
	 */

	if (pthread_equal(pthread_self(), first_tid)) {
		/* get the first element of the keyque struct */
		q = &c->q[0];
		pthread_mutex_lock(&q->lock);
		/* if we are in the INIT state then fill the queue */
		if (q->qstate == KQINIT) {
			/* set the initial counter */
			if (!EVP_EncryptInit_ex(aesni_ctx, NULL, NULL, NULL, q->ctr))
				fatal_f("EVP_EncryptInit_ex (ctr) failed");

			/* encipher a queue's worth of zeros (mynull, in
			 * pieces) with the key. This returns the keystream
			 * because xoring the keystream against null returns
			 * the keystream. Store that in the appropriate queue */
			fill_keystream(aesni_ctx, q->keys[0]);

			/* add the number of blocks creates to the aes counter */
			ssh_ctr_add(q->ctr, KQLEN * NUMKQ, AES_BLOCK_SIZE);
			q->qstate = KQDRAINING;
			pthread_cond_broadcast(&q->cond);
		}
		pthread_mutex_unlock(&q->lock);
	}

	/*
	 * Normal case is to find empty queues and fill them, skipping over
	 * queues already filled by other threads and stopping to wait for
	 * a draining queue to become empty.
	 *
	 * Multiple threads may be waiting on a draining queue and awoken
	 * when empty.  The first thread to wake will mark it as filling,
	 * others will move on to fill, skip, or wait on the next queue.
	 */
	for (qidx = 1;; qidx = (qidx + 1) % NUMKQ) {
		/* Check if I was cancelled, also checked in cond_wait */
		pthread_testcancel();

		/* Check if we should exit as well */
		thread_loop_check_exit(c);

		/* Lock queue and block if its draining */
		q = &c->q[qidx];
		pthread_mutex_lock(&q->lock);
		pthread_cleanup_push(thread_loop_cleanup, &q->lock);
		while (q->qstate == KQDRAINING || q->qstate == KQINIT) {
			thread_loop_check_exit(c);
			pthread_cond_wait(&q->cond, &q->lock);
		}
		pthread_cleanup_pop(0);

		/* If filling or full, somebody else got it, skip */
		if (q->qstate != KQEMPTY) {
			pthread_mutex_unlock(&q->lock);
			continue;
		}

		/*
		 * Empty, let's fill it.
		 * Queue lock is relinquished while we do this so others
		 * can see that it's being filled.
		 */
		q->qstate = KQFILLING;
		pthread_cond_broadcast(&q->cond);
		pthread_mutex_unlock(&q->lock);

		/* set the initial counter */
		if (!EVP_EncryptInit_ex(aesni_ctx, NULL, NULL, NULL, q->ctr))
			fatal_f("EVP_EncryptInit_ex (ctr) failed");

		/* see corresponding block above for useful comments */
		fill_keystream(aesni_ctx, q->keys[0]);

		/* Re-lock, mark full and signal consumer */
		pthread_mutex_lock(&q->lock);
		ssh_ctr_add(q->ctr, KQLEN * NUMKQ, AES_BLOCK_SIZE);
		q->qstate = KQFULL;
		pthread_cond_broadcast(&q->cond);
		pthread_mutex_unlock(&q->lock);
	}

	return NULL;
}

/* this is where the data is actually enciphered and deciphered */
/* this may also benefit from upgrading to the EVP API */
static int
ssh_aes_ctr(EVP_CIPHER_CTX *ctx, u_char *dest, const u_char *src,
    size_t len)
{
	typedef union {
#ifdef CIPHER_INT128_OK
		__uint128_t *u128;
#endif
		uint64_t *u64;
		uint32_t *u32;
		uint8_t *u8;
		const uint8_t *cu8;
		uintptr_t u;
	} ptrs_t;
	ptrs_t destp, srcp, bufp;
	uintptr_t align;
	struct ssh_aes_ctr_ctx_mt *c;
	struct kq *q, *oldq;
	int ridx;
	u_char *buf;

	if (len == 0)
		return 1;
	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) == NULL)
		return 0;

	q = &c->q[c->qidx];
	ridx = c->ridx;

	/* src already padded to block multiple */
	srcp.cu8 = src;
	destp.u8 = dest;
	do { /* do until len is 0 */
		buf = q->keys[ridx];
		bufp.u8 = buf;

		/* figure out the alignment on the fly */
#ifdef CIPHER_UNALIGNED_OK
		align = 0;
#else
		align = destp.u | srcp.u | bufp.u;
#endif

		/* XOR src against keystream (buf). Use memcpy to
		 * avoid strict aliasing UB when type-punning through
		 * wider integer types. The compiler optimizes these
		 * fixed-size memcpys into register loads. */
#ifdef CIPHER_INT128_OK
		if ((align & 0xf) == 0) {
			__uint128_t s128, k128, d128;
			memcpy(&s128, srcp.u8, sizeof(s128));
			memcpy(&k128, bufp.u8, sizeof(k128));
			d128 = s128 ^ k128;
			memcpy(destp.u8, &d128, sizeof(d128));
		} else
#endif
		if ((align & 0x7) == 0) {
			uint64_t src_a, key_a, dst_a;
			memcpy(&src_a, srcp.u8, sizeof(uint64_t));
			memcpy(&key_a, bufp.u8, sizeof(uint64_t));
			dst_a = src_a ^ key_a;
			memcpy(destp.u8, &dst_a, sizeof(uint64_t));
			memcpy(&src_a, srcp.u8 + 8, sizeof(uint64_t));
			memcpy(&key_a, bufp.u8 + 8, sizeof(uint64_t));
			dst_a = src_a ^ key_a;
			memcpy(destp.u8 + 8, &dst_a, sizeof(uint64_t));
		} else
		if ((align & 0x3) == 0) {
			destp.u32[0] = srcp.u32[0] ^ bufp.u32[0];
			destp.u32[1] = srcp.u32[1] ^ bufp.u32[1];
			destp.u32[2] = srcp.u32[2] ^ bufp.u32[2];
			destp.u32[3] = srcp.u32[3] ^ bufp.u32[3];
		} else {
			/*1 byte at a time*/
			size_t i;
			for (i = 0; i < AES_BLOCK_SIZE; ++i)
				dest[i] = src[i] ^ buf[i];
		}

		/* inc/decrement the pointers by the block size (16)*/
		destp.u += AES_BLOCK_SIZE;
		srcp.u += AES_BLOCK_SIZE;

		/* Increment read index, switch queues on rollover */
		if ((ridx = (ridx + 1) % KQLEN) == 0) {
			oldq = q;

			/* Mark next queue draining, may need to wait */
			c->qidx = (c->qidx + 1) % NUMKQ;
			q = &c->q[c->qidx];
			pthread_mutex_lock(&q->lock);
			while (q->qstate != KQFULL) {
				pthread_cond_wait(&q->cond, &q->lock);
			}
			q->qstate = KQDRAINING;
			pthread_cond_broadcast(&q->cond);
			pthread_mutex_unlock(&q->lock);

			/* Mark consumed queue empty and signal producers */
			pthread_mutex_lock(&oldq->lock);
			oldq->qstate = KQEMPTY;
			pthread_cond_broadcast(&oldq->cond);
			pthread_mutex_unlock(&oldq->lock);
		}
	} while (len -= AES_BLOCK_SIZE);
	c->ridx = ridx;
	return 1;
}

static int
ssh_aes_ctr_init(EVP_CIPHER_CTX *ctx, const u_char *key, const u_char *iv,
    int enc)
{
	struct ssh_aes_ctr_ctx_mt *c;
	int i;

	/* set up the initial state of c (our cipher stream struct) */
 	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) == NULL) {
		c = xmalloc(sizeof(*c));
		pthread_rwlock_init(&c->tid_lock, NULL);
#ifdef __APPLE__
		pthread_rwlock_init(&c->stop_lock, NULL);
		c->exit_flag = FALSE;
#endif /* __APPLE__ */

		c->state = HAVE_NONE;

		/* initialize the mutexs and conditions for each lock in our struct */
		for (i = 0; i < NUMKQ; i++) {
			pthread_mutex_init(&c->q[i].lock, NULL);
			pthread_cond_init(&c->q[i].cond, NULL);
		}

		/* attach our struct to the context */
		EVP_CIPHER_CTX_set_app_data(ctx, c);
	}

	/* we are initializing but the current structure already
	   has an IV and key so we want to kill the existing key data
	   and start over. This is important when we need to rekey the data stream */
	if (c->state == (HAVE_KEY | HAVE_IV)) {
		/* tell the pregen threads to exit */
		stop_and_join_pregen_threads(c);

#ifdef __APPLE__
		/* reset the exit flag */
		c->exit_flag = FALSE;
#endif /* __APPLE__ */

		/* Start over getting key & iv */
		c->state = HAVE_NONE;
	}

	/* set the initial key for this key stream queue */
	if (key != NULL) {
		AES_set_encrypt_key(key, EVP_CIPHER_CTX_key_length(ctx) * 8,
		   &c->aes_key);
		c->orig_key = key;
		c->keylen = EVP_CIPHER_CTX_key_length(ctx) * 8;
		c->state |= HAVE_KEY;
	}

	/* set the IV */
	if (iv != NULL) {
		/* init the counter this is just a 16byte uchar */
		memcpy(c->aes_counter, iv, AES_BLOCK_SIZE);
		c->state |= HAVE_IV;
	}

	if (c->state == (HAVE_KEY | HAVE_IV)) {
		/* Clear queues */
		/* set the first key in the key queue to the current counter */
		memcpy(c->q[0].ctr, c->aes_counter, AES_BLOCK_SIZE);
		/* indicate that it needs to be initialized */
		c->q[0].qstate = KQINIT;
		/* for each of the remaining queues set the first counter to the
		 * counter and then add the size of the queue to the counter */
		for (i = 1; i < NUMKQ; i++) {
			memcpy(c->q[i].ctr, c->aes_counter, AES_BLOCK_SIZE);
			ssh_ctr_add(c->q[i].ctr, i * KQLEN, AES_BLOCK_SIZE);
			c->q[i].qstate = KQEMPTY;
		}
		c->qidx = 0;
		c->ridx = 0;
		c->struct_id = global_struct_id++;


		/* Start threads */
		pthread_attr_t attr;
		pthread_attr_init(&attr);
		pthread_attr_setstacksize(&attr, STACK_SIZE);
		for (i = 0; i < SSH_CIPHER_THREADS; i++) {
			pthread_rwlock_wrlock(&c->tid_lock);
			if (pthread_create(&c->tid[i], &attr, thread_loop, c) != 0)
				fatal_f ("AES-CTR MT Could not create thread");
                                /*should die here */
			else {
				c->id[i] = i;
				debug_f ("AES-CTR MT spawned a thread with id %lu (%lu, %d)",
				       c->tid[i], c->struct_id, c->id[i]);
			}
			pthread_rwlock_unlock(&c->tid_lock);
		}
		pthread_attr_destroy(&attr);
		pthread_mutex_lock(&c->q[0].lock);
		/* wait for all of the threads to be initialized */
		while (c->q[0].qstate == KQINIT)
			pthread_cond_wait(&c->q[0].cond, &c->q[0].lock);
		pthread_mutex_unlock(&c->q[0].lock);
	}
	return 1;
}

static int
ssh_aes_ctr_cleanup(EVP_CIPHER_CTX *ctx)
{
	struct ssh_aes_ctr_ctx_mt *c;

	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) != NULL) {
		stop_and_join_pregen_threads(c);

		memset(c, 0, sizeof(*c));
		free(c);
		EVP_CIPHER_CTX_set_app_data(ctx, NULL);
	}
	return 1;
}

/* <friedl> */
const EVP_CIPHER *
evp_aes_ctr_mt(void)
{
	static EVP_CIPHER *aes_ctr;
	if (aes_ctr != NULL)
		return aes_ctr;
	aes_ctr = EVP_CIPHER_meth_new(NID_undef, 16/*block*/, 16/*key*/);
	EVP_CIPHER_meth_set_iv_length(aes_ctr, AES_BLOCK_SIZE);
	EVP_CIPHER_meth_set_init(aes_ctr, ssh_aes_ctr_init);
	EVP_CIPHER_meth_set_cleanup(aes_ctr, ssh_aes_ctr_cleanup);
	EVP_CIPHER_meth_set_do_cipher(aes_ctr, ssh_aes_ctr);
#  ifndef SSH_OLD_EVP
	EVP_CIPHER_meth_set_flags(aes_ctr, EVP_CIPH_CBC_MODE
				      | EVP_CIPH_VARIABLE_LENGTH
				      | EVP_CIPH_ALWAYS_CALL_INIT
				      | EVP_CIPH_CUSTOM_IV);
#  endif /*SSH_OLD_EVP*/
	return aes_ctr;
}
#endif /* OSSL Check */
