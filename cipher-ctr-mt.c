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

#include <string.h>

#include <openssl/evp.h>

#include "xmalloc.h"
#include "log.h"
#include "misc.h"

/* compatibility with old or broken OpenSSL versions */
#include "openbsd-compat/openssl-compat.h"

#ifndef USE_BUILTIN_RIJNDAEL
#include <openssl/aes.h>
#endif

#include <pthread.h>

/* note regarding threads and queues */
/* initially this cipher was written in a way that
 * the key stream was generated in a per cipher block
 * loop. For example, if the key stream queue length was
 * 16k and the cipher block size was 16 bytes it would
 * fill the queue 16 bytes at a time. Mitch Dorrell pointed
 * out that we could fill the queue in one call, eliminating the
 * loop and multiple calls to EVP_EncryptUpdate. Doing so
 * dramatically reduced CPU load in the threads and indicated
 * that we could also eliminate most of the threads and queues
 * as it would take far less time for a queue to enter KQFULL
 * state. As such, we've reduced the number of threads and queues from 2 and 8
 * (respectively) to 1 and 2. We've also eliminated the need to determine the
 * physical number of cores on the system. cjr 10/19/2022 */

/*-------------------- TUNABLES --------------------*/
/* Fixed keystream producer-thread count and queue count. Testing on loopback
 * (the maximum-throughput regime, since a networked path can only be slower)
 * showed one producer thread already keeps the queues full at any rate ssh
 * can reach, so this is a compile-time constant, not a runtime knob. NUMKQ
 * must stay >= 2: the consumer drains one queue while a producer fills the
 * next (numkq = threads + 1). The queue hand-off in thread_loop and
 * ssh_aes_ctr assumes one producer thread. More than one would need a new
 * queue model. */
#define SSH_CIPHER_THREADS 1
#define NUMKQ              (SSH_CIPHER_THREADS + 1)

/* one queue holds 1024 * 32 * 16B (512KB) of key data
 * being that the queues are destroyed after a rekey
 * and at least one has to be fully filled prior to
 * enciphering data we don't want this to be too large */
#define KQLEN (1024 * 32)

/* Processor cacheline length */
#define CACHELINE_LEN	64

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
	u_char		keys[KQLEN][AES_BLOCK_SIZE];	/* [32768][16B] */
	u_char		ctr[AES_BLOCK_SIZE];	/* 16B */
	u_char		pad0[CACHELINE_LEN];
	pthread_mutex_t	lock;
	pthread_cond_t	cond;
	int		qstate;
	u_char		pad1[CACHELINE_LEN];
};

/* Context struct */
struct ssh_aes_ctr_ctx_mt {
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
};

/* globals */
/* how we increment the id of the structs we create */
static long unsigned int global_struct_id = 0;

/* Zeros the pregen threads encrypt to get the keystream, since zeros XOR
 * keystream is the keystream. Shared by all threads and only read. const
 * puts them in read-only .rodata, so a stray write faults instead of
 * silently changing every later keystream. */
static const u_char mynull[MYNULL_LEN];

/* Add num to counter 'ctr' */
static void
ssh_ctr_add(u_char *ctr, uint32_t num, size_t len)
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

/* Threads may be cancelled in a pthread_cond_wait, or exit through
 * thread_loop_check_exit with the queue lock held, so we must free the
 * mutex. */
static void
thread_loop_cleanup(void *x)
{
	pthread_mutex_unlock((pthread_mutex_t *)x);
}

/* Check if we should exit. We are doing both cancel and exit condition
 * since threads can fail to notice that they have been cancelled: on OSX
 * natively, and on any platform when running under valgrind, whose
 * scheduler does not deliver a cancel to a thread parked in
 * pthread_cond_wait(). We want a backup to make sure that we won't hang
 * when the main process joins the cancelled thread. */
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

/* Helper function to terminate the helper threads and free their EVP
 * contexts. The locks stay, since ssh_aes_ctr_init reuses them when it
 * restarts the threads. ssh_aes_ctr_cleanup destroys them. */
static void
stop_and_join_pregen_threads(struct ssh_aes_ctr_ctx_mt *c)
{
	int i;

	/* the threads only run once both the key and the IV are set */
	if (c->state != (HAVE_KEY | HAVE_IV))
		return;

	/* notify threads that they should exit */
	pthread_rwlock_wrlock(&c->stop_lock);
	c->exit_flag = 1;
	pthread_rwlock_unlock(&c->stop_lock);

	/* Wake anything parked in pthread_cond_wait() so that it rechecks
	 * the exit flag and leaves via thread_loop_check_exit(). Without
	 * this a parked thread can only be removed by pthread_cancel(),
	 * which leaves the join below blocked indefinitely whenever that
	 * cancel is not delivered. */
	for (i = 0; i < NUMKQ; i++) {
		pthread_mutex_lock(&c->q[i].lock);
		pthread_cond_broadcast(&c->q[i].cond);
		pthread_mutex_unlock(&c->q[i].lock);
	}

	/* Cancel pregen threads */
	for (i = 0; i < SSH_CIPHER_THREADS; i++) {
		debug_f("Canceled %lu (%lu, %d)", (u_long)c->tid[i],
		    c->struct_id, i);
		pthread_cancel(c->tid[i]);
	}
	for (i = 0; i < SSH_CIPHER_THREADS; i++) {
		debug_f("Joining %lu (%lu, %d)", (u_long)c->tid[i],
		    c->struct_id, i);
		pthread_join(c->tid[i], NULL);
		/* the thread cannot free its own EVP context, since it may be
		 * cancelled, so it is freed here once the thread is gone */
		EVP_CIPHER_CTX_free(c->thread_evp[i]);
		c->thread_evp[i] = NULL;
	}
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

/* The life of a pregen thread:
 *    Find empty keystream queues and fill them using their counter.
 *    When done, update counter for the next fill. */
static void *
thread_loop(void *x)
{
	EVP_CIPHER_CTX * volatile aesni_ctx;
	struct ssh_aes_ctr_ctx_mt *c = x;
	const EVP_CIPHER *type;
	struct kq *q;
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
	if (c->keylen == 256)
		type = EVP_aes_256_ctr();
	else if (c->keylen == 128)
		type = EVP_aes_128_ctr();
	else if (c->keylen == 192)
		type = EVP_aes_192_ctr();
	else
		fatal_f("Invalid key length of %d in AES CTR MT. Exiting",
		    c->keylen);
	if (!EVP_EncryptInit_ex(aesni_ctx, type, NULL, c->key, NULL))
		fatal_f("EVP_EncryptInit_ex (key) failed");

	/* Handle the special case of startup, one thread must fill
	 * the first KQ then mark it as draining. Lock held throughout. */
	if (pthread_equal(pthread_self(), first_tid)) {
		/* get the first element of the key queue struct */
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
			/* Update the aes counter */
			ssh_ctr_add(q->ctr, KQLEN * NUMKQ, AES_BLOCK_SIZE);
			/* since this is the first thread set it to draining */
			q->qstate = KQDRAINING;
			pthread_cond_broadcast(&q->cond);
		}
		pthread_mutex_unlock(&q->lock);
	}

	/* Normal case is to fill the queues in order, waiting at each one
	 * until the consumer has drained it and marked it empty. This
	 * assumes one pregen thread. A second thread would wait on the queue
	 * the first is filling instead of moving on to the next, so more
	 * than one would need a new queue model.
	 *
	 * qidx is declared here, not at the top of the function, because
	 * some GCC versions warn that it might be clobbered there.
	 * pthread_cleanup_push expands to a setjmp on glibc, and
	 * -Wclobbered flags locals that stay live across a setjmp. */
	int qidx;
	for (qidx = 1;; qidx = (qidx + 1) % NUMKQ) {
		/* Check if I was cancelled, also checked in cond_wait */
		pthread_testcancel();

		/* Check if we should exit as well */
		thread_loop_check_exit(c);

		/* Lock queue and wait until the consumer has emptied it. A
		 * full queue is waited on too. When both queues are full,
		 * skipping would spin until the consumer takes one. */
		q = &c->q[qidx];
		pthread_mutex_lock(&q->lock);
		pthread_cleanup_push(thread_loop_cleanup, &q->lock);
		while (q->qstate != KQEMPTY) {
			thread_loop_check_exit(c);
			pthread_cond_wait(&q->cond, &q->lock);
		}
		pthread_cleanup_pop(0);

		/* Empty, let's fill it.
		 * Queue lock is relinquished while we do this so others
		 * can see that it's being filled. */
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

/* The cipher's do_cipher callback, the counterpart of aes_mt_do_cipher in
 * cipher-ctr-mt-functions.c. XOR the input with the keystream the pregen
 * threads queued, and hand each drained queue back to them. */
static int
ssh_aes_ctr(EVP_CIPHER_CTX *ctx, u_char *dest, const u_char *src,
    size_t len)
{
	struct ssh_aes_ctr_ctx_mt *c;
	struct kq *q;
	size_t n;
	int ridx;

	if (len == 0)
		return 1;

	/* ridx counts whole keystream blocks and keeps no partial-block
	 * offset, so refuse anything else rather than run past the buffers */
	if (len % AES_BLOCK_SIZE != 0)
		return 0;

	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) == NULL)
		return 0;

	q = &c->q[c->qidx];
	ridx = c->ridx;

	while (len > 0) {
		/* XOR as many blocks as the current queue still holds. keys[]
		 * is one contiguous array, so that run is a single buffer. */
		n = MINIMUM(len, (size_t)(KQLEN - ridx) * AES_BLOCK_SIZE);
		xor_keystream(dest, src, q->keys[ridx], n);
		dest += n;
		src += n;
		len -= n;

		/* Increment read index, switch queues on rollover */
		if ((ridx = (ridx + n / AES_BLOCK_SIZE) % KQLEN) == 0) {
			/* Release the drained queue before waiting on the
			 * next one, so the pregen thread can refill it while
			 * we wait. Every block in it has been used. Like
			 * thread_loop, this assumes one pregen thread. */
			pthread_mutex_lock(&q->lock);
			q->qstate = KQEMPTY;
			pthread_cond_broadcast(&q->cond);
			pthread_mutex_unlock(&q->lock);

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
		}
	}
	c->ridx = ridx;
	return 1;
}

/* The cipher's init callback. libcrypto may pass the key and the IV in
 * separate calls, so collect them in the context and start the pregen
 * threads once both are set. The first call allocates the context. Returns
 * 0 if the key length is not an AES key length. */
static int
ssh_aes_ctr_init(EVP_CIPHER_CTX *ctx, const u_char *key, const u_char *iv,
    int enc)
{
	struct ssh_aes_ctr_ctx_mt *c;
	pthread_attr_t attr;
	int i, keylen;

	/* set up the initial state of c (our cipher stream struct) */
	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) == NULL) {
		c = xcalloc(1, sizeof(*c));
		pthread_rwlock_init(&c->tid_lock, NULL);
		pthread_rwlock_init(&c->stop_lock, NULL);
		c->exit_flag = 0;

		c->state = HAVE_NONE;

		/* initialize the mutex and condition for each queue */
		for (i = 0; i < NUMKQ; i++) {
			pthread_mutex_init(&c->q[i].lock, NULL);
			pthread_cond_init(&c->q[i].cond, NULL);
		}

		/* attach our struct to the context */
		EVP_CIPHER_CTX_set_app_data(ctx, c);
	}

	/* The key length comes from the EVP context, in bytes. Refuse
	 * anything but an AES key size before stopping any threads. The
	 * copy below must fit c->key, and thread_loop picks the cipher by
	 * it. The IV length is fixed at AES_BLOCK_SIZE by evp_aes_ctr_mt. */
	keylen = EVP_CIPHER_CTX_key_length(ctx);
	if (key != NULL && keylen != 16 && keylen != 24 && keylen != 32) {
		error_f("key length %d is not an AES key length", keylen);
		return 0;
	}

	/* we are initializing but the current structure already
	 * has an IV and key so we want to kill the existing key data
	 * and start over. hpnssh makes a new context for every rekey, so this
	 * only runs when a caller re-initializes an existing context. */
	if (c->state == (HAVE_KEY | HAVE_IV)) {
		/* tell the pregen threads to exit */
		stop_and_join_pregen_threads(c);

		/* reset the exit flag */
		c->exit_flag = 0;

		/* Start over getting key & iv */
		c->state = HAVE_NONE;
	}

	/* set the initial key for this key stream queue */
	if (key != NULL) {
		/* keep a copy, so the threads never read the caller's buffer */
		memcpy(c->key, key, keylen);
		c->keylen = keylen * 8;
		c->state |= HAVE_KEY;
	}

	/* set the IV */
	if (iv != NULL) {
		/* init the counter this is just a 16byte uchar */
		memcpy(c->aes_counter, iv, AES_BLOCK_SIZE);
		c->state |= HAVE_IV;
	}

	if (c->state == (HAVE_KEY | HAVE_IV)) {
		/* Reset the queues */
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

		/* Start threads, with the stack size from STACK_SIZE */
		pthread_attr_init(&attr);
		pthread_attr_setstacksize(&attr, STACK_SIZE);
		for (i = 0; i < SSH_CIPHER_THREADS; i++) {
			pthread_rwlock_wrlock(&c->tid_lock);
			if (pthread_create(&c->tid[i], &attr, thread_loop, c) != 0)
				fatal_f("AES-CTR MT could not create thread");
			debug_f("AES-CTR MT spawned a thread with id %lu (%lu, %d)",
			    (u_long)c->tid[i], c->struct_id, i);
			pthread_rwlock_unlock(&c->tid_lock);
		}
		pthread_attr_destroy(&attr);
		pthread_mutex_lock(&c->q[0].lock);
		/* wait for the first thread to fill queue 0 */
		while (c->q[0].qstate == KQINIT)
			pthread_cond_wait(&c->q[0].cond, &c->q[0].lock);
		pthread_mutex_unlock(&c->q[0].lock);
	}
	return 1;
}

/* The cipher's cleanup callback. Stop the pregen threads and free the
 * context. */
static int
ssh_aes_ctr_cleanup(EVP_CIPHER_CTX *ctx)
{
	struct ssh_aes_ctr_ctx_mt *c;
	int i;

	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) != NULL) {
		stop_and_join_pregen_threads(c);

		pthread_rwlock_destroy(&c->tid_lock);
		pthread_rwlock_destroy(&c->stop_lock);
		for (i = 0; i < NUMKQ; i++) {
			pthread_mutex_destroy(&c->q[i].lock);
			pthread_cond_destroy(&c->q[i].cond);
		}
		freezero(c, sizeof(*c));
		EVP_CIPHER_CTX_set_app_data(ctx, NULL);
	}
	return 1;
}

/* Build the AES-CTR-MT EVP_CIPHER once and return it. This is Markus
 * Friedl's evp_aes_128_ctr from the original OpenSSH cipher-ctr.c, with the
 * multithreaded callbacks. */
const EVP_CIPHER *
evp_aes_ctr_mt(void)
{
	static EVP_CIPHER *aes_ctr;

	if (aes_ctr != NULL)
		return aes_ctr;
	aes_ctr = EVP_CIPHER_meth_new(NID_undef, 16/*block*/, 16/*key*/);
	if (aes_ctr == NULL) {
		error_f("EVP_CIPHER_meth_new failed");
		return NULL;
	}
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
