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

#include "includes.h"

#ifdef WITH_OPENSSL
#include <string.h>
#include <unistd.h>	/* getpid */
#include <openssl/evp.h>
#ifndef WITH_OPENSSL3
/* compatibility with old or broken OpenSSL versions */
#include "openbsd-compat/openssl-compat.h"
#endif
#include "xmalloc.h"
#include "cipher-ctr-mt-functions.h"
#include "log.h"
#include "misc.h"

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
/* SSH_CIPHER_THREADS (producer threads) and NUMKQ (keystream queues) are
 * compile-time constants defined in cipher-ctr-mt-functions.h. */

/* Pregen thread stack size. glibc's default thread stack is the process
 * stack limit, so without this a large ulimit -s makes every pregen thread
 * reserve that much address space. thread_loop needs little stack now that
 * mynull is not on it. The threads ran on musl's default of about 128KB, so
 * 256KB leaves headroom. */
#define STACK_SIZE (256 * 1024)

/* Size of the mynull zeros. fill_keystream encrypts them this many bytes
 * at a time, so the size sets the binary cost and the number of calls per
 * refill, not the keystream. A queue must be a whole number of pieces.
 * Note: before this we used a full queue size as the length avoiding the
 * need to iterate multiple times to get a fullsized queue. This is a
 * compromise value that lets use use a single const for mynull[] that
 * doesn't impact memory or cpu utilization too much. */
#define MYNULL_LEN (16 * 1024)
#if (KQLEN * AES_BLOCK_SIZE) % MYNULL_LEN != 0
#error "a keystream queue must be a whole number of MYNULL_LEN pieces"
#endif
/*-------------------- END TUNABLES --------------------*/

/* globals */
/* how we increment the id of the structs we create */
static long unsigned int global_struct_id = 0;

/* Zeros the pregen threads encrypt to get the keystream, since zeros XOR
 * keystream is the keystream. Shared by all threads and only read. const
 * puts them in read-only .rodata, so a stray write faults instead of
 * silently changing every later keystream. */
static const u_char mynull[MYNULL_LEN];

/* private functions */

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
thread_loop_check_exit(struct aes_mt_ctx_st *aes_mt_ctx)
{
	int exit_flag;

	pthread_rwlock_rdlock(&aes_mt_ctx->stop_lock);
	exit_flag = aes_mt_ctx->exit_flag;
	pthread_rwlock_unlock(&aes_mt_ctx->stop_lock);

	if (exit_flag)
		pthread_exit(NULL);
}

/* Helper function to terminate the helper threads and free their EVP
 * contexts */
static void
stop_and_join_pregen_threads(struct aes_mt_ctx_st *aes_mt_ctx)
{
	int i;

	/* the threads only run once both the key and the IV are set */
	if (aes_mt_ctx->state != (HAVE_KEY | HAVE_IV))
		return;

	/* notify threads that they should exit */
	pthread_rwlock_wrlock(&aes_mt_ctx->stop_lock);
	aes_mt_ctx->exit_flag = 1;
	pthread_rwlock_unlock(&aes_mt_ctx->stop_lock);

	/* Wake anything parked in pthread_cond_wait() so that it rechecks
	 * the exit flag and leaves via thread_loop_check_exit(). Without
	 * this a parked thread can only be removed by pthread_cancel(),
	 * which leaves the join below blocked indefinitely whenever that
	 * cancel is not delivered. */
	for (i = 0; i < NUMKQ; i++) {
		pthread_mutex_lock(&aes_mt_ctx->q[i].lock);
		pthread_cond_broadcast(&aes_mt_ctx->q[i].cond);
		pthread_mutex_unlock(&aes_mt_ctx->q[i].lock);
	}

	/* Cancel pregen threads */
	for (i = 0; i < SSH_CIPHER_THREADS; i++) {
		debug_f("Canceled %lu (%lu, %d)", (u_long)aes_mt_ctx->tid[i],
		    aes_mt_ctx->struct_id, i);
		pthread_cancel(aes_mt_ctx->tid[i]);
	}
	for (i = 0; i < SSH_CIPHER_THREADS; i++) {
		debug_f("Joining %lu (%lu, %d)", (u_long)aes_mt_ctx->tid[i],
		    aes_mt_ctx->struct_id, i);
		pthread_join(aes_mt_ctx->tid[i], NULL);
		/* the thread cannot free its own EVP context, since it may be
		 * cancelled, so it is freed here once the thread is gone */
		EVP_CIPHER_CTX_free(aes_mt_ctx->thread_evp[i]);
		aes_mt_ctx->thread_evp[i] = NULL;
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
thread_loop(void *job)
{
	EVP_CIPHER_CTX * volatile evp_ctx;
	struct aes_mt_ctx_st *aes_mt_ctx = job;
	const EVP_CIPHER *type;
	struct kq *q;
	pthread_t first_tid;
	int slot;

	/* get the thread id to see if this is the first one, and find this
	 * thread's slot in tid[] */
	pthread_rwlock_rdlock(&aes_mt_ctx->tid_lock);
	first_tid = aes_mt_ctx->tid[0];
	for (slot = 0; slot < SSH_CIPHER_THREADS; slot++)
		if (pthread_equal(pthread_self(), aes_mt_ctx->tid[slot]))
			break;
	pthread_rwlock_unlock(&aes_mt_ctx->tid_lock);
	if (slot == SSH_CIPHER_THREADS)
		fatal_f("pregen thread not found in its context");

	/* create the context for this thread. Keep the pointer in the
	 * context struct so stop_and_join_pregen_threads can free it. */
	evp_ctx = EVP_CIPHER_CTX_new();
	if (evp_ctx == NULL)
		fatal_f("EVP_CIPHER_CTX_new failed");
	aes_mt_ctx->thread_evp[slot] = evp_ctx;

	/* initialize the cipher ctx with the key provided
	 * determine which cipher to use based on the key size */
	if (aes_mt_ctx->keylen == 256)
		type = EVP_aes_256_ctr();
	else if (aes_mt_ctx->keylen == 128)
		type = EVP_aes_128_ctr();
	else if (aes_mt_ctx->keylen == 192)
		type = EVP_aes_192_ctr();
	else
		fatal("Invalid key length of %d in AES CTR MT. Exiting",
		    aes_mt_ctx->keylen);
	if (!EVP_EncryptInit_ex(evp_ctx, type, NULL, aes_mt_ctx->key, NULL))
		fatal_f("EVP_EncryptInit_ex (key) failed");

	/* Handle the special case of startup, one thread must fill
	 * the first KQ then mark it as draining. Lock held throughout. */
	if (pthread_equal(pthread_self(), first_tid)) {
		/* get the first element of the key queue struct */
		q = &aes_mt_ctx->q[0];
		pthread_mutex_lock(&q->lock);
		/* if we are in the INIT state then fill the queue */
		if (q->qstate == KQINIT) {
			/* set the initial counter */
			if (!EVP_EncryptInit_ex(evp_ctx, NULL, NULL, NULL, q->ctr))
				fatal_f("EVP_EncryptInit_ex (ctr) failed");
			/* encipher a queue's worth of zeros (mynull, in
			 * pieces) with the key. This returns the keystream
			 * because xoring the keystream against null returns
			 * the keystream. Store that in the appropriate queue */
			fill_keystream(evp_ctx, q->keys[0]);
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
		thread_loop_check_exit(aes_mt_ctx);

		/* Lock queue and wait until the consumer has emptied it. A
		 * full queue is waited on too. When both queues are full,
		 * skipping would spin until the consumer takes one. */
		q = &aes_mt_ctx->q[qidx];
		pthread_mutex_lock(&q->lock);
		pthread_cleanup_push(thread_loop_cleanup, &q->lock);
		while (q->qstate != KQEMPTY) {
			thread_loop_check_exit(aes_mt_ctx);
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
		if (!EVP_EncryptInit_ex(evp_ctx, NULL, NULL, NULL, q->ctr))
			fatal_f("EVP_EncryptInit_ex (ctr) failed");

		/* see corresponding block above for useful comments */
		fill_keystream(evp_ctx, q->keys[0]);

		/* Re-lock, mark full and signal consumer */
		pthread_mutex_lock(&q->lock);
		ssh_ctr_add(q->ctr, KQLEN * NUMKQ, AES_BLOCK_SIZE);
		q->qstate = KQFULL;
		pthread_cond_broadcast(&q->cond);
		pthread_mutex_unlock(&q->lock);
	}

	return NULL;
}


/* The core both front ends below share. */

/* Allocate a cipher context and set up its locks. */
static struct aes_mt_ctx_st *
aes_mt_ctx_new(void)
{
	struct aes_mt_ctx_st *aes_mt_ctx;

	aes_mt_ctx = xcalloc(1, sizeof(*aes_mt_ctx));
	pthread_rwlock_init(&aes_mt_ctx->tid_lock, NULL);
	pthread_rwlock_init(&aes_mt_ctx->stop_lock, NULL);
	/* initialize the mutexes and conditions for each lock in our struct */
	for (int i = 0; i < NUMKQ; i++) {
		pthread_mutex_init(&aes_mt_ctx->q[i].lock, NULL);
		pthread_cond_init(&aes_mt_ctx->q[i].cond, NULL);
	}
	aes_mt_ctx->state = HAVE_NONE;
	return aes_mt_ctx;
}

/* Stop the pregen threads and free a cipher context. */
static void
aes_mt_ctx_free(struct aes_mt_ctx_st *aes_mt_ctx)
{
	/* sshd forks a child for each session, and the child holds a copy
	 * of this context. The pregen threads exist only in the process that
	 * started them. In the child, joining them or destroying a condition
	 * variable one of them waited on can block forever. So a child frees
	 * only its copies of the EVP contexts and wipes the rest, as
	 * chachapoly_free_mt does. */
	if (aes_mt_ctx->state == (HAVE_KEY | HAVE_IV) &&
	    aes_mt_ctx->mainpid != getpid()) {
		for (int i = 0; i < SSH_CIPHER_THREADS; i++)
			EVP_CIPHER_CTX_free(aes_mt_ctx->thread_evp[i]);
		freezero(aes_mt_ctx, sizeof(*aes_mt_ctx));
		return;
	}

	stop_and_join_pregen_threads(aes_mt_ctx);

	pthread_rwlock_destroy(&aes_mt_ctx->tid_lock);
	pthread_rwlock_destroy(&aes_mt_ctx->stop_lock);
	for (int i = 0; i < NUMKQ; i++) {
		pthread_mutex_destroy(&aes_mt_ctx->q[i].lock);
		pthread_cond_destroy(&aes_mt_ctx->q[i].cond);
	}
	freezero(aes_mt_ctx, sizeof(*aes_mt_ctx));
}

/* Collect the key and the IV, which libcrypto may pass in separate calls,
 * and start the pregen threads once both are set. The caller has checked
 * keylen (bytes) and the IV length. */
static void
aes_mt_set_key_iv(struct aes_mt_ctx_st *aes_mt_ctx, const u_char *key,
    size_t keylen, const u_char *iv)
{
	pthread_attr_t attr;

	/* we are initializing but the current structure already
	 * has an IV and key so we want to kill the existing key data
	 * and start over. hpnssh makes a new context for every rekey, so this
	 * only runs when a caller re-initializes an existing context. */
	if (aes_mt_ctx->state == (HAVE_KEY | HAVE_IV)) {
		/* tell the pregen threads to exit */
		stop_and_join_pregen_threads(aes_mt_ctx);

		/* reset the exit flag */
		aes_mt_ctx->exit_flag = 0;

		/* Start over getting key & iv */
		aes_mt_ctx->state = HAVE_NONE;
	}

	/* set the initial key for this key stream queue */
	if (key != NULL) {
		/* keep a copy, so the threads never read the caller's buffer */
		memcpy(aes_mt_ctx->key, key, keylen);
		aes_mt_ctx->keylen = keylen * 8;
		aes_mt_ctx->state |= HAVE_KEY;
	}

	/* set the IV */
	if (iv != NULL) {
		/* init the counter this is just a 16byte uchar */
		memcpy(aes_mt_ctx->aes_counter, iv, AES_BLOCK_SIZE);
		aes_mt_ctx->state |= HAVE_IV;
	}

	if (aes_mt_ctx->state != (HAVE_KEY | HAVE_IV))
		return;

	/* Reset the queues */
	/* set the first key in the key queue to the current counter */
	memcpy(aes_mt_ctx->q[0].ctr, aes_mt_ctx->aes_counter, AES_BLOCK_SIZE);
	/* indicate that it needs to be initialized */
	aes_mt_ctx->q[0].qstate = KQINIT;
	/* for each of the remaining queues set the first counter to the
	 * counter and then add the size of the queue to the counter */
	for (int i = 1; i < NUMKQ; i++) {
		memcpy(aes_mt_ctx->q[i].ctr, aes_mt_ctx->aes_counter, AES_BLOCK_SIZE);
		ssh_ctr_add(aes_mt_ctx->q[i].ctr, i * KQLEN, AES_BLOCK_SIZE);
		aes_mt_ctx->q[i].qstate = KQEMPTY;
	}
	aes_mt_ctx->qidx = 0;
	aes_mt_ctx->ridx = 0;
	aes_mt_ctx->struct_id = global_struct_id++;
	/* the threads belong to this process, see aes_mt_ctx_free */
	aes_mt_ctx->mainpid = getpid();

	/* Start threads, with the stack size from STACK_SIZE */
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, STACK_SIZE);
	for (int i = 0; i < SSH_CIPHER_THREADS; i++) {
		pthread_rwlock_wrlock(&aes_mt_ctx->tid_lock);
		if (pthread_create(&aes_mt_ctx->tid[i], &attr,
		    thread_loop, aes_mt_ctx) != 0)
			fatal_f("AES-CTR MT could not create thread");
		debug_f("AES-CTR MT spawned a thread with id %lu (%lu, %d)",
		    (u_long)aes_mt_ctx->tid[i], aes_mt_ctx->struct_id, i);
		pthread_rwlock_unlock(&aes_mt_ctx->tid_lock);
	}
	pthread_attr_destroy(&attr);
	pthread_mutex_lock(&aes_mt_ctx->q[0].lock);
	/* wait for the first thread to fill queue 0 */
	while (aes_mt_ctx->q[0].qstate == KQINIT)
		pthread_cond_wait(&aes_mt_ctx->q[0].cond, &aes_mt_ctx->q[0].lock);
	pthread_mutex_unlock(&aes_mt_ctx->q[0].lock);
}

/* XOR the input with the keystream the pregen threads queued, and hand
 * each drained queue back to them. len must be a whole number of AES
 * blocks: ridx counts whole keystream blocks and keeps no partial-block
 * offset. */
static void
aes_mt_crypt(struct aes_mt_ctx_st *aes_mt_ctx, u_char *dest,
    const u_char *src, size_t len)
{
	struct kq *q;
	size_t n;
	int ridx;

	q = &aes_mt_ctx->q[aes_mt_ctx->qidx];
	ridx = aes_mt_ctx->ridx;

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
			aes_mt_ctx->qidx = (aes_mt_ctx->qidx + 1) % NUMKQ;
			q = &aes_mt_ctx->q[aes_mt_ctx->qidx];
			pthread_mutex_lock(&q->lock);
			while (q->qstate != KQFULL) {
				pthread_cond_wait(&q->cond, &q->lock);
			}
			q->qstate = KQDRAINING;
			pthread_cond_broadcast(&q->cond);
			pthread_mutex_unlock(&q->lock);
		}
	}
	aes_mt_ctx->ridx = ridx;
}

#ifdef WITH_OPENSSL3
/* The OpenSSL 3 provider front end. The dispatch table in
 * cipher-ctr-mt-provider.c calls these. */

/* Allocate a cipher context for one AES key size. This context is the
 * provider-side cipher context: libcrypto keeps the pointer newctx returns
 * and passes it back to every other cipher callback. keybits is 128, 192 or
 * 256, and selects the cipher in thread_loop. */
static void *
aes_mt_newctx(void *provctx, int keybits)
{
	struct aes_mt_ctx_st *aes_mt_ctx;

	aes_mt_ctx = aes_mt_ctx_new();
	aes_mt_ctx->provctx = provctx;
	aes_mt_ctx->keylen = keybits;
	return aes_mt_ctx;
}

/* The newctx entry points. OSSL's newctx callback gets only the provider
 * context, so each key size needs its own function. */
void *
aes_mt_newctx_256(void *provctx)
{
	return aes_mt_newctx(provctx, 256);
}

void *
aes_mt_newctx_192(void *provctx)
{
	return aes_mt_newctx(provctx, 192);
}

void *
aes_mt_newctx_128(void *provctx)
{
	return aes_mt_newctx(provctx, 128);
}

/* Stop the pregen threads and free a cipher context. */
void
aes_mt_freectx(void *vctx)
{
	if (vctx != NULL)
		aes_mt_ctx_free(vctx);
}

/* The provider's encrypt and decrypt init. libcrypto may pass the key and
 * the IV in separate calls. Returns 0 if a key or IV length does not match
 * the cipher. */
int
aes_mt_start_threads(void *vctx, const u_char *key, size_t keylen,
    const u_char *iv, size_t ivlen, const OSSL_PARAM *ossl_params)
{
	struct aes_mt_ctx_st *aes_mt_ctx = vctx;

	if (aes_mt_ctx == NULL)
		fatal("Missing AES MT context data!");
	if (key != NULL && keylen * 8 != (size_t)aes_mt_ctx->keylen) {
		error_f("key length %zu does not match the cipher's %d",
		    keylen, aes_mt_ctx->keylen / 8);
		return 0;
	}
	if (iv != NULL && ivlen != AES_BLOCK_SIZE) {
		error_f("IV length %zu, expected %d", ivlen, AES_BLOCK_SIZE);
		return 0;
	}
	aes_mt_set_key_iv(aes_mt_ctx, key, keylen, iv);
	return 1;
}

/* The provider's cipher_update. */
int
aes_mt_do_cipher(void *vctx, u_char *dest, size_t *destlen, size_t destsize,
    const u_char *src, size_t len)
{
	/* CTR output length equals input length; report it per the OSSL
	 * update/cipher contract. Current callers on the EVP_Cipher path
	 * ignore the count, but the contract requires *destlen to be set. */
	if (destlen != NULL)
		*destlen = len;

	if (len == 0)
		return 1;

	/* refuse a partial block rather than run past the buffers */
	if (len % AES_BLOCK_SIZE != 0 || destsize < len)
		return 0;

	if (vctx == NULL)
		return 0;

	aes_mt_crypt(vctx, dest, src, len);
	return 1;
}

#else /* WITH_OPENSSL3 */
/* The OpenSSL 1.1 front end: an EVP_CIPHER built from callbacks, which
 * cipher.c gets from evp_aes_ctr_mt. */

/* The cipher's init callback. libcrypto may pass the key and the IV in
 * separate calls. The first call allocates the context. Returns 0 if the
 * key length is not an AES key length. */
static int
ssh_aes_ctr_init(EVP_CIPHER_CTX *ctx, const u_char *key, const u_char *iv,
    int enc)
{
	struct aes_mt_ctx_st *c;
	int keylen;

	/* set up the initial state of c (our cipher stream struct) */
	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) == NULL) {
		c = aes_mt_ctx_new();
		/* attach our struct to the context */
		EVP_CIPHER_CTX_set_app_data(ctx, c);
	}

	/* The key length comes from the EVP context, in bytes. Refuse
	 * anything but an AES key size before stopping any threads. The
	 * copy in aes_mt_set_key_iv must fit c->key, and thread_loop picks
	 * the cipher by it. The IV length is fixed at AES_BLOCK_SIZE by
	 * evp_aes_ctr_mt. */
	keylen = EVP_CIPHER_CTX_key_length(ctx);
	if (key != NULL && keylen != 16 && keylen != 24 && keylen != 32) {
		error_f("key length %d is not an AES key length", keylen);
		return 0;
	}
	aes_mt_set_key_iv(c, key, keylen, iv);
	return 1;
}

/* The cipher's do_cipher callback. */
static int
ssh_aes_ctr(EVP_CIPHER_CTX *ctx, u_char *dest, const u_char *src,
    size_t len)
{
	struct aes_mt_ctx_st *c;

	if (len == 0)
		return 1;

	/* refuse a partial block rather than run past the buffers */
	if (len % AES_BLOCK_SIZE != 0)
		return 0;

	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) == NULL)
		return 0;

	aes_mt_crypt(c, dest, src, len);
	return 1;
}

/* The cipher's cleanup callback. Stop the pregen threads and free the
 * context. */
static int
ssh_aes_ctr_cleanup(EVP_CIPHER_CTX *ctx)
{
	struct aes_mt_ctx_st *c;

	if ((c = EVP_CIPHER_CTX_get_app_data(ctx)) != NULL) {
		aes_mt_ctx_free(c);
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
#endif /* WITH_OPENSSL3 */

#endif /* WITH_OPENSSL */
