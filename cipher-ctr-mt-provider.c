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

/* cipher-ctr-mt-provider.c - OpenSSH Multi-threaded AES-CTR Cipher
 * Provider for OpenSSL 3.
 *
 * Based on vigenere.c from https://github.com/provider-corner/vigenere by
 * Richard Levitte provided under a CC0 Public License. */

#include "includes.h"

/* only for systems with OSSL 3.0+ */
#ifdef WITH_OPENSSL3

#include <sys/types.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include "xmalloc.h"
#include "ossl3-provider-err.h"
#include "cipher-ctr-mt-functions.h"

/* The provider's error handle, reached from a cipher context. The ERR_raise
 * in ossl3-provider-err.h takes it in place of a library code. */
#define ERR_HANDLE(ctx) ((ctx)->provctx->proverr_handle)

/* Forward declarations in OpenSSL's callback types. The dispatch tables
 * below cast every function to fptr_t, so these declarations are where the
 * compiler checks that each function matches its callback type. */

/* cipher context functions */
OSSL_FUNC_cipher_newctx_fn aes_mt_newctx_256;
OSSL_FUNC_cipher_newctx_fn aes_mt_newctx_192;
OSSL_FUNC_cipher_newctx_fn aes_mt_newctx_128;
OSSL_FUNC_cipher_freectx_fn aes_mt_freectx;

/* parameter functions */
static OSSL_FUNC_cipher_get_params_fn aes_mt_get_params_256;
static OSSL_FUNC_cipher_get_params_fn aes_mt_get_params_192;
static OSSL_FUNC_cipher_get_params_fn aes_mt_get_params_128;
static OSSL_FUNC_cipher_gettable_params_fn aes_mt_gettable_params;
static OSSL_FUNC_cipher_set_ctx_params_fn aes_mt_set_ctx_params;
static OSSL_FUNC_cipher_get_ctx_params_fn aes_mt_get_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn aes_mt_settable_ctx_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn aes_mt_gettable_ctx_params;

/* en/decipher functions */
OSSL_FUNC_cipher_encrypt_init_fn aes_mt_start_threads;
OSSL_FUNC_cipher_decrypt_init_fn aes_mt_start_threads;
OSSL_FUNC_cipher_update_fn aes_mt_do_cipher;

/* provider functions */
static OSSL_FUNC_provider_query_operation_fn aes_mt_prov_query;
static OSSL_FUNC_provider_get_reason_strings_fn aes_mt_prov_reasons;
static OSSL_FUNC_provider_teardown_fn aes_mt_prov_teardown;
static OSSL_FUNC_provider_get_params_fn aes_mt_prov_get_params;

/* Errors used in this provider */
#define AES_MT_BAD_KEYLEN         1

/* typedef for function pointers */
typedef void (*fptr_t)(void);

/* Reason strings for the errors this provider raises, returned to
 * libcrypto by aes_mt_prov_reasons. */
static const OSSL_ITEM reasons[] = {
	{ AES_MT_BAD_KEYLEN, "Key length does not match the cipher" },
	{ 0, NULL } /* Termination */
};

/* function mapping for 256|192|128 key lengths */
static const OSSL_DISPATCH aes_mt_funcs_256[] = {
	{ OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)aes_mt_newctx_256 },
	{ OSSL_FUNC_CIPHER_FREECTX, (fptr_t)aes_mt_freectx },
	{ OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)aes_mt_start_threads },
	{ OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)aes_mt_start_threads },
	{ OSSL_FUNC_CIPHER_UPDATE, (fptr_t)aes_mt_do_cipher },
	{ OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)aes_mt_get_params_256 },
	{ OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)aes_mt_gettable_params },
	{ OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)aes_mt_get_ctx_params },
	{ OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
	  (fptr_t)aes_mt_gettable_ctx_params },
	{ OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)aes_mt_set_ctx_params },
	{ OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
	  (fptr_t)aes_mt_settable_ctx_params },
	{ 0, NULL }
};

static const OSSL_DISPATCH aes_mt_funcs_192[] = {
	{ OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)aes_mt_newctx_192 },
	{ OSSL_FUNC_CIPHER_FREECTX, (fptr_t)aes_mt_freectx },
	{ OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)aes_mt_start_threads },
	{ OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)aes_mt_start_threads },
	{ OSSL_FUNC_CIPHER_UPDATE, (fptr_t)aes_mt_do_cipher },
	{ OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)aes_mt_get_params_192 },
	{ OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)aes_mt_gettable_params },
	{ OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)aes_mt_get_ctx_params },
	{ OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
	  (fptr_t)aes_mt_gettable_ctx_params },
	{ OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)aes_mt_set_ctx_params },
	{ OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
	  (fptr_t)aes_mt_settable_ctx_params },
	{ 0, NULL }
};

static const OSSL_DISPATCH aes_mt_funcs_128[] = {
	{ OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)aes_mt_newctx_128 },
	{ OSSL_FUNC_CIPHER_FREECTX, (fptr_t)aes_mt_freectx },
	{ OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)aes_mt_start_threads },
	{ OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)aes_mt_start_threads },
	{ OSSL_FUNC_CIPHER_UPDATE, (fptr_t)aes_mt_do_cipher },
	{ OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)aes_mt_get_params_128 },
	{ OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)aes_mt_gettable_params },
	{ OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)aes_mt_get_ctx_params },
	{ OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,
	  (fptr_t)aes_mt_gettable_ctx_params },
	{ OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)aes_mt_set_ctx_params },
	{ OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,
	  (fptr_t)aes_mt_settable_ctx_params },
	{ 0, NULL }
};

/* the ciphers found in this provider */
static const OSSL_ALGORITHM aes_mt_ciphers[] = {
	{ "aes_ctr_mt_256", "provider=hpnssh", aes_mt_funcs_256, NULL },
	{ "aes_ctr_mt_192", "provider=hpnssh", aes_mt_funcs_192, NULL },
	{ "aes_ctr_mt_128", "provider=hpnssh", aes_mt_funcs_128, NULL },
	{ NULL, NULL, NULL, NULL }
};

/* function mapping for provider methods */
static const OSSL_DISPATCH provider_functions[] = {
	{ OSSL_FUNC_PROVIDER_TEARDOWN, (fptr_t)aes_mt_prov_teardown },
	{ OSSL_FUNC_PROVIDER_QUERY_OPERATION, (fptr_t)aes_mt_prov_query },
	{ OSSL_FUNC_PROVIDER_GET_PARAMS, (fptr_t)aes_mt_prov_get_params },
	{ OSSL_FUNC_PROVIDER_GET_REASON_STRINGS, (fptr_t)aes_mt_prov_reasons },
	{ 0, NULL }
};

/* The context parameters aes_mt_get_ctx_params can report */
static const OSSL_PARAM ctx_get_param_table[] = {
	OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
	OSSL_PARAM_END
};

/* The cipher parameters aes_mt_get_params can report */
static const OSSL_PARAM cipher_get_param_table[] = {
	OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
	OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
	OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
	OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
	OSSL_PARAM_END
};

/* The context parameters aes_mt_set_ctx_params accepts */
static const OSSL_PARAM cipher_set_param_table[] = {
	OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
	OSSL_PARAM_END
};

/* provider functions start here */

/* Free a provider context and its error handle. */
static void
provider_ctx_free(struct provider_ctx_st *ctx)
{
	if (ctx != NULL)
		proverr_free_handle(ctx->proverr_handle);
	free(ctx);
}

/* Allocate the provider context. It holds libcrypto's core handle and the
 * error handle ERR_raise uses. Returns NULL if the error handle cannot be
 * set up. */
static struct provider_ctx_st *
provider_ctx_new(const OSSL_CORE_HANDLE *core, const OSSL_DISPATCH *in)
{
	struct provider_ctx_st *ctx;

	ctx = xcalloc(1, sizeof(*ctx));
	if ((ctx->proverr_handle = proverr_new_handle(core, in)) == NULL) {
		free(ctx);
		return NULL;
	}
	ctx->core_handle = core;
	return ctx;
}

/* Return the algorithm table for an operation. This provider offers only
 * ciphers, so any other operation gets NULL. The tables never change, so
 * libcrypto may cache them. */
static const OSSL_ALGORITHM *
aes_mt_prov_query(void *provctx, int operation_id, int *no_store)
{
	*no_store = 0;
	switch (operation_id) {
	case OSSL_OP_CIPHER:
		return aes_mt_ciphers;
	}
	return NULL;
}

/* Return the reason strings for this provider's error codes. */
static const OSSL_ITEM *
aes_mt_prov_reasons(void *provctx)
{
	return reasons;
}

/* Report the provider's version and build info. */
static int
aes_mt_prov_get_params(void *provctx, OSSL_PARAM *params)
{
	OSSL_PARAM *p;

	/* OSSL_PARAM_set_utf8_ptr checks that the param is a UTF8 pointer,
	 * accepts a NULL data pointer for a size-only query, and sets
	 * return_size. A param of any other type fails the call. */
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
	if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "1.0"))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
	if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "aes_ctr_mt@hpnssh.org"))
		return 0;
	return 1;
}

/* The function that tears down this provider */
static void
aes_mt_prov_teardown(void *vprovctx)
{
	provider_ctx_free(vprovctx);
}

/* The provider's entry point. cipher.c registers it with
 * OSSL_PROVIDER_add_builtin under the name "hpnssh" and loads it on first
 * use. It hands libcrypto the provider context and provider_functions. */
int
OSSL_provider_init(const OSSL_CORE_HANDLE *core, const OSSL_DISPATCH *in,
    const OSSL_DISPATCH **out, void **vprovctx)
{
	if ((*vprovctx = provider_ctx_new(core, in)) == NULL)
		return 0;
	*out = provider_functions;
	return 1;
}

/* Report the parameters that are fixed for each cipher. keylen is in
 * bytes. */
static int
aes_mt_get_params(OSSL_PARAM params[], size_t keylen)
{
	OSSL_PARAM *p;

	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
	if (p != NULL && !OSSL_PARAM_set_size_t(p, AES_BLOCK_SIZE))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
	if (p != NULL && !OSSL_PARAM_set_size_t(p, keylen))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
	if (p != NULL && !OSSL_PARAM_set_size_t(p, AES_BLOCK_SIZE))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
	if (p != NULL && !OSSL_PARAM_set_uint(p, EVP_CIPH_CTR_MODE))
		return 0;
	return 1;
}

/* The get_params entry points. OSSL's get_params callback gets only the
 * params, so each key size needs its own function. */
static int
aes_mt_get_params_256(OSSL_PARAM params[])
{
	return aes_mt_get_params(params, 32);
}

static int
aes_mt_get_params_192(OSSL_PARAM params[])
{
	return aes_mt_get_params(params, 24);
}

static int
aes_mt_get_params_128(OSSL_PARAM params[])
{
	return aes_mt_get_params(params, 16);
}

/* Parameters that libcrypto can get from this implementation */
static const OSSL_PARAM *
aes_mt_gettable_params(void *provctx)
{
	return cipher_get_param_table;
}

/* Context parameters that libcrypto can get from a cipher context */
static const OSSL_PARAM *
aes_mt_gettable_ctx_params(void *cctx, void *provctx)
{
	return ctx_get_param_table;
}

/* Report a cipher context's key length in bytes. */
static int
aes_mt_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
	struct aes_mt_ctx_st *ctx = vctx;
	OSSL_PARAM *p;

	if (ctx == NULL)
		return 0;

	/* the field is stored in bits (see aes_mt_newctx). The OSSL keylen
	 * param is in bytes. */
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
	if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->keylen / 8))
		return 0;
	return 1;
}

/* Parameters that libcrypto can send to this implementation */
static const OSSL_PARAM *
aes_mt_settable_ctx_params(void *cctx, void *provctx)
{
	return cipher_set_param_table;
}

/* Accept a key length only if it matches the cipher's. Any other value
 * raises AES_MT_BAD_KEYLEN. */
static int
aes_mt_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
	struct aes_mt_ctx_st *ctx = vctx;
	const OSSL_PARAM *p;
	size_t keylen;

	if (ctx == NULL)
		return 0;

	p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_KEYLEN);
	if (p != NULL) {
		if (!OSSL_PARAM_get_size_t(p, &keylen))
			return 0;
		/* the key length is fixed by the cipher, as in OpenSSL's
		 * own AES ciphers. The param is in bytes, the field in bits. */
		if (keylen * 8 != (size_t)ctx->keylen) {
			ERR_raise(ERR_HANDLE(ctx), AES_MT_BAD_KEYLEN);
			return 0;
		}
	}
	return 1;
}

#endif /* WITH_OPENSSL3 */
