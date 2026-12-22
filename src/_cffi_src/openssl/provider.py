# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

INCLUDES = """
#if !CRYPTOGRAPHY_IS_LIBRESSL && !CRYPTOGRAPHY_IS_BORINGSSL && \
    !CRYPTOGRAPHY_IS_AWSLC
#include <openssl/provider.h>
#endif
"""

TYPES = """
static const long Cryptography_HAS_PROVIDERS;

typedef ... OSSL_PROVIDER;
"""

FUNCTIONS = """
/* The first argument is an OSSL_LIB_CTX *, but we only ever use the default
   one. */
OSSL_PROVIDER *OSSL_PROVIDER_load(void *, const char *);
"""

CUSTOMIZATIONS = """
#if CRYPTOGRAPHY_IS_LIBRESSL || CRYPTOGRAPHY_IS_BORINGSSL || \
    CRYPTOGRAPHY_IS_AWSLC
static const long Cryptography_HAS_PROVIDERS = 0;
typedef void OSSL_PROVIDER;
OSSL_PROVIDER *(*OSSL_PROVIDER_load)(void *, const char *) = NULL;
#else
static const long Cryptography_HAS_PROVIDERS = 1;
#endif
"""
