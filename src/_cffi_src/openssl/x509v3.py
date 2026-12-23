from __future__ import annotations

INCLUDES = """
#include <openssl/x509v3.h>
"""

TYPES = """
typedef ... GENERAL_NAMES;

/* Only include the one union element used by pyOpenSSL. */
typedef struct {
    int type;
    union {
        ASN1_IA5STRING *ia5;   /* rfc822Name, dNSName, */
                               /*   uniformResourceIdentifier */
    } d;
    ...;
} GENERAL_NAME;
"""

FUNCTIONS = """
"""

CUSTOMIZATIONS = """
"""
