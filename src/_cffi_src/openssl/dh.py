from __future__ import annotations

INCLUDES = """
#include <openssl/dh.h>
"""

TYPES = """
typedef ... DH;
"""

FUNCTIONS = """
void DH_free(DH *);
"""

CUSTOMIZATIONS = """
"""
