from __future__ import annotations

INCLUDES = """
#include <openssl/rand.h>
"""

TYPES = """
"""

FUNCTIONS = """
void RAND_add(const void *, int, double);
int RAND_status(void);
"""

CUSTOMIZATIONS = """
"""
