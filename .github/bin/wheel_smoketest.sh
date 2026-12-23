#!/bin/bash
# Install the wheel in wheelhouse/ and verify basic functionality.
#
# Usage: wheel_smoketest.sh <python path or version>
set -e
set -x

uv venv --python="$1" .venv-smoketest
# Require a wheel for cryptography, so that we find out if we're building for a
# platform or ABI that it doesn't have one for.
uv pip install --python .venv-smoketest --only-binary cryptography wheelhouse/*.whl

uv run --no-project --python .venv-smoketest python -m OpenSSL.debug
uv run --no-project --python .venv-smoketest python - <<'EOF'
from OpenSSL import SSL
from OpenSSL._util import ffi, lib

compiled = ffi.string(lib.OPENSSL_VERSION_TEXT)
linked = SSL.SSLeay_version(SSL.SSLEAY_VERSION)
assert compiled == linked, (compiled, linked)
# Fails with a warning if the legacy provider isn't built in.
assert lib.OSSL_PROVIDER_load(ffi.NULL, b"legacy") != ffi.NULL
SSL.Connection(SSL.Context(SSL.TLS_METHOD), None)
EOF
