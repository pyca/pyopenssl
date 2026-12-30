#!/bin/bash
# Install the wheel in wheelhouse/ and verify basic functionality.
#
# Usage: wheel_smoketest.sh <python path or version>
set -e
set -x

uv venv --python="$1" .venv-smoketest
uv pip install --python .venv-smoketest --only-binary cryptography wheelhouse/*.whl

uv run --no-project --python .venv-smoketest python -m OpenSSL.debug
uv run --no-project --python .venv-smoketest python - <<'EOF'
from OpenSSL import SSL

SSL.Connection(SSL.Context(SSL.TLS_METHOD), None)
EOF
