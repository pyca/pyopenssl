from __future__ import annotations

import os

import pretend
import pytest

from OpenSSL import _util
from OpenSSL._conditional import CONDITIONAL_NAMES
from OpenSSL._util import ffi, lib
from OpenSSL.crypto import FILETYPE_PEM, Error, load_privatekey
from OpenSSL.SSL import OPENSSL_VERSION, SSLeay_version

from .conftest import is_awslc

_version = SSLeay_version(OPENSSL_VERSION)
is_boringssl = b"BoringSSL" in _version
is_libressl = b"LibreSSL" in _version

# An RSA key encrypted with pbeWithSHA1And40BitRC2-CBC, the password is "x".
# In OpenSSL 3+ RC2 is only available from the legacy provider.
rc2_encrypted_key_pem = b"""\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIE6jAcBgoqhkiG9w0BDAEGMA4ECFsrGwYtw5rqAgIIAASCBMjI3+9HJKNCDZ+h
3NK/gmKd7EnjLW8yxz93F8N0ReB8R7M9SdTXBUxyulS5v9TnOflnaniBHbkQk1kb
Dz6D4AYeTWVcwkrcDvRi4Kgk4QB1YAgf/uiXQ39ZkjpyXpUyQKosDYG5JLCPaUm4
p4jhsnaOwS+QheEUbCXDSf5cnyu4vMbxNJcLxrFJ1fFDAZe5VVmttrLrgFGVeWjA
I93RqbDn3+QrAoIoLKeRYPcp8JDboyreMNDnB1Z00gFQ7T4tRQHema1CYfFQnlJ3
IhHW2aaXNdm8U8eEaAw0P8TR5nBN2O8J9Jt7n2rOvYiNGBzE7yJSYaLurk6ioYSN
ZSubyadqTAlLh7bZ+Q2Uvn1Husvs8Sz0aoPuVVpELYHH3OMpXNsl83H82eVC1Ba3
MBiIninclCwmERtLMkQH9i1I5qXdGZiz84Lf6pmh2/9bOi9g6rsdJHfyCg5inG06
D1mEMcdP0rSOwDDuBO/cl1fdH/Udeat/Ai9tUZnRATaGhV3nqZ/DP5WCxrxSgB9P
Xa9phXo5jm4wU4806fP12lGcCGTyRplr181xfAEOsGUlGZLY35+IqyCw/pFQ1J/y
SyaLO7Fh/HmMw1P79ePyXBuIKpi2T5V3hlGZyMfJEkMaYwduLH6d0VZZ19FZc3Tr
+YDG70x6OKqQxdYm9njb87DX6RzTfXc0uRrwl2djb0RePHElE2QkFDdnFybVHtWP
O92YfGTW3t8ewyTdjl/GBdDcw28UjxeGw3jv/p84d2tT81vjfsJBJc/NvvCdayjk
5bFFzBjF2bBBGsCTvMo/mmJdWT5J+UN9C3V5ZmDbFiRry7WjZ2xSgHzIjIyY7YQf
mVwjUO4kFbqerZYOqhn19W9oeqvjyM7x2NRe2sr5tIZm9cPXFfi7/GkjVVakAMkN
PMTkp62XVkIkBIIy7GzZnHAc5sK2mQ6n3HjleSGFd+0WUVv6YEseFmfiC6D10uI6
lpdMZk+zpH6F8N9RzKEYd1o8scmzyAY8n2wnlYPsby6dkgolKBQn///eWX4gOiN7
A6zMjPVEHTM5LkBZpbe9G71dSDiz77DlvGrUgMNJTJYgVuzRP3lU4MkU6f02pyXe
xOzyDNCWDdGghqatpSmTMljsNxnkhV/5LSh0NrOR+ASn7qH/yFE+nHILVYI9/QFe
CRYhpDLVqsZJZvxWYzlvxYg76LgcrMAbVntjIYaInM1LkEavMuqhjA6fWbjNhNxN
D/CfURWpjFbLTnBoB72vTMyol09hoiz4DcHiJ7uy/9s6fZ5BfU7QP7bjMbSNga5A
n60Cf+4SMGdH3L9k6fOrqbuJljdP+Q+b6BG6pJ191yplRmRDcy9ryIAl+8g9yeF+
OF8SiOqyEHccfYRjaBLNgutMGMaigZN23b0wbYYB5GPn+k4ZpFtlU27dcs4vn1uZ
yzB1S2MXO929UpbABBv3Dy6qNUYM+qA+882z3xA6tQxT2cHdL6EDJafYQ2ExrMlG
yt8RU/7Odv/3POs4BQQ7kUpUwuM77bh8V0f/g3lbHdsmfcAW12HhE/yodAc1Imra
cribO5Jj+o4wLID+CFD/dOz966CZAiHM8P/XIIMVLM5xdTeNfmvv0YjlYRh64vjQ
cSrxGZcmmip8B7CIu/I=
-----END ENCRYPTED PRIVATE KEY-----
"""


class TestBindings:
    def test_ssl_ctx_options(self) -> None:
        # Test that we're properly handling 32-bit unsigned on all platforms.
        # SSL_OP_ALL is 0 on BoringSSL, AWS-LC and recent LibreSSL
        if not (is_boringssl or is_awslc or is_libressl):
            assert lib.SSL_OP_ALL > 0
        ctx = lib.SSL_CTX_new(lib.TLS_method())
        assert ctx != ffi.NULL
        ctx = ffi.gc(ctx, lib.SSL_CTX_free)
        current_options = lib.SSL_CTX_get_options(ctx)
        resp = lib.SSL_CTX_set_options(ctx, lib.SSL_OP_ALL)
        expected_options = current_options | lib.SSL_OP_ALL
        assert resp == expected_options
        assert lib.SSL_CTX_get_options(ctx) == expected_options

    def test_ssl_options(self) -> None:
        # Test that we're properly handling 32-bit unsigned on all platforms.
        ctx = lib.SSL_CTX_new(lib.TLS_method())
        assert ctx != ffi.NULL
        ctx = ffi.gc(ctx, lib.SSL_CTX_free)
        ssl = ffi.gc(lib.SSL_new(ctx), lib.SSL_free)
        current_options = lib.SSL_get_options(ssl)
        resp = lib.SSL_set_options(ssl, lib.SSL_OP_ALL)
        expected_options = current_options | lib.SSL_OP_ALL
        assert resp == expected_options
        assert lib.SSL_get_options(ssl) == expected_options

    def test_conditional_removal(self) -> None:
        class FakeLib:
            HAS_A = 1
            HAS_B = 0
            a = 1
            b = 2
            c = 3

            def __dir__(self) -> list[str]:
                return ["HAS_A", "HAS_B", "a", "b", "c"]

        conditional = _util._build_conditional_library(
            FakeLib(), {"HAS_A": lambda: ["a"], "HAS_B": lambda: ["b"]}
        )
        assert conditional.a == 1
        assert conditional.c == 3
        with pytest.raises(AttributeError):
            conditional.b

    def test_conditional_names_exist(self) -> None:
        # A name can have more than one condition, it's only available if
        # they're all met.
        unavailable = set()
        for condition, names_cb in CONDITIONAL_NAMES.items():
            for name in names_cb():
                assert hasattr(lib._original_lib, name)
                if not getattr(lib, condition):
                    unavailable.add(name)

        for name in dir(lib._original_lib):
            assert hasattr(lib, name) == (name not in unavailable)


class TestProviders:
    def _lib(self, available: set[bytes]) -> pretend.stub:
        loaded: list[bytes] = []

        def load(ctx: object, name: bytes) -> object:
            loaded.append(name)
            return object() if name in available else ffi.NULL

        return pretend.stub(
            Cryptography_HAS_PROVIDERS=1,
            OSSL_PROVIDER_load=load,
            ERR_clear_error=lambda: None,
            loaded=loaded,
        )

    def test_not_supported(self) -> None:
        _util._load_providers(pretend.stub(Cryptography_HAS_PROVIDERS=0))

    @pytest.mark.parametrize("value", [None, "", "0"])
    def test_loads_legacy(
        self, monkeypatch: pytest.MonkeyPatch, value: str | None
    ) -> None:
        if value is None:
            monkeypatch.delenv("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", raising=False)
        else:
            monkeypatch.setenv("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", value)
        fake = self._lib({b"legacy", b"default"})
        _util._load_providers(fake)
        assert fake.loaded == [b"legacy", b"default"]

    def test_no_legacy(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", "1")
        fake = self._lib({b"legacy", b"default"})
        _util._load_providers(fake)
        assert fake.loaded == [b"default"]

    def test_legacy_unavailable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", raising=False)
        fake = self._lib({b"default"})
        with pytest.warns(UserWarning, match="legacy provider failed"):
            _util._load_providers(fake)
        assert fake.loaded == [b"legacy", b"default"]

    def test_default_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", "1")
        with pytest.raises(ImportError):
            _util._load_providers(self._lib(set()))

    @pytest.mark.skipif(
        not lib.Cryptography_HAS_PROVIDERS
        or lib.EVP_get_cipherbyname(b"rc2-40-cbc") == ffi.NULL,
        reason="Requires an OpenSSL with providers and RC2",
    )
    def test_legacy_encrypted_key(self) -> None:
        try:
            key = load_privatekey(FILETYPE_PEM, rc2_encrypted_key_pem, b"x")
        except Error:
            opted_out = os.environ.get("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", "0")
            if (
                opted_out not in ("", "0")
                or lib.OSSL_PROVIDER_load(ffi.NULL, b"legacy") == ffi.NULL
            ):
                lib.ERR_clear_error()
                pytest.skip("Requires OpenSSL's legacy provider")
            raise
        assert key.check()
