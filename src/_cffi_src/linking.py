# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

"""
Work out how to compile and link against OpenSSL.

This is controlled by the same environment variables that building
cryptography uses:

* ``OPENSSL_DIR``: The prefix of an OpenSSL installation.
* ``OPENSSL_LIB_DIR`` and ``OPENSSL_INCLUDE_DIR``: Override the library and
  include directories, for installations with an unusual layout.
* ``OPENSSL_STATIC``: Set to ``1`` to link OpenSSL statically.

If no location is given we ask ``pkg-config``, then (on macOS) Homebrew, and
finally rely on the compiler's default search paths.
"""

from __future__ import annotations

import os
import pathlib
import shlex
import subprocess
import sys
import sysconfig
from typing import Any


def _run(*args: str) -> str | None:
    try:
        return subprocess.run(
            args, check=True, capture_output=True, text=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _find_library(
    lib_dirs: list[pathlib.Path], candidates: list[str]
) -> pathlib.Path:
    for lib_dir in lib_dirs:
        for candidate in candidates:
            path = lib_dir / candidate
            if path.is_file():
                return path
    raise RuntimeError(
        f"Could not find any of {candidates} in "
        f"{[str(d) for d in lib_dirs]}. OPENSSL_STATIC=1 requires OPENSSL_DIR "
        "(or OPENSSL_LIB_DIR) to point to a static build of OpenSSL."
    )


def _find_openssl() -> tuple[list[pathlib.Path], list[pathlib.Path]]:
    """
    Returns the ``(include_dirs, lib_dirs)`` the user asked for (or Homebrew's
    on macOS). They're empty if there's no specific location to use.
    """
    prefix = os.environ.get("OPENSSL_DIR")
    include_dir = os.environ.get("OPENSSL_INCLUDE_DIR")
    lib_dir = os.environ.get("OPENSSL_LIB_DIR")

    if (
        not (prefix or include_dir or lib_dir)
        and sys.platform == "darwin"
        and _run("pkg-config", "--exists", "openssl") is None
    ):
        prefix = _run("brew", "--prefix", "openssl@3")

    include_dirs = []
    lib_dirs = []
    if include_dir:
        include_dirs.append(pathlib.Path(include_dir))
    elif prefix:
        include_dirs.append(pathlib.Path(prefix, "include"))
    if lib_dir:
        lib_dirs.append(pathlib.Path(lib_dir))
    elif prefix:
        lib_dirs.extend(
            path
            for path in (
                pathlib.Path(prefix, "lib64"),
                pathlib.Path(prefix, "lib"),
            )
            if path.is_dir()
        )
    return include_dirs, lib_dirs


def _is_boringssl(include_dirs: list[pathlib.Path]) -> bool:
    # AWS-LC also defines OPENSSL_IS_BORINGSSL
    for include_dir in include_dirs:
        path = include_dir / "openssl" / "base.h"
        if path.is_file():
            contents = path.read_text(encoding="utf-8")
            return (
                "OPENSSL_IS_BORINGSSL" in contents
                and "OPENSSL_IS_AWSLC" not in contents
            )
    return False


def get_extension_kwargs() -> dict[str, Any]:
    """
    Returns the keyword arguments for the setuptools ``Extension``.
    """
    static = os.environ.get("OPENSSL_STATIC", "0") == "1"
    include_dirs, lib_dirs = _find_openssl()

    define_macros: list[tuple[str, str | None]] = []
    libraries: list[str] = []
    extra_objects: list[str] = []
    extra_compile_args: list[str] = []
    extra_link_args: list[str] = []

    if sys.platform == "win32":
        define_macros.append(("WIN32_LEAN_AND_MEAN", None))
        # Python.h doesn't set this on the Windows free-threaded build
        # see https://github.com/python/cpython/issues/127294
        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            define_macros.append(("Py_GIL_DISABLED", "1"))

        if static:
            for name in ["ssl", "crypto"]:
                candidates = [f"lib{name}_static.lib", f"lib{name}.lib"]
                extra_objects.append(str(_find_library(lib_dirs, candidates)))
        else:
            libraries += ["libssl", "libcrypto"]
        libraries += ["advapi32", "crypt32", "gdi32", "user32", "ws2_32"]
    else:
        if static:
            for name in ["ssl", "crypto"]:
                extra_objects.append(
                    str(_find_library(lib_dirs, [f"lib{name}.a"]))
                )
            if sys.platform.startswith("linux"):
                libraries += ["dl", "pthread"]
        elif not (include_dirs or lib_dirs):
            cflags = _run("pkg-config", "--cflags", "openssl")
            ldflags = _run("pkg-config", "--libs", "openssl")
            if cflags is not None and ldflags is not None:
                extra_compile_args += shlex.split(cflags)
                extra_link_args += shlex.split(ldflags)
            else:
                libraries += ["ssl", "crypto"]
        else:
            libraries += ["ssl", "crypto"]

        if _is_boringssl(include_dirs):
            # BoringSSL is partly written in C++
            libraries.append("c++" if sys.platform == "darwin" else "stdc++")

        # Only export the module's init function. There are frequently several
        # copies of OpenSSL in a process (such as the ones used by cryptography
        # and by Python's ssl module) and they must not be able to resolve to
        # each other's symbols, or to the placeholders that our bindings define
        # for functions that OpenSSL doesn't have.
        extra_compile_args.append("-fvisibility=hidden")
        if sys.platform == "darwin":
            # Leave room for tools (such as Homebrew) which rewrite dylib paths
            # after installation.
            extra_link_args.append("-Wl,-headerpad_max_install_names")
        else:
            extra_link_args.append("-Wl,--exclude-libs,ALL")

    kwargs: dict[str, Any] = {
        "define_macros": define_macros,
        "include_dirs": [str(d) for d in include_dirs],
        "library_dirs": [str(d) for d in lib_dirs],
        "libraries": libraries,
        "extra_objects": extra_objects,
        "extra_compile_args": extra_compile_args,
        "extra_link_args": extra_link_args,
    }
    if sys.implementation.name != "cpython":
        # cffi asks for the limited API by default. PyPy doesn't have one, and
        # on Windows that gives the extension a file name that PyPy won't
        # import.
        kwargs["py_limited_api"] = False
    return kwargs
