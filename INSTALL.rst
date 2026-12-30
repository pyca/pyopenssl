Installation
============

To install pyOpenSSL::

  $ pip install pyopenssl

If you are installing in order to *develop* on pyOpenSSL, move to the root directory of a pyOpenSSL checkout, and run::

  $ pip install -e .[test]


pyOpenSSL ships binary wheels, which include a copy of OpenSSL, for the same platforms as `cryptography <https://cryptography.io/en/latest/installation/>`_.
If there's no wheel for your platform, or you want to use your own OpenSSL, you'll need to build pyOpenSSL from source.


Building pyOpenSSL from source
------------------------------

Building pyOpenSSL requires a C compiler, and the headers for Python and OpenSSL.
For example, on Debian and Ubuntu::

  $ sudo apt-get install build-essential python3-dev libssl-dev pkg-config

On Fedora and RHEL::

  $ sudo dnf install gcc python3-devel openssl-devel pkg-config

And on macOS, with `Homebrew <https://brew.sh>`_::

  $ brew install openssl@3 pkg-config

Then::

  $ pip install --no-binary pyopenssl pyopenssl

The following environment variables control which OpenSSL is used:

``OPENSSL_DIR``
   The prefix of an OpenSSL installation. This is required on Windows.

``OPENSSL_INCLUDE_DIR`` and ``OPENSSL_LIB_DIR``
   The locations of the headers and libraries, if they aren't in the usual places under ``OPENSSL_DIR``.

``OPENSSL_STATIC``
   Set this to ``1`` to link OpenSSL statically. This requires the location to be set with the variables above.

pyOpenSSL and cryptography each use their own copy of OpenSSL, so they don't need to be built against the same one.


Supported OpenSSL Versions
--------------------------

pyOpenSSL supports the same OpenSSL releases, and LibreSSL, BoringSSL, and AWS-LC, as `cryptography does <https://cryptography.io/en/latest/installation/#supported-platforms>`_.

You can always find out the versions of pyOpenSSL, cryptography, and the linked OpenSSL by running ``python -m OpenSSL.debug``.


Documentation
-------------

The documentation is written in reStructuredText and built using Sphinx::

  $ cd doc
  $ make html
