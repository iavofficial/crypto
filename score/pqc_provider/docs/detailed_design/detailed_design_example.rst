..
   # *******************************************************************************
   # Copyright (c) 2026 Contributors to the Eclipse Foundation
   #
   # See the NOTICE file(s) distributed with this work for additional
   # information regarding copyright ownership.
   #
   # This program and the accompanying materials are made available under the
   # terms of the Apache License Version 2.0 which is available at
   # https://www.apache.org/licenses/LICENSE-2.0
   #
   # SPDX-License-Identifier: Apache-2.0
   # *******************************************************************************

PQC Provider Detailed Design
============================

.. document:: PQC Provider Detailed Design
   :id: doc__pqc_provider_detailed_design
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__sw_implementation
   :tags: pqc_provider

Units and dependencies
----------------------

.. uml:: dd_example_ex_sta.puml

The header ``include/pqc_provider_ffi.h`` declares ten C functions.
``src/ffi.cpp`` maps the six algorithm identifiers to liboqs methods.
The private key handle stores the algorithm, key family and key bytes.
Each operation owns its temporary liboqs method object through a C++
smart pointer with the corresponding liboqs deleter.

Key ownership
-------------

Generation transfers the completed handle to the caller. The daemon key
handler owns it until release. Export copies only the public key into
caller-provided memory. An exported public key remains usable after the
original handle is destroyed.

.. uml:: dd_example_ex_dyn.puml

The key handle destructor clears the private key bytes with
``OQS_MEM_cleanse``. For ML-KEM the caller also owns the buffer that
receives the shared secret. Destroying the handle does not clear that buffer.

Return values
-------------

The caller passes buffer capacities in bytes. A successful call replaces
each capacity with the actual output length. Callers consume outputs only
after ``PqcProviderStatusOk``.

.. list-table:: Selected status codes
   :header-rows: 1

   * - Status
     - Example
   * - ``PqcProviderStatusInvalidArgument``
     - A signing call receives a KEM handle.
   * - ``PqcProviderStatusUnsupportedAlgorithm``
     - Signature key generation requests an ML-KEM algorithm.
   * - ``PqcProviderStatusBufferTooSmall``
     - The signature buffer has insufficient capacity.
   * - ``PqcProviderStatusVerificationFailed``
     - The signature does not verify for the supplied message.
   * - ``PqcProviderStatusCryptoFailure``
     - The backend cannot create a method object or generate a key pair.

Verification evidence
---------------------

* ``tests/ffi_test.cpp`` checks numeric ABI values, supported parameter
  sets, output lengths, buffer capacities and status codes. It also
  verifies signatures with exported public keys after handle release.
* ``tests/liboqs/liboqs_test.cpp`` checks the native library directly.
* Daemon tests under ``score/crypto/src/daemon/provider/score_provider/pqc_provider/tests``
  cover handler initialization, key management, signing and verification.

The key release test observes the call to the deleter. Review the
destructor to confirm that it clears private key storage.
