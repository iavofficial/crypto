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

PQC Provider Integration Manual
===============================

.. document:: PQC Provider Integration Manual
   :id: doc__pqc_provider_integration_manual
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__training_path[version==1]
   :tags: pqc_provider

This manual explains how to configure and use the current PQC provider
skeleton and describes the limitations that integrators must consider.

Scope and Current Status
------------------------

The current implementation provides registration, provider selection, handler
routing, key-management integration, and a C/Rust FFI for ML-DSA and ML-KEM.

It is an integration skeleton, not a functional PQC implementation. The Rust
cryptographic entry points return ``PqcProviderStatusUnsupportedAlgorithm``; therefore,
key generation, signing, verification, encapsulation, and decapsulation do not
currently produce cryptographic results.

Provider Availability and Registration
--------------------------------------

The PQC Provider adapter is included in the active score-provider backend list. At
daemon startup, ``ScoreProviderConfig::ParseConfig()`` enumerates the linked
backends and, when no provider entries have been supplied, creates the
PQC Provider entry automatically with:

- provider implementation: ``pqc_provider``
- provider name: ``PQC_PROVIDER``
- default provider type: ``SPECIALIZED``

The current parser does not read these values from an external configuration
file. ``ScoreProviderFactory`` registers the provider using the values in the
generated or explicitly supplied entry.

``ProviderManagerFactory`` applies ``ProviderConstructionPolicy`` before
constructing providers. An empty construction policy allows every discovered
provider; a non-empty policy allows only listed provider names. Include
``PQC_PROVIDER`` when using an explicit list. Marking an entry as required makes
startup fail if that provider is not successfully registered.

``ProviderRoutingPolicy`` controls selection after registration, separately
from construction. Its category mappings, default preference order, and
capability rules determine which registered providers receive requests. The
default preference order contains ``HARDWARE`` and ``SOFTWARE``; it does not
select ``SPECIALIZED`` as the default category.

Provider Selection Limitation
-----------------------------

The public ``ProviderType`` API currently exposes default, hardware, software,
and preferred variants, but it does not expose a specialized-provider value.
Consequently, a client cannot explicitly select PQC Provider by provider type.
Daemon configuration can explicitly map ``CryptoProviderType::DEFAULT`` to
``PQC_PROVIDER`` through ``ProviderRoutingPolicy::SetDefaultProviderForType()``
or include ``SPECIALIZED`` in the default preference order. Capability routing
has separate preference and fallback rules. Registration alone does not
guarantee selection, and daemon-internal lookup by provider name or identifier
is separate from the public selection API.

Selecting PQC Provider as the daemon default does not provide classical
algorithms such as SHA-256 or HMAC. Use a provider that supports the algorithms
required by each client; the PQC FFI remains a placeholder even when selected.

Recognized Algorithms
---------------------

The routing and FFI interfaces recognize these algorithm identifiers:

- ``ML-DSA-44``, ``ML-DSA-65``, and ``ML-DSA-87`` for signatures
- ``ML-KEM-512``, ``ML-KEM-768``, and ``ML-KEM-1024`` for key encapsulation

Recognition means that the integration layer can validate and route the
identifier. It does not mean that the current Rust placeholder implements the
algorithm.

Build Integration
-----------------

PQC Provider is linked when both Bazel flags
``//score/crypto/src/backend:score_crypto_score_backend_enabled`` and
``//score/crypto/src/backend:score_crypto_score_pqc_provider_enabled`` are true.
Both flags are enabled by default.

The C declarations are provided by
``//score/pqc_provider:pqc_provider_ffi_headers``, and the Rust symbols are linked
from ``//score/pqc_provider:pqc_provider_staticlib``. The daemon provider target
depends on both targets.

.. _pqc_provider_runtime_status:

Expected Runtime Behavior
-------------------------

If a request reaches a current PQC Provider FFI entry point, it returns
``PqcProviderStatusUnsupportedAlgorithm``. The C++ integration maps this to a
daemon error according to the call path:

.. list-table:: Current FFI failure mapping
   :header-rows: 1
   :widths: 45,55

   * - Call path
     - Daemon result for ``PqcProviderStatusUnsupportedAlgorithm``
   * - Signature or KEM key generation
     - ``DaemonErrorCode::kUnsupportedAlgorithm``
   * - KEM encapsulation or decapsulation
     - ``DaemonErrorCode::kUnsupportedAlgorithm``
   * - Public-key export during key generation
     - ``DaemonErrorCode::kOperationFailed``
   * - Single-shot SIGN or VERIFY
     - ``DaemonErrorCode::kAlgorithmExecutionFailed``

Public-key export during key generation is reached only after successful key
creation, so the current placeholder generation prevents that path from being
reached. Input validation can reject a request before any FFI call.
Applications must treat every error as a failed operation and must not use an
output key, signature, ciphertext, or shared secret.

The SIGN and VERIFY handlers override only the single-shot operations.
Incremental update and finalization use the base-handler implementations and
return ``DaemonErrorCode::kUnsupportedOperation``. Streaming signatures are not
implemented in the current main branch.

``PqcProviderKeyFactory::ImportKey()`` can accept raw ML-DSA or ML-KEM public-key
bytes of the expected algorithm-specific size. It caches the bytes in a
``PqcProviderKeyHandler`` without creating a native handle or validating their
cryptographic correctness. Private-key import is not supported. Verification
with an imported public key calls ``pqc_provider_verify_public_key()`` and still
fails at the placeholder FFI boundary.

The placeholder functions do not dereference their input pointers or write to
output buffers. ``pqc_provider_key_destroy()`` is currently a no-op because no native key
objects are created.

FFI Usage Rules
---------------

Code that integrates directly with ``pqc_provider_ffi.h`` shall:

- treat ``pqc_provider_key_handle`` as opaque and never inspect its contents;
- release every successfully generated handle with ``pqc_provider_key_destroy()``;
- provide valid input pointers for every non-empty input;
- initialize each output-length value with the corresponding buffer capacity;
- use an output only after ``PqcProviderStatusOk`` and the returned length have been
  validated; and
- treat ``PqcProviderStatusVerificationFailed`` as an invalid signature, not as an
  internal execution failure.

These rules describe the stable interface contract intended for the future
backend as well as the C++ integration code.

.. _pqc_provider_test_targets:

Developer Verification
----------------------

Run the PQC Provider-specific tests with:

.. code-block:: bash

   bazel test //score/pqc_provider/tests:ffi_test \
     //score/crypto/src/daemon/provider/score_provider/pqc_provider/tests:pqc_provider_key_management_test \
     //score/crypto/src/daemon/provider/score_provider/pqc_provider/tests:pqc_provider_signature_test \
     //score/crypto/src/daemon/provider/score_provider/pqc_provider/tests:pqc_provider_verification_test \
     //score/crypto/src/daemon/provider/score_provider/pqc_provider/tests/integration_tests:pqc_provider_application_integration_test

These tests cover provider initialization, handler selection, key validation,
status mapping, and current placeholder behavior. They do not demonstrate
ML-DSA or ML-KEM cryptographic correctness.
