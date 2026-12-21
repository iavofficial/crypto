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

.. _pqc_provider_component:

PQC Provider Component
######################

.. note:: Document header

.. document:: PQC Provider Component
   :id: doc__pqc_provider
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__cmpt_request
   :tags: pqc_provider

Abstract
========

The PQC Provider implements post-quantum operations for the Crypto daemon.
The daemon calls a C interface implemented in C++ and backed by liboqs 0.16.0.
Applications use the Crypto API. The daemon owns key permissions, routing and
the lifetime of the key handlers.

Specification
=============

.. list-table:: Supported parameter sets
   :header-rows: 1

   * - Family
     - Parameter sets
     - Operations
   * - ML-DSA
     - ML-DSA-44, ML-DSA-65, ML-DSA-87
     - Generate a key pair, export the public key, sign and verify
   * - ML-KEM
     - ML-KEM-512, ML-KEM-768, ML-KEM-1024
     - Generate a key pair, export the public key, encapsulate and decapsulate

Rationale
=========

The adapter keeps liboqs types and implementation details behind
``include/pqc_provider_ffi.h``. Bazel fetches the release archive by SHA-256
and builds the selected portable C implementations. The build rules and
configuration live in ``third_party/liboqs``.

Backwards Compatibility
=======================

The daemon uses the C ABI declared in ``include/pqc_provider_ffi.h``.
Bazel consumers link ``//score/pqc_provider:pqc_provider_staticlib``.
The target provides a native library. Rust callers need bindings to the
C interface to use it.

Callers must check the returned status before using output buffers.
For example, ``PqcProviderStatusVerificationFailed`` indicates an invalid
signature, while ``PqcProviderStatusUnsupportedAlgorithm`` indicates that
the requested operation does not support the selected algorithm.

Security Impact
===============

The backend holds private key bytes until the caller destroys the handle.
The caller owns the output buffers, including shared secrets. The daemon
restricts generated shared secrets to key derivation and denies their export.
See :doc:`safety_analysis/aou_requirements_template` for caller obligations.

Safety Impact
=============

The component is designated QM. The process and complexity assessment
is pending. See :doc:`component_classification`.

License Impact
==============

The adapter is licensed under Apache-2.0. The repository's
``THIRD_PARTY_NOTICES`` and ``third_party/liboqs/LICENSE.txt`` describe
the upstream licensing terms and exceptions.

How to Test
===========

Run the C interface tests and the direct library tests on Linux from the
repository root.

.. code-block:: bash

   bazel test --config=x86_64-linux //score/pqc_provider/tests:ffi_test
   bazel test --config=x86_64-linux //score/pqc_provider/tests/liboqs:liboqs_test

The first target checks the adapter contract. The second exercises liboqs
directly. Both use the same library, so successful round trips alone do
not establish conformance to FIPS 203 or FIPS 204.

Component Detail Information
============================

.. toctree::
   :maxdepth: 1

   architecture/index
   detailed_design/index
   requirements/index
   safety_analysis/dfa
   safety_analysis/fmea
   safety_analysis/aou_requirements_template
   component_classification
