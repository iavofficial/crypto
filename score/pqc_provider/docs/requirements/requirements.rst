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

PQC Provider Requirements
#########################

.. document:: PQC Provider Requirements
   :id: doc__pqc_provider_requirements
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__requirements_comp[version==1]
   :tags: pqc_provider

Scope
=====

These requirements cover the C interface for ML-DSA-44, ML-DSA-65,
ML-DSA-87, ML-KEM-512, ML-KEM-768 and ML-KEM-1024. The daemon manages
application permissions and key slots.

Functional Requirements
-----------------------

.. comp_req:: Generate key pairs
   :id: comp_req__pqc_provider__key_generation
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   For each supported parameter set, the provider shall return an opaque handle to
   a newly generated key pair on successful generation.

.. comp_req:: Export public keys
   :id: comp_req__pqc_provider__public_key
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   The provider shall export the raw public key associated with a generated ML-DSA
   or ML-KEM handle.

.. comp_req:: Sign messages
   :id: comp_req__pqc_provider__sign
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   The provider shall produce an ML-DSA signature for the supplied message using
   the selected signing key.

.. comp_req:: Verify signatures
   :id: comp_req__pqc_provider__verify
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   The provider shall verify ML-DSA signatures using either a generated key handle
   or a raw public key for the selected parameter set.

.. comp_req:: Report invalid signatures
   :id: comp_req__pqc_provider__invalid_signature
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   When verification completes with an invalid signature, the provider shall
   return ``PqcProviderStatusVerificationFailed``.

.. comp_req:: Encapsulate shared secrets
   :id: comp_req__pqc_provider__encapsulate
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   For a valid ML-KEM public key, the provider shall return a ciphertext and a
   shared secret.

.. comp_req:: Decapsulate shared secrets
   :id: comp_req__pqc_provider__decapsulate
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   For a ciphertext produced by encapsulation, the provider shall recover the same
   shared secret using the matching ML-KEM private key handle.

.. comp_req:: Report insufficient output capacity
   :id: comp_req__pqc_provider__capacity
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   When a required output buffer is too small for an otherwise valid request, the
   provider shall return ``PqcProviderStatusBufferTooSmall``.

.. comp_req:: Report output lengths
   :id: comp_req__pqc_provider__length
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   On success, the provider shall replace each supplied output capacity with the
   number of bytes written to that buffer.

.. comp_req:: Reject unsupported algorithms
   :id: comp_req__pqc_provider__family
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   When an operation receives an algorithm identifier from the other family, the
   provider shall return ``PqcProviderStatusUnsupportedAlgorithm``.

.. comp_req:: Release generated keys
   :id: comp_req__pqc_provider__destroy
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   On destruction of a generated key handle, the provider shall clear its private
   key storage before releasing that storage.

Assumptions of Use
------------------

.. aou_req:: Use the C interface
   :id: aou_req__pqc_provider__c_abi
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid

   The caller shall use the function declarations in ``pqc_provider_ffi.h`` and
   link ``//score/pqc_provider:pqc_provider_staticlib``.

.. aou_req:: Own the key handle
   :id: aou_req__pqc_provider__lifetime
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid

   The caller shall release each generated handle exactly once with
   ``pqc_provider_key_destroy`` after all operations using it have finished.

.. aou_req:: Supply output capacities
   :id: aou_req__pqc_provider__buffers
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid

   The caller shall initialize each output length to the available capacity of its
   corresponding buffer in bytes.

Environmental Requirements
--------------------------

.. aou_req:: Provide a platform random source
   :id: aou_req__pqc_provider__platform_random
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid
   :tags: environment

   The target environment shall provide an operating system random source
   supported by the configured liboqs build.

.. needextend:: "c.this_doc()"
   :+tags: pqc_provider
