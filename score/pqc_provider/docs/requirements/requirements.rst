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

This document specifies requirements for the PQC Provider Rust library
and its C-compatible interface, including interface compatibility,
status codes, algorithm identifiers, caller responsibilities, and
the build environment.

It records current implementation limitations separately from required
behavior. Provider registration and request routing within the crypto
daemon are outside the scope of this component requirements document.

.. _pqc_provider_parent_traceability:

Parent Requirement Traceability
-------------------------------

The ``derived_from`` links below refer to existing version-1 requirements of
:need:`feat__crypto`. They identify the higher-level intent refined by this
component. They do not establish implementation or verification coverage.

.. list-table:: Parent allocation and remaining gaps
   :header-rows: 1
   :widths: 30,35,35

   * - Component requirement
     - Existing parent intent
     - Allocation rationale or remaining gap
   * - :need:`comp_req__pqc_provider__provide_c_abi`
     - :need:`feat_req__crypto__pqc_readiness`
     - The component refines PQC readiness into a language-boundary contract.
       The feature requirement need not repeat the ABI details.
   * - :need:`comp_req__pqc_provider__stable_status_codes`
     - :need:`feat_req__crypto__error_handling`
     - Fixed status values refine consistent error reporting across the ABI.
   * - :need:`comp_req__pqc_provider__stable_algorithm_ids`
     - :need:`feat_req__crypto__algo_naming`;
       :need:`feat_req__crypto__flexible_api`
     - Shared identifiers preserve an unambiguous algorithm selection across
       the C++ and Rust boundary.
   * - :need:`comp_req__pqc_provider__opaque_key_handles`
     - :need:`feat_req__crypto__no_key_exposure`
     - Opaque handles keep the native key representation hidden from callers.
   * - :need:`comp_req__pqc_provider__protect_outputs`
     - No matching feature requirement identified.
     - Open: allocate the no-overflow and no-truncated-output contract.
   * - :need:`comp_req__pqc_provider__key_handle_lifecycle`
     - :need:`feat_req__crypto__api_lifecycle`;
       :need:`feat_req__crypto__key_deletion`
     - Handle destruction refines resource release and key deletion.
   * - :need:`comp_req__pqc_provider__verification_outcomes`
     - :need:`feat_req__crypto__sig_verification`;
       :need:`feat_req__crypto__error_handling`
     - Signature validity is distinguished from failure to execute verification.
   * - :need:`comp_req__pqc_provider__ml_dsa_operations`
     - :need:`feat_req__crypto__sig_creation`;
       :need:`feat_req__crypto__sig_verification`;
       :need:`feat_req__crypto__key_generation`;
       :need:`feat_req__crypto__pqc_readiness`
     - The component refines signature creation, verification, key generation,
       and PQC readiness into its ML-DSA operation and public-key contract.
   * - :need:`comp_req__pqc_provider__ml_kem_operations`
     - :need:`feat_req__crypto__key_generation`;
       :need:`feat_req__crypto__pqc_readiness`
     - The component refines PQC readiness and key generation into an ML-KEM
       operation contract. Review must confirm this allocation; the absence of
       matching low-level wording at feature level is not itself a gap.
   * - :need:`comp_req__pqc_provider__pointer_lengths`
     - No matching feature requirement identified.
     - Open: allocate required-pointer and pointer/length validation at the ABI.
   * - :need:`comp_req__pqc_provider__kem_output_buffers`
     - No matching feature requirement identified.
     - Open: allocate validation of both encapsulation output buffers before
       writing either result.
   * - :need:`comp_req__pqc_provider__algorithm_ids`
     - :need:`feat_req__crypto__flexible_api`;
       :need:`feat_req__crypto__error_handling`
     - Operation-specific algorithm selection must report unsupported identifiers.

The three requirements without an identified parent intentionally have no
``derived_from`` link. ``REQ_03_01`` remains open for those three allocations
until review identifies suitable feature parents or explicitly accepts the
documented gaps for this baseline.

The other nine allocations are proposed refinements of existing feature
requirements and require content review. A parent need not repeat every ABI
or algorithm detail of its component requirement. No new feature requirement
is introduced by this documentation PR.

Functional Requirements
-----------------------

.. comp_req:: Provide a C-compatible interface
   :id: comp_req__pqc_provider__provide_c_abi
   :version: 1
   :reqtype: Interface
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__pqc_readiness[version==1]
   :satisfied_by: comp__pqc_provider

   The PQC Provider component shall expose the functions declared in
   ``score/pqc_provider/include/pqc_provider_ffi.h`` through a C-compatible
   interface. The Rust implementation shall match the header's function
   names, parameter types, return types, and calling convention.

.. comp_req:: Preserve status code values
   :id: comp_req__pqc_provider__stable_status_codes
   :version: 1
   :reqtype: Interface
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__error_handling[version==1]
   :satisfied_by: comp__pqc_provider

   The PQC Provider component shall use identical status code names
   and numeric values in the Rust implementation and C header.
   The following values shall remain unchanged:

   - ``PqcProviderStatusOk`` = 0
   - ``PqcProviderStatusInvalidArgument`` = 1
   - ``PqcProviderStatusBufferTooSmall`` = 2
   - ``PqcProviderStatusUnsupportedAlgorithm`` = 3
   - ``PqcProviderStatusVerificationFailed`` = 4
   - ``PqcProviderStatusCryptoFailure`` = 5

.. comp_req:: Preserve algorithm identifier values
   :id: comp_req__pqc_provider__stable_algorithm_ids
   :version: 1
   :reqtype: Interface
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__algo_naming[version==1],
      feat_req__crypto__flexible_api[version==1]
   :satisfied_by: comp__pqc_provider

   The PQC Provider component shall use identical algorithm identifier
   names and numeric values in the Rust implementation and C header.
   The following values shall remain unchanged:

   - ``PqcProviderAlgorithmMlDsa44`` = 1
   - ``PqcProviderAlgorithmMlDsa65`` = 2
   - ``PqcProviderAlgorithmMlDsa87`` = 3
   - ``PqcProviderAlgorithmMlKem512`` = 10
   - ``PqcProviderAlgorithmMlKem768`` = 11
   - ``PqcProviderAlgorithmMlKem1024`` = 12

.. comp_req:: Keep key handles opaque
   :id: comp_req__pqc_provider__opaque_key_handles
   :version: 1
   :reqtype: Interface
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__no_key_exposure[version==1]
   :satisfied_by: comp__pqc_provider

   The PQC Provider component shall represent keys at the C-compatible
   interface through the opaque ``pqc_provider_key_handle`` type.
   The public C header shall not expose the internal representation
   of a key handle.

.. comp_req:: Protect caller-provided output buffers
   :id: comp_req__pqc_provider__protect_outputs
   :version: 1
   :reqtype: Interface
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   For cryptographic operations with an available implementation,
   each output-buffer length parameter shall specify the buffer
   capacity on input and the number of bytes written on success.

   The component shall not write beyond the supplied capacity.
   If the capacity is insufficient, it shall return
   ``PqcProviderStatusBufferTooSmall`` without producing a truncated
   cryptographic result.

.. comp_req:: Release resources when destroying a key
   :id: comp_req__pqc_provider__key_handle_lifecycle
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__api_lifecycle[version==1],
      feat_req__crypto__key_deletion[version==1]
   :satisfied_by: comp__pqc_provider

   For a valid key handle returned by successful key generation,
   ``pqc_provider_key_destroy()`` shall release all backend resources
   associated with that handle.

.. comp_req:: Distinguish signature verification outcomes
   :id: comp_req__pqc_provider__verification_outcomes
   :version: 1
   :reqtype: Interface
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__sig_verification[version==1],
      feat_req__crypto__error_handling[version==1]
   :satisfied_by: comp__pqc_provider

   When signature verification completes, ``pqc_provider_verify()`` and
   ``pqc_provider_verify_public_key()`` shall return ``PqcProviderStatusOk``
   for a valid signature and ``PqcProviderStatusVerificationFailed`` for an
   invalid signature.

   Both verification entry points shall return
   ``PqcProviderStatusVerificationFailed`` only when verification was
   performed and the signature was determined to be invalid.
   They shall not use this status when verification could not be
   performed.

.. comp_req:: Provide ML-DSA signature operations
   :id: comp_req__pqc_provider__ml_dsa_operations
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__sig_creation[version==1],
      feat_req__crypto__sig_verification[version==1],
      feat_req__crypto__key_generation[version==1],
      feat_req__crypto__pqc_readiness[version==1]
   :satisfied_by: comp__pqc_provider

   For supported ML-DSA algorithm identifiers, the PQC Provider
   component shall provide operations to generate a key pair,
   export its public key, sign a message, and verify a signature
   through the C-compatible interface.

.. comp_req:: Provide ML-KEM operations
   :id: comp_req__pqc_provider__ml_kem_operations
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__key_generation[version==1],
      feat_req__crypto__pqc_readiness[version==1]
   :satisfied_by: comp__pqc_provider

   For supported ML-KEM algorithm identifiers, the PQC Provider
   component shall provide operations to generate a key pair,
   export its public key, encapsulate a shared secret, and
   decapsulate a ciphertext through the C-compatible interface.

.. comp_req:: Validate pointer and length parameters
   :id: comp_req__pqc_provider__pointer_lengths
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   Before accessing memory, the PQC Provider component shall validate
   required pointer parameters. It shall also reject a null data
   pointer when its associated length is greater than zero.

   These invalid arguments shall result in
   ``PqcProviderStatusInvalidArgument``. The component shall not dereference
   a null pointer.

.. comp_req:: Validate all encapsulation output buffers before writing
   :id: comp_req__pqc_provider__kem_output_buffers
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__pqc_provider

   Before writing an ML-KEM encapsulation result, the PQC Provider
   component shall validate the capacities of both the ciphertext
   buffer and the shared-secret buffer.

   If either buffer is insufficient, the operation shall return
   ``PqcProviderStatusBufferTooSmall`` without producing a partial
   encapsulation result.

.. comp_req:: Reject unsupported algorithm identifiers
   :id: comp_req__pqc_provider__algorithm_ids
   :version: 1
   :reqtype: Functional
   :security: YES
   :safety: QM
   :status: valid
   :derived_from: feat_req__crypto__flexible_api[version==1],
      feat_req__crypto__error_handling[version==1]
   :satisfied_by: comp__pqc_provider

   Each operation that accepts an algorithm identifier shall verify
   that the identifier is supported for that operation.

   An unsupported identifier shall result in
   ``PqcProviderStatusUnsupportedAlgorithm`` and shall not cause key material
   or output buffers to be modified.

Current Implementation Status
-----------------------------

The Rust implementation exposes C-compatible entry points.
The C header and Rust library currently define matching entry-point
signatures, status codes, and algorithm identifiers. Existing Rust
tests verify the numeric enumeration values and confirm that the
placeholder operations return ``PqcProviderStatusUnsupportedAlgorithm``.

Key generation, public-key export, signing, signature verification,
and KEM encapsulation and decapsulation are currently placeholders
that return ``PqcProviderStatusUnsupportedAlgorithm``.

These entry points do not currently perform cryptographic operations
or produce cryptographic outputs. The ``pqc_provider_key_destroy()`` function
currently performs no action.

Assumption of Use Requirements
------------------------------

.. aou_req:: Integrate through the C-compatible interface
   :id: aou_req__pqc_provider__c_abi_integration
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid

   The integrating application shall include ``pqc_provider_ffi.h``
   corresponding to the linked PQC Provider library and shall call
   the library through its declared C-compatible interface.

.. aou_req:: Check status before using cryptographic outputs
   :id: aou_req__pqc_provider__check_operation_status
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid

   The integrating application shall check the status returned by
   each cryptographic operation. When the status is not
   ``PqcProviderStatusOk``, it shall not use output buffers or returned
   key handles as successful results of that operation.

.. aou_req:: Manage generated key handle ownership
   :id: aou_req__pqc_provider__key_handle_ownership
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid

   The integrating application shall release each successfully
   generated key handle exactly once through ``pqc_provider_key_destroy()``
   when it is no longer needed. It shall not use the handle after
   destruction.

Environmental Requirements
--------------------------

.. aou_req:: Build environment supports Rust 2021
   :id: aou_req__pqc_provider__rust2021_build_env
   :version: 1
   :reqtype: Process
   :security: YES
   :safety: QM
   :status: valid
   :tags: environment

   The integrating project shall provide a Bazel build environment
   with the Rust rules and toolchain needed to build the PQC Provider
   targets defined in ``score/pqc_provider/BUILD`` using Rust edition
   2021.

.. needextend:: "c.this_doc()"
   :+tags: pqc_provider
