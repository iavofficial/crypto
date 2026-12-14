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

Component Architecture Documentation
====================================

.. document:: PQC Provider Architecture
   :id: doc__pqc_provider_architecture
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__component_arch
   :tags: pqc_provider


Overview
--------

The PQC Provider integration connects the C++ crypto daemon to the Rust
post-quantum cryptography library through a C-compatible interface.
``PqcProviderBackendAdapter`` supplies the creation metadata used by the provider
factory to create and register the specialized PQC provider. Its
key-management, signing, and verification handlers call the Rust FFI entry
points.

The adapter advertises PQC Provider as ``SPECIALIZED``. During registration,
however, ``ScoreProviderFactory`` uses the configured ``providerType``;
therefore, the provider configuration must select ``SPECIALIZED``. The default
parser derives that value from the adapter metadata.

``ProviderManagerFactory`` filters entries through
``ProviderConstructionPolicy`` before invoking the provider factory and checks
required-provider availability. After registration, ``ProviderManager`` uses
``ProviderRoutingPolicy`` for category defaults, preference order, and
capability routing. Construction and runtime selection are separate policies.

The provider and routing skeleton is implemented. The Rust cryptographic entry
points are placeholders that return ``PqcProviderStatusUnsupportedAlgorithm``;
therefore, ML-DSA and ML-KEM operations currently produce no cryptographic
results.

Requirements Linked to Component Architecture
---------------------------------------------

.. needtable:: PQC Provider Component Requirements
   :style: table
   :types: comp_req
   :filter: "comp_req__pqc_provider__" in id
   :columns: title;id;status
   :colwidths: 45,40,15

Description
-----------

The integration contains the following architectural elements:

- ``PqcProviderBackendAdapter`` exposes creation metadata for the ``pqc_provider``
  backend. ``ScoreProviderFactory`` uses its creator when a configured provider
  entry selects ``pqc_provider`` as its implementation.
- ``PqcProvider`` owns the PQC Provider key factory and creates the
  operation-handler factory.
- The key-management, signing, and verification handlers translate daemon
  requests into calls to the PQC Provider C-compatible interface.
- ``pqc_provider_ffi.h`` and ``src/ffi.rs`` form the boundary between the C++
  daemon and Rust.
- The concrete ML-DSA and ML-KEM implementation behind the Rust FFI is not
  connected.

Design constraints:

- Keep the C-compatible interface stable across the C++ and Rust boundary.
- Register PQC Provider as a specialized provider for post-quantum algorithms.
- Keep Rust key representations hidden behind opaque handles.

Rationale Behind Architecture Decomposition
*******************************************

The decomposition follows registration, request-routing, and language
boundaries. The backend adapter isolates provider creation, while the provider
and its handlers adapt crypto-daemon requests to the stable C-compatible
interface. The FFI boundary keeps Rust implementation details out of the C++
daemon and allows a concrete PQC backend to be added without changing daemon
callers.

Static Architecture
-------------------

The static view describes the stable C-compatible boundary between the crypto
daemon and the Rust library. It covers the exported interface, shared status
and algorithm identifiers, and opaque key handles.

The :need:`mod__crypto_module` includes this component. Its internal
composition is recorded in ``consists_of`` below. All component entries belong
to the platform's :need:`feat__crypto` feature.

.. comp:: PQC Provider
   :id: comp__pqc_provider
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: feat__crypto
   :consists_of: comp__pqc_provider_backend_adapter,
      comp__pqc_provider_daemon_provider,
      comp__pqc_provider_c_abi,
      comp__pqc_provider_rust_ffi,
      comp__pqc_provider_pqc_backend

.. comp_arc_sta:: PQC Provider Static View
   :id: comp_arc_sta__pqc_provider__sv
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: comp__pqc_provider
   :fulfils: comp_req__pqc_provider__provide_c_abi,
      comp_req__pqc_provider__stable_status_codes,
      comp_req__pqc_provider__stable_algorithm_ids,
      comp_req__pqc_provider__opaque_key_handles

   .. needarch::
      :scale: 50
      :align: center

      {{ draw_component(need(), needs) }}

Dynamic Architecture
--------------------

.. comp_arc_dyn:: PQC Provider Dynamic View
   :id: comp_arc_dyn__pqc_provider__dv
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: comp__pqc_provider
   :fulfils: comp_req__pqc_provider__ml_dsa_operations,
      comp_req__pqc_provider__ml_kem_operations,
      comp_req__pqc_provider__algorithm_ids,
      comp_req__pqc_provider__pointer_lengths,
      comp_req__pqc_provider__protect_outputs,
      comp_req__pqc_provider__kem_output_buffers,
      comp_req__pqc_provider__verification_outcomes,
      comp_req__pqc_provider__key_handle_lifecycle

   The crypto daemon requests an operation handler. For SIGN and VERIFY,
   ``PqcProviderHandlerFactory`` validates that the requested algorithm is a
   supported PQC signature algorithm before creating the corresponding handler.
   KEM requests use the key-management handler, and
   ``PqcProviderKeyFactory`` validates the KEM algorithm.

   The selected handler translates the request into a call through
   ``pqc_provider_ffi.h`` to ``src/ffi.rs``. The current Rust entry point
   returns ``PqcProviderStatusUnsupportedAlgorithm`` before cryptographic processing
   because no concrete PQC implementation is connected.

Interfaces
----------

.. real_arc_int:: PQC Provider C-compatible interface
   :id: real_arc_int__pqc_provider__c_abi
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :language: cpp
   :fulfils: comp_req__pqc_provider__provide_c_abi,
      comp_req__pqc_provider__stable_status_codes,
      comp_req__pqc_provider__stable_algorithm_ids,
      comp_req__pqc_provider__opaque_key_handles

   The interface declares signature key generation, public-key export,
   signing, verification with a native handle or imported public-key bytes,
   KEM key generation, KEM public-key export,
   encapsulation, decapsulation, and key destruction. It exchanges stable
   status and algorithm identifiers and exposes keys through opaque handles.

Internal Components
-------------------

.. comp:: PQC Provider Backend Adapter
   :id: comp__pqc_provider_backend_adapter
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: feat__crypto

   Exposes the ``pqc_provider`` backend identifier and provider-creator callback.
   ``ScoreProviderFactory`` invokes the callback for a matching configured
   provider entry.

.. comp:: PQC Provider Daemon Provider
   :id: comp__pqc_provider_daemon_provider
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: feat__crypto

   Owns the PQC Provider key factory and creates handlers that route SIGN,
   VERIFY, and KEM-related key-management requests to the
   C-compatible interface.

.. comp:: PQC Provider C ABI Boundary
   :id: comp__pqc_provider_c_abi
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: feat__crypto

   Defines the public function signatures, status values, algorithm
   identifiers, and opaque key-handle type used across the C++ and
   Rust boundary.

.. comp:: PQC Provider Rust FFI Layer
   :id: comp__pqc_provider_rust_ffi
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: feat__crypto

   Exports the C-compatible symbols from Rust. Its cryptographic
   entry points currently return ``PqcProviderStatusUnsupportedAlgorithm``
   without performing cryptographic processing.

.. comp:: Planned PQC Provider PQC Backend
   :id: comp__pqc_provider_pqc_backend
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: feat__crypto

   Represents the concrete ML-DSA and ML-KEM implementation expected
   behind the Rust FFI. This backend is not connected in the current
   implementation.
