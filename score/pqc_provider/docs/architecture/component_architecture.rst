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

The Crypto daemon routes ML-DSA operations through its sign and verify
handlers and ML-KEM operations through key management. The backend provides
synchronous calls. The daemon retains responsibility for permission checks
and the mapping of backend status codes to Crypto API results.

Static Architecture
-------------------

.. comp:: PQC Provider
   :id: comp__pqc_provider
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: feat__crypto

.. comp_arc_sta:: PQC Provider Static View
   :id: comp_arc_sta__pqc_provider__sv
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :belongs_to: comp__pqc_provider
   :fulfils: comp_req__pqc_provider__key_generation, comp_req__pqc_provider__public_key, comp_req__pqc_provider__capacity, comp_req__pqc_provider__length, comp_req__pqc_provider__family, comp_req__pqc_provider__destroy

   The daemon links the C++ adapter and includes the public C header.
   The adapter declares ``//third_party/liboqs:liboqs`` as an implementation
   dependency. Only the provider package and its subpackages can use this
   alias from outside the third-party package.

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
   :fulfils: comp_req__pqc_provider__sign, comp_req__pqc_provider__verify, comp_req__pqc_provider__invalid_signature, comp_req__pqc_provider__encapsulate, comp_req__pqc_provider__decapsulate

   * For signing, the daemon passes a generated key handle. Verification
     accepts either the handle or an imported public key. The daemon maps
     an invalid signature to a completed verification with result ``false``.
   * For encapsulation, the daemon supplies the recipient's public key.
     Decapsulation uses the recipient's handle and the ciphertext.
     The daemon wraps each resulting shared secret in a key handler.

Interfaces
----------

.. real_arc_int:: PQC Provider C ABI
   :id: real_arc_int__pqc_provider__c_abi
   :version: 1
   :security: YES
   :safety: QM
   :status: valid
   :language: cpp

   The C++ adapter exports functions with C linkage. The declarations in ``score/pqc_provider/include/pqc_provider_ffi.h``
   define the algorithm identifiers, status codes and opaque key type.
   The :doc:`../detailed_design/detailed_design_example` describes ownership
   and the call sequence.
