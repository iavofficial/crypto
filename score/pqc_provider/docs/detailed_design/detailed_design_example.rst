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

Detailed Design for Component: PQC Provider
===========================================

Description
-----------

The implementation spans the C++ PQC provider and the Rust FFI library.
The C++ units register the provider, select handlers, validate daemon requests,
manage key objects, and translate FFI status values into daemon errors.
``pqc_provider_ffi.h`` defines the language boundary, while ``src/ffi.rs``
exports its Rust symbols.

The registration and routing units are implemented. The Rust cryptographic
functions remain placeholders that return ``PqcProviderStatusUnsupportedAlgorithm``.

Design constraints:

- Keep the C ABI, status values, and algorithm identifiers stable.
- Keep provider-specific behavior behind the daemon's generic provider,
  handler, and key-management interfaces.
- Validate algorithms, key ownership, pointers, and output sizes before
  accepting operation results.
- Keep native key handles under single ownership and destroy them through
  ``pqc_provider_key_destroy()``.

Current unit split:

- ``backend/score_provider/pqc_provider/pqc_provider_backend_adapter.*``:
  exposes provider-creation metadata.
- ``pqc_provider.*`` and ``operations/factory/*``:
  initialize the provider and select operation handlers.
- ``operations/sign/*`` and ``operations/verify/*``:
  validate operation state and call the signature FFI functions.
- ``key_management/*``:
  manage key ownership and route key generation and KEM operations.
- ``include/pqc_provider_ffi.h``:
  declares the stable C-compatible interface.
- ``src/ffi.rs``:
  exports the Rust ABI symbols and currently contains placeholder operations.

Rationale Behind Decomposition into Units
*****************************************
The unit boundaries follow responsibility and language boundaries. The backend
adapter handles provider discovery, the provider and handler factory integrate
with daemon abstractions, operation handlers implement SIGN and VERIFY routing,
and the key-management units own keys and route KEM requests.

The C-compatible header separates the C++ units from the Rust FFI. This keeps
Rust representation details out of the daemon and provides a stable connection
point for the planned PQC implementation.

Static Diagrams for Unit Interactions
-------------------------------------

.. uml:: dd_example_ex_sta.puml

The unit dependency chain is:

``PqcProviderBackendAdapter`` → ``PqcProvider`` →
``PqcProviderHandlerFactory`` or ``PqcProviderKeyFactory`` →
operation-specific handler → ``pqc_provider_ffi.h`` → ``src/ffi.rs`` →
planned PQC backend.

The component architecture provides the static component view. The final
dependency in this chain is currently absent because the concrete PQC backend
is not connected.

Dynamic Design for SIGN and VERIFY
----------------------------------

The SIGN and VERIFY flow is:

1. The daemon requests a handler for a PQC signature algorithm.
2. ``PqcProviderHandlerFactory`` validates the algorithm and creates the
   corresponding handler.
3. The handler validates its key and operation inputs.
4. The handler calls ``pqc_provider_sign()`` or ``pqc_provider_verify()`` through
   the C ABI. An imported public key uses ``pqc_provider_verify_public_key()``.
5. The returned ``pqc_provider_status`` is translated into a daemon result.

For an imported public key, key management first stores the raw public bytes
in a ``PqcProviderKeyHandler`` without a native handle. The following sequence
shows that verification path with valid integration inputs:

.. uml:: dd_example_ex_dyn.puml

The current flow reaches step 4, where the Rust placeholder returns
``PqcProviderStatusUnsupportedAlgorithm``. No signature is generated or verified.
Both single-shot handlers map this FFI status to
``DaemonErrorCode::kAlgorithmExecutionFailed``. An invalid-signature status
would instead make VERIFY return ``false``; the placeholder cannot produce
that outcome. Incremental update and finalization remain inherited from the
base handlers and return ``DaemonErrorCode::kUnsupportedOperation``.

Dynamic Design for Key Generation and KEM
-----------------------------------------

The key-management flow is:

1. ``PqcProviderKeyFactory`` validates the requested PQC algorithm.
2. Key generation calls the ML-DSA or ML-KEM FFI generation function.
3. On success, the public key is exported and the native handle is wrapped in
   ``PqcProviderKeyHandler``.
4. Encapsulation validates a public ML-KEM key, allocates ciphertext and
   shared-secret buffers, and calls ``pqc_provider_kem_encapsulate()``.
5. Decapsulation validates a private ML-KEM handle and ciphertext, then calls
   ``pqc_provider_kem_decapsulate()``.
6. Successful shared secrets are wrapped in
   ``PqcProviderSharedSecretHandler``; failures are mapped to daemon errors.

Currently, key generation, public-key export, encapsulation, and decapsulation
return ``PqcProviderStatusUnsupportedAlgorithm`` at the Rust FFI boundary. No native
key or shared secret is produced.

FFI Representation
------------------

The Rust functions use ``extern "C"`` and ``#[no_mangle]`` so their exported
symbols and calling convention match ``pqc_provider_ffi.h``. The
``pqc_provider_status`` and ``pqc_provider_algorithm`` enums use ``#[repr(C)]`` with fixed
numeric values shared with the C declarations.

``pqc_provider_key_handle`` is opaque. C++ code may pass its pointer through
the defined interface but cannot access its Rust representation.

The current cryptographic entry points ignore their parameters and return
``PqcProviderStatusUnsupportedAlgorithm``. They do not dereference input pointers or
write output buffers. ``pqc_provider_key_destroy()`` is currently a no-op.

Ownership, Buffer, and Error Handling
-------------------------------------

A successful key-generation call is intended to transfer ownership of the
opaque key handle to C++. ``PqcProviderKeyHandler`` stores that handle and must
release it through ``pqc_provider_key_destroy()``. Its ``Release()`` method
clears the native handle and cached public-key bytes exactly once; the
destructor invokes that method as well.

Imported raw public keys contain only cached public-key bytes. Their import
permissions apply to public operations, and private-key permissions are set to
``KeyOperationPermission::kNone``. Import validates the format, algorithm, and
encoded length, but does not establish cryptographic validity.

SIGN borrows a native handle, while VERIFY borrows the key-handler pointer.
The owning key handler must remain alive and its material must remain available
for the operation. Binding an operation handler does not transfer key ownership.

Callers provide output buffers and their capacities to the FFI. The FFI reports
the produced length through the corresponding output-length pointer. Invalid
pointers, insufficient buffer capacity, unsupported algorithms, and internal
failures are represented by distinct ``pqc_provider_status`` values.
