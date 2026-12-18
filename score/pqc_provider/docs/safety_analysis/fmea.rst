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


FMEA (Failure Modes and Effects Analysis)
=========================================

.. document:: PQC Provider FMEA
   :id: doc__pqc_provider_fmea
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__sw_component_fmea
   :tags: pqc_provider

Failure modes for review
------------------------

The following examples describe observable behavior at the C interface.
They are inputs to a system-level review of the QM component.

.. list-table:: Operation outcomes
   :header-rows: 1

   * - Condition
     - Effect at the interface
     - Verification
   * - Insufficient output capacity
     - The caller receives ``PqcProviderStatusBufferTooSmall``.
     - FFI tests supply undersized buffers.
   * - Incompatible key family
     - The operation returns ``PqcProviderStatusInvalidArgument``.
     - FFI tests use a handle from the other algorithm family.
   * - Backend key generation fails
     - The caller receives ``PqcProviderStatusCryptoFailure`` and no usable key.
     - Review the error path in ``src/ffi.cpp``. The functional tests do not force this failure.

An invalid signature is an expected verification outcome. The daemon
returns a negative verification result to the caller. An inability to
perform the operation requires separate error handling.
