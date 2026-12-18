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

Component Classification
========================

.. note:: Document header

.. document:: PQC Provider Component Classification
   :id: doc__pqc_provider_comp_class
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__sw_component_class
   :tags: pqc_provider

Assessment scope
----------------

The component is designated QM. The earlier assessment covered a single
constant-returning function. Its process and complexity ratings cannot
be applied to the C++ backend without review. The classification outcome
for the current implementation remains open.

Evidence for reassessment
-------------------------

.. list-table:: Review inputs
   :header-rows: 1

   * - Area
     - Evidence
   * - Requirements and design
     - :doc:`requirements/requirements`, :doc:`architecture/component_architecture`
       and :doc:`detailed_design/detailed_design_example`.
   * - Implementation
     - Ten C functions, two algorithm families, opaque key handles and caller-owned buffers.
   * - External dependency
     - The archive pin in ``MODULE.bazel`` and the build rules and configuration in ``third_party/liboqs``.
   * - Verification
     - C interface tests, direct liboqs tests and daemon tests. Review coverage
       for the revision being assessed.

Review the evidence for process uncertainty (P) and implementation
complexity (C) before assigning a new classification outcome (CLAS_OUT).
Record the review rationale and any resulting qualification activities.
