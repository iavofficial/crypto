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


DFA (Dependent Failure Analysis)
================================

.. document:: PQC Provider DFA
   :id: doc__pqc_provider_dfa
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__sw_component_dfa
   :tags: pqc_provider

Shared dependencies
-------------------

ML-DSA and ML-KEM share the liboqs build configuration, the operating
system random source and the daemon process. A failure of a shared
dependency can affect both families. Separate algorithm tests alone
cannot establish independence.

The component is designated QM. Assessment of the effects on dependent
functions remains open for the integrating system. See
:need:`aou_req__pqc_provider__platform_random`.
