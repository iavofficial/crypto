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

Assumptions of Use
==================

The daemon integrates the backend through the C interface. The following
assumptions are maintained in :doc:`../requirements/requirements`.

* :need:`aou_req__pqc_provider__c_abi` defines the integration boundary.
* :need:`aou_req__pqc_provider__lifetime` assigns responsibility for releasing handles.
* :need:`aou_req__pqc_provider__buffers` defines how the caller supplies buffer sizes.
* :need:`aou_req__pqc_provider__platform_random` identifies the platform dependency.
