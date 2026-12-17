<!--
*******************************************************************************
Copyright (c) 2026 Contributors to the Eclipse Foundation

See the NOTICE file(s) distributed with this work for additional
information regarding copyright ownership.

This program and the accompanying materials are made available under the
terms of the Apache License Version 2.0 which is available at
https://www.apache.org/licenses/LICENSE-2.0

SPDX-License-Identifier: Apache-2.0
*******************************************************************************
-->

# liboqs

`MODULE.bazel` pins the upstream liboqs release and the SHA-256 hash of its
source archive. The Bazel target in this directory builds the upstream static
library using CMake. Its algorithm list enables ML-KEM-512/768/1024 and
ML-DSA-44/65/87. The target is visible to the PQC provider and its subpackages.

When updating liboqs, update the archive URL, version, commit reference and
checksum together. Check the enabled algorithms and the provider tests on the
supported platforms, and review the notices for any changed files or terms.

See [THIRD_PARTY_NOTICES](../../THIRD_PARTY_NOTICES) for the binary distribution
notice for `brg_endian.h`. The upstream README labels it BSD 3-Clause, while
the header carries Brian Gladman's original terms.
