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

load("@rules_foreign_cc//foreign_cc:defs.bzl", "cmake")

_ALGORITHMS = [
    "KEM_ml_kem_512",
    "KEM_ml_kem_768",
    "KEM_ml_kem_1024",
    "SIG_ml_dsa_44",
    "SIG_ml_dsa_65",
    "SIG_ml_dsa_87",
]

cmake(
    name = "liboqs",
    cache_entries = {
        "BUILD_SHARED_LIBS": "OFF",
        "CMAKE_INSTALL_LIBDIR": "lib",
        "CMAKE_POSITION_INDEPENDENT_CODE": "ON",
        "OQS_BUILD_ONLY_LIB": "ON",
        "OQS_DIST_BUILD": "OFF",
        "OQS_MINIMAL_BUILD": ";".join(_ALGORITHMS),
        "OQS_OPT_TARGET": "generic",
        "OQS_USE_OPENSSL": "OFF",
    },
    lib_source = "@liboqs_source//:all",
    out_static_libs = ["liboqs.a"],
    # CMake installs links to the staged sources. Export regular headers so that
    # consumer actions have no dependency on the source archive in their sandbox.
    postfix_script = """
cp -RL "$$INSTALLDIR/include" "$$BUILD_TMPDIR/installed-include"
mv "$$INSTALLDIR/include" "$$BUILD_TMPDIR/original-include"
mv "$$BUILD_TMPDIR/installed-include" "$$INSTALLDIR/include"
""",
    visibility = ["//score/pqc_provider:__subpackages__"],
)
