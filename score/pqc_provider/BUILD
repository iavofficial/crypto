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

load("@rules_cc//cc:defs.bzl", "cc_library")

cc_library(
    name = "pqc_provider_ffi_headers",
    hdrs = ["include/pqc_provider_ffi.h"],
    includes = ["include"],
    visibility = ["//visibility:public"],
)

cc_library(
    name = "pqc_provider_staticlib",
    srcs = ["src/ffi.cpp"],
    visibility = ["//visibility:public"],
    deps = [":pqc_provider_ffi_headers"],
    implementation_deps = ["//third_party/liboqs:liboqs"],
)

test_suite(
    name = "pqc_provider_tests",
    tests = ["//score/pqc_provider/tests:ffi_test"],
)
