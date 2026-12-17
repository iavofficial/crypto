/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 ********************************************************************************/

#include "score/crypto/types/common.hpp"

#include <gtest/gtest.h>

#include <cstdint>

namespace
{

TEST(CryptoResourceIdTest, DefaultsToUnassignedResourceId)
{
    const score::crypto::CryptoResourceId resource{};
    EXPECT_EQ(resource.id, score::crypto::kInvalidCryptoResourceId);
    EXPECT_EQ(score::crypto::kInvalidCryptoResourceId, std::uint64_t{0U});
}

TEST(CryptoResourceTypeTest, SharedSecretPreservesExistingResourceTypeValues)
{
    using Type = score::crypto::ResourceType;
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kProvider), 0U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kKeySlot), 1U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kCertSlot), 2U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kCertificateTrustStore), 3U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kKey), 4U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kCertificate), 5U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kSecureObject), 6U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kDataObject), 7U);
    EXPECT_EQ(static_cast<std::uint8_t>(Type::kSharedSecret), 8U);
}

}  // namespace
