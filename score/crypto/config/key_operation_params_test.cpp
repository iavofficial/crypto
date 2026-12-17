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

#include "score/crypto/config/key_operation_params.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/types/common.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <variant>

namespace
{
namespace common = score::crypto::daemon::common;
constexpr common::ProviderId kProviderId{3U};

score::crypto::CryptoResourceId KeyId(std::uint64_t id)
{
    return {id, score::crypto::ResourceType::kKey, score::crypto::ResourcePersistence::kEphemeral, kProviderId};
}

TEST(KeyDerivationParamsTest, AcceptsKeysKeySlotsAndSharedSecretsAsSources)
{
    for (const score::crypto::ResourceType type : {score::crypto::ResourceType::kKey,
                                                   score::crypto::ResourceType::kKeySlot,
                                                   score::crypto::ResourceType::kSharedSecret})
    {
        score::crypto::CryptoResourceId source = KeyId(71U);
        source.type = type;
        score::crypto::DeriveKeyParams params{};
        params.SetSourceKey(source)
            .SetDerivedKeyAlgorithm("AES-256")
            .SetKdf(score::crypto::KdfParameters{}.SetKdfAlgorithm("HKDF-SHA256"));

        const score::Result<std::monostate> valid = params.Validate();
        EXPECT_TRUE(valid.has_value());

        source.id = score::crypto::kInvalidCryptoResourceId;
        params.SetSourceKey(source);
        const score::Result<std::monostate> missing_source = params.Validate();
        ASSERT_FALSE(missing_source.has_value());
        EXPECT_EQ(missing_source.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kInvalidArgument));
    }
}

TEST(KeyDerivationParamsTest, RejectsOtherResourceTypes)
{
    using Type = score::crypto::ResourceType;
    for (const Type type : {Type::kProvider,
                            Type::kCertSlot,
                            Type::kCertificateTrustStore,
                            Type::kCertificate,
                            Type::kSecureObject,
                            Type::kDataObject})
    {
        score::crypto::CryptoResourceId source = KeyId(71U);
        source.type = type;
        score::crypto::DeriveKeyParams params{};
        params.SetSourceKey(source).SetKdf(score::crypto::KdfParameters{}.SetKdfAlgorithm("HKDF-SHA256"));

        const score::Result<std::monostate> valid = params.Validate();
        ASSERT_FALSE(valid.has_value());
        EXPECT_EQ(valid.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kInvalidArgument));
    }
}

TEST(KeyDerivationParamsTest, SharedSecretValidationPreservesKdfErrors)
{
    score::crypto::CryptoResourceId source = KeyId(71U);
    source.type = score::crypto::ResourceType::kSharedSecret;
    score::crypto::DeriveKeyParams params{};
    params.SetSourceKey(source);
    const score::Result<std::monostate> missing_kdf = params.Validate();
    ASSERT_FALSE(missing_kdf.has_value());
    EXPECT_EQ(missing_kdf.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kInvalidArgument));

    const std::array<std::uint8_t, score::crypto::KdfParameters::kMaxSaltLength + 1U> salt{};
    score::crypto::KdfParameters kdf{};
    kdf.SetKdfAlgorithm("HKDF-SHA256").SetSalt(salt.data(), salt.size());
    params.SetKdf(kdf);
    const score::Result<std::monostate> truncated_kdf = params.Validate();
    ASSERT_FALSE(truncated_kdf.has_value());
    EXPECT_EQ(truncated_kdf.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kParamTruncated));
}

}  // namespace
