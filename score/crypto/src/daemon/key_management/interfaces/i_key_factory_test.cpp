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

#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>
#include <variant>

namespace
{
namespace common = score::crypto::daemon::common;
namespace key_management = score::crypto::daemon::key_management;
using Error = common::DaemonErrorCode;
using Permission = score::crypto::KeyOperationPermission;

constexpr common::ProviderId kProviderId{3U};
constexpr std::string_view kAlgorithm{"ML-KEM-768"};

struct ReleaseState
{
    bool released{false};
};

class TestKeyHandler final : public key_management::IKeyHandler
{
  public:
    TestKeyHandler(key_management::ProviderKeyHandle handle, std::shared_ptr<ReleaseState> state)
        : m_handle{std::move(handle)}, m_state{std::move(state)}
    {
    }

    const key_management::ProviderKeyHandle& GetHandle() const noexcept override
    {
        return m_handle;
    }

    common::ProviderId GetProviderId() const noexcept override
    {
        return m_handle.provider_id;
    }

    score::crypto::Expected<std::monostate, Error> Release() override
    {
        m_state->released = true;
        return std::monostate{};
    }

    score::crypto::Expected<key_management::SecureKeyBytes, Error> Export() const override
    {
        return score::crypto::make_unexpected(Error::kKeyOperationNotPermitted);
    }

  private:
    key_management::ProviderKeyHandle m_handle;
    std::shared_ptr<ReleaseState> m_state;
};

key_management::IKeyHandler::Sptr MakeKey(key_management::KeyMaterialKind kind,
                                          Permission permissions,
                                          std::string_view algorithm = kAlgorithm,
                                          std::shared_ptr<ReleaseState> state = std::make_shared<ReleaseState>())
{
    key_management::ProviderKeyHandle handle{};
    handle.provider_id = kProviderId;
    handle.algorithm = *::score::crypto::GetAlgorithmDescriptor(algorithm);
    if (kind == key_management::KeyMaterialKind::kPublicKey)
    {
        handle.public_key_permissions = permissions;
    }
    else
    {
        handle.permissions = permissions;
    }
    handle.is_asymmetric = kind != key_management::KeyMaterialKind::kSharedSecret;
    handle.key_size = 32U;
    handle.material_kind = kind;
    return std::make_shared<TestKeyHandler>(std::move(handle), std::move(state));
}

// ---------------------------------------------------------------------------
// Default KEM factory operation behavior
// ---------------------------------------------------------------------------

TEST(KeyManagementFactoryKemTest, DefaultKemHooksReturnUnsupported)
{
    key_management::IKeyFactory factory;
    const auto public_key = MakeKey(key_management::KeyMaterialKind::kPublicKey, Permission::kAgree);
    const auto private_key = MakeKey(key_management::KeyMaterialKind::kPrivateKey, Permission::kAgree);
    const std::array<std::uint8_t, 1U> ciphertext{{0x01U}};

    auto size = factory.GetEncapsulationCiphertextSize(*::score::crypto::GetAlgorithmDescriptor(kAlgorithm));
    auto encapsulate = factory.EncapsulateKey({*public_key, *::score::crypto::GetAlgorithmDescriptor(kAlgorithm)});
    auto decapsulate = factory.DecapsulateKey(
        {*private_key, *::score::crypto::GetAlgorithmDescriptor(kAlgorithm), score::cpp::span<const std::uint8_t>{ciphertext.data(), ciphertext.size()}});

    ASSERT_FALSE(size.has_value());
    ASSERT_FALSE(encapsulate.has_value());
    ASSERT_FALSE(decapsulate.has_value());
    EXPECT_EQ(size.error(), Error::kUnsupportedOperation);
    EXPECT_EQ(encapsulate.error(), Error::kUnsupportedOperation);
    EXPECT_EQ(decapsulate.error(), Error::kUnsupportedOperation);
}

}  // namespace
