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

#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/data_manager/data_manager.hpp"
#include "score/crypto/src/daemon/key_management/core/key_management_service.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_management_operations.hpp"
#include "score/crypto/src/daemon/provider/executors/key_mgmt_executor.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace
{
namespace common = score::crypto::daemon::common;
namespace data_manager = score::crypto::daemon::data_manager;
namespace key_management = score::crypto::daemon::key_management;
namespace operations = score::crypto::daemon::key_management::operations;
namespace executor = score::crypto::daemon::provider::crypto_executor;
using Error = common::DaemonErrorCode;
using Permission = score::crypto::KeyOperationPermission;

constexpr data_manager::ClientId kClientId{17U};
constexpr common::ProviderId kProviderId{3U};
constexpr std::string_view kAlgorithm{"ML-KEM-768"};
constexpr std::array<std::string_view, 3U> kKemAlgorithms{{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}};

constexpr bool IsSupportedKemAlgorithm(std::string_view algorithm) noexcept
{
    for (const auto candidate : kKemAlgorithms)
    {
        if (candidate == algorithm)
        {
            return true;
        }
    }
    return false;
}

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

class KemTestFactory final : public key_management::IKeyFactory
{
  public:
    std::size_t get_size_calls{0U};
    std::size_t encapsulate_calls{0U};
    std::size_t decapsulate_calls{0U};

    score::crypto::Expected<key_management::IKeyHandler::Sptr, Error> ImportKey(
        const key_management::KeyImportRequest& request) override
    {
        if (!IsSupportedKemAlgorithm(request.algorithm.name) || request.key_data == nullptr ||
            request.key_data_size == 0U || request.format != score::crypto::FormatType::kRaw)
        {
            return score::crypto::make_unexpected(Error::kInvalidArgument);
        }
        return MakeKey(key_management::KeyMaterialKind::kPublicKey, request.permissions, request.algorithm.name);
    }

    score::crypto::Expected<std::size_t, Error> GetEncapsulationCiphertextSize(
        const score::crypto::AlgorithmDescriptor& algorithm) const override
    {
        ++const_cast<KemTestFactory*>(this)->get_size_calls;
        if (!IsSupportedKemAlgorithm(algorithm.name))
        {
            return score::crypto::make_unexpected(Error::kUnsupportedAlgorithm);
        }
        return kCiphertext.size();
    }

    score::crypto::Expected<key_management::ProviderEncapsulationResult, Error> EncapsulateKey(
        const key_management::KeyEncapsulationRequest& request) override
    {
        ++encapsulate_calls;
        if (!IsSupportedKemAlgorithm(request.algorithm.name) ||
            request.public_key.GetHandle().material_kind != key_management::KeyMaterialKind::kPublicKey)
        {
            return score::crypto::make_unexpected(Error::kInvalidArgument);
        }
        return key_management::ProviderEncapsulationResult{
            std::vector<std::uint8_t>{kCiphertext.begin(), kCiphertext.end()},
            MakeKey(key_management::KeyMaterialKind::kSharedSecret, Permission::kDerive, request.algorithm.name)};
    }

    score::crypto::Expected<key_management::IKeyHandler::Sptr, Error> DecapsulateKey(
        const key_management::KeyDecapsulationRequest& request) override
    {
        ++decapsulate_calls;
        if (!IsSupportedKemAlgorithm(request.algorithm.name) ||
            request.private_key.GetHandle().material_kind != key_management::KeyMaterialKind::kPrivateKey ||
            request.ciphertext.empty())
        {
            return score::crypto::make_unexpected(Error::kInvalidArgument);
        }
        return MakeKey(key_management::KeyMaterialKind::kSharedSecret, Permission::kDerive, request.algorithm.name);
    }

    static constexpr std::array<std::uint8_t, 4U> kCiphertext{{0x01U, 0x02U, 0x03U, 0x04U}};
};

class KeyManagementExecutorKemTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        data_manager = std::make_shared<data_manager::DataManager>();
        service = std::make_shared<key_management::KeyManagementService>(data_manager, nullptr, nullptr);
        auto parent = data_manager->addNode(kClientId, std::make_shared<data_manager::DataNode>(false));
        ASSERT_TRUE(parent.has_value());
        context.context_node_id = parent.value();
        context.client_id = kClientId;
        context.provider_id = kProviderId;
        factory = std::make_shared<KemTestFactory>();
        key_executor = std::make_unique<executor::KeyManagementExecutor>(factory, nullptr, service);
    }

    void TearDown() override
    {
        // Let the service destroy the data manager while the registries used
        // by key-node destruction callbacks are still alive.
        data_manager.reset();
    }

    data_manager::DataNodeId RegisterSource(key_management::KeyMaterialKind kind,
                                            Permission permissions,
                                            std::string_view algorithm = kAlgorithm)
    {
        auto registered = service->RegisterKeyMaterial(
            {kClientId, context.context_node_id, kProviderId}, MakeKey(kind, permissions, algorithm));
        EXPECT_TRUE(registered.has_value());
        return registered.has_value() ? registered.value().node_id : 0U;
    }

    executor::KeyMgmtExecutionContext context{};
    std::shared_ptr<data_manager::DataManager> data_manager;
    std::shared_ptr<key_management::KeyManagementService> service;
    std::shared_ptr<KemTestFactory> factory;
    std::unique_ptr<executor::KeyManagementExecutor> key_executor;
};

class KeyManagementExecutorKemVariantTest : public KeyManagementExecutorKemTest,
                                             public ::testing::WithParamInterface<std::string_view>
{
};

// ---------------------------------------------------------------------------
// KEM encapsulation result registration
// ---------------------------------------------------------------------------

TEST_F(KeyManagementExecutorKemTest, EncapsulationRegistersADeriveOnlySecretAndWritesCiphertext)
{
    const auto public_key = RegisterSource(key_management::KeyMaterialKind::kPublicKey, Permission::kAgree);
    std::array<std::uint8_t, KemTestFactory::kCiphertext.size()> ciphertext{};
    common::RequestParameters request{std::string_view{kAlgorithm},
                                      static_cast<std::uint64_t>(public_key),
                                      score::cpp::span<std::uint8_t>{ciphertext.data(), ciphertext.size()}};

    auto result = key_executor->Execute(
        context, {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_ENCAPSULATE}, request);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 3U);
    EXPECT_EQ(std::get<std::uint64_t>(result.value()[0]), ciphertext.size());
    EXPECT_EQ(ciphertext, KemTestFactory::kCiphertext);
    const auto secret_id = std::get<std::uint64_t>(result.value()[1]);
    EXPECT_NE(secret_id, 0U);
    EXPECT_EQ(std::get<std::uint16_t>(result.value()[2]), kProviderId);
    EXPECT_EQ(factory->encapsulate_calls, 1U);

    auto secret = service->AcquireKeyForOperation(kClientId, secret_id, kProviderId, Permission::kDerive);
    ASSERT_TRUE(secret.has_value());
    EXPECT_EQ(secret.value()->GetHandle().material_kind, key_management::KeyMaterialKind::kSharedSecret);
    EXPECT_EQ(secret.value()->GetHandle().permissions, Permission::kDerive);
    EXPECT_FALSE(secret.value()->GetHandle().is_asymmetric);
}

TEST_F(KeyManagementExecutorKemTest, ImportedPublicKeyPermissionsGovernEncapsulation)
{
    const auto ciphertext = KemTestFactory::kCiphertext;
    for (const auto permissions : {Permission::kAgree, Permission::kNone, Permission::kExport})
    {
        common::RequestParameters import_request{
            std::string_view{kAlgorithm},
            static_cast<std::uint32_t>(permissions),
            static_cast<std::uint32_t>(score::crypto::FormatType::kRaw),
            score::cpp::span<const std::uint8_t>{ciphertext.data(), ciphertext.size()}};
        auto imported = key_executor->Execute(
            context, {common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_IMPORT}, import_request);
        ASSERT_TRUE(imported.has_value());
        const auto public_key_id = std::get<std::uint64_t>(imported.value()[0]);

        auto handler = service->ResolveKeyForOperation(kClientId, public_key_id);
        ASSERT_TRUE(handler.has_value());
        EXPECT_EQ(handler.value()->GetHandle().permissions, Permission::kNone);
        EXPECT_EQ(handler.value()->GetHandle().public_key_permissions.value(), permissions);

        common::RequestParameters size_request{std::string_view{kAlgorithm}};
        auto size = key_executor->Execute(
            context, {common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GET_ENCAPSULATION_SIZE}, size_request);
        std::array<std::uint8_t, KemTestFactory::kCiphertext.size()> ciphertext_out{};
        common::RequestParameters encapsulate_request{
            std::string_view{kAlgorithm},
            public_key_id,
            score::cpp::span<std::uint8_t>{ciphertext_out.data(), ciphertext_out.size()}};
        auto encapsulated = key_executor->Execute(
            context, {common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_ENCAPSULATE}, encapsulate_request);

        ASSERT_TRUE(size.has_value());
        EXPECT_EQ(std::get<std::uint64_t>(size.value()[0]), ciphertext.size());
        if (permissions == Permission::kAgree)
        {
            ASSERT_TRUE(encapsulated.has_value());
            EXPECT_EQ(encapsulated.value().size(), 3U);
        }
        else
        {
            ASSERT_FALSE(encapsulated.has_value());
            EXPECT_EQ(encapsulated.error(), Error::kKeyOperationNotPermitted);
        }
    }
    EXPECT_EQ(factory->encapsulate_calls, 1U);
}

TEST_F(KeyManagementExecutorKemTest, PrivateKeyCannotUsePublicAgreePermission)
{
    key_management::ProviderKeyHandle handle{};
    handle.provider_id = kProviderId;
    handle.algorithm = *::score::crypto::GetAlgorithmDescriptor(kAlgorithm);
    handle.material_kind = key_management::KeyMaterialKind::kPrivateKey;
    handle.is_asymmetric = true;
    handle.permissions = Permission::kNone;
    handle.public_key_permissions = Permission::kAgree;
    auto key = std::make_shared<TestKeyHandler>(handle, std::make_shared<ReleaseState>());
    auto registered = service->RegisterKeyMaterial(
        {kClientId, context.context_node_id, kProviderId}, std::move(key));
    ASSERT_TRUE(registered.has_value());
    const auto ciphertext = KemTestFactory::kCiphertext;
    common::RequestParameters request{
        std::string_view{kAlgorithm},
        static_cast<std::uint64_t>(registered.value().node_id),
        score::cpp::span<const std::uint8_t>{ciphertext.data(), ciphertext.size()}};

    auto result = key_executor->Execute(
        context, {common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_DECAPSULATE}, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kKeyOperationNotPermitted);
    EXPECT_EQ(factory->decapsulate_calls, 0U);
}

// ---------------------------------------------------------------------------
// KEM decapsulation result registration
// ---------------------------------------------------------------------------

TEST_F(KeyManagementExecutorKemTest, DecapsulationRegistersADeriveOnlySecret)
{
    const auto private_key = RegisterSource(key_management::KeyMaterialKind::kPrivateKey, Permission::kAgree);
    const std::array<std::uint8_t, 4U> ciphertext{{0xA0U, 0xA1U, 0xA2U, 0xA3U}};
    common::RequestParameters request{std::string_view{kAlgorithm}, static_cast<std::uint64_t>(private_key),
                                      score::cpp::span<const std::uint8_t>{ciphertext.data(), ciphertext.size()}};

    auto result = key_executor->Execute(
        context, {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_DECAPSULATE}, request);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 2U);
    const auto secret_id = std::get<std::uint64_t>(result.value()[0]);
    EXPECT_NE(secret_id, 0U);
    EXPECT_EQ(std::get<std::uint16_t>(result.value()[1]), kProviderId);
    EXPECT_EQ(factory->decapsulate_calls, 1U);

    auto secret = service->AcquireKeyForOperation(kClientId, secret_id, kProviderId, Permission::kDerive);
    ASSERT_TRUE(secret.has_value());
    EXPECT_EQ(secret.value()->GetHandle().material_kind, key_management::KeyMaterialKind::kSharedSecret);
    EXPECT_EQ(secret.value()->GetHandle().permissions, Permission::kDerive);
}

// ---------------------------------------------------------------------------
// KEM parameter-set dispatch
// ---------------------------------------------------------------------------

TEST_P(KeyManagementExecutorKemVariantTest, RoutesAllStandardKemParameterSets)
{
    const auto algorithm = GetParam();
    // Ciphertext capacity depends only on the KEM parameter set.
    common::RequestParameters size_request{algorithm};

    auto size = key_executor->Execute(
        context,
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GET_ENCAPSULATION_SIZE},
        size_request);
    ASSERT_TRUE(size.has_value());
    EXPECT_EQ(std::get<std::uint64_t>(size.value().front()), KemTestFactory::kCiphertext.size());

    const auto public_key = RegisterSource(key_management::KeyMaterialKind::kPublicKey, Permission::kAgree, algorithm);
    std::array<std::uint8_t, KemTestFactory::kCiphertext.size()> ciphertext_out{};
    common::RequestParameters encapsulate_request{
        algorithm,
        static_cast<std::uint64_t>(public_key),
        score::cpp::span<std::uint8_t>{ciphertext_out.data(), ciphertext_out.size()}};
    auto encapsulated = key_executor->Execute(
        context,
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_ENCAPSULATE},
        encapsulate_request);
    ASSERT_TRUE(encapsulated.has_value());
    const auto encapsulated_secret_id = std::get<std::uint64_t>(encapsulated.value()[1]);
    auto encapsulated_secret =
        service->AcquireKeyForOperation(kClientId, encapsulated_secret_id, kProviderId, Permission::kDerive);
    ASSERT_TRUE(encapsulated_secret.has_value());
    EXPECT_EQ(encapsulated_secret.value()->GetHandle().algorithm.name, algorithm);

    const auto private_key = RegisterSource(key_management::KeyMaterialKind::kPrivateKey, Permission::kAgree, algorithm);
    const auto ciphertext = KemTestFactory::kCiphertext;
    common::RequestParameters decapsulate_request{
        algorithm,
        static_cast<std::uint64_t>(private_key),
        score::cpp::span<const std::uint8_t>{ciphertext.data(), ciphertext.size()}};
    auto decapsulated = key_executor->Execute(
        context,
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_DECAPSULATE},
        decapsulate_request);
    ASSERT_TRUE(decapsulated.has_value());
    const auto decapsulated_secret_id = std::get<std::uint64_t>(decapsulated.value()[0]);
    auto decapsulated_secret =
        service->AcquireKeyForOperation(kClientId, decapsulated_secret_id, kProviderId, Permission::kDerive);
    ASSERT_TRUE(decapsulated_secret.has_value());
    EXPECT_EQ(decapsulated_secret.value()->GetHandle().algorithm.name, algorithm);
    EXPECT_EQ(factory->get_size_calls, 2U);
    EXPECT_EQ(factory->encapsulate_calls, 1U);
    EXPECT_EQ(factory->decapsulate_calls, 1U);
}

// ---------------------------------------------------------------------------
// KEM executor request validation
// ---------------------------------------------------------------------------

TEST_F(KeyManagementExecutorKemTest, CiphertextSizeRejectsExtraParametersAndUnsupportedAlgorithms)
{
    const common::OperationIdentifier operation{
        common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GET_ENCAPSULATION_SIZE};
    common::RequestParameters extra_parameter{std::string_view{kAlgorithm}, std::uint64_t{1U}};
    const auto extra = key_executor->Execute(context, operation, extra_parameter);
    ASSERT_FALSE(extra.has_value());
    EXPECT_EQ(extra.error(), Error::kInvalidArgument);

    common::RequestParameters non_kem{std::string_view{"ML-DSA-65"}};
    const auto unsupported = key_executor->Execute(context, operation, non_kem);
    ASSERT_FALSE(unsupported.has_value());
    EXPECT_EQ(unsupported.error(), Error::kUnsupportedAlgorithm);
}

TEST_F(KeyManagementExecutorKemTest, KEMValidationRejectsWrongRoleMissingPermissionAndSmallOutputBuffer)
{
    const common::OperationIdentifier operation{common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_ENCAPSULATE};
    std::array<std::uint8_t, KemTestFactory::kCiphertext.size()> ciphertext_out{};
    const auto try_encapsulate = [&](std::uint64_t key_id) {
        common::RequestParameters request{std::string_view{kAlgorithm},
                                          key_id,
                                          score::cpp::span<std::uint8_t>{ciphertext_out.data(), ciphertext_out.size()}};
        return key_executor->Execute(context, operation, request);
    };

    const auto private_key = RegisterSource(key_management::KeyMaterialKind::kPrivateKey, Permission::kAgree);
    const auto wrong_role = try_encapsulate(private_key);
    ASSERT_FALSE(wrong_role.has_value());
    EXPECT_EQ(wrong_role.error(), Error::kInvalidArgument);

    const auto non_agree_public = RegisterSource(key_management::KeyMaterialKind::kPublicKey, Permission::kExport);
    const auto missing_permission = try_encapsulate(non_agree_public);
    ASSERT_FALSE(missing_permission.has_value());
    EXPECT_EQ(missing_permission.error(), Error::kKeyOperationNotPermitted);

    const auto public_key = RegisterSource(key_management::KeyMaterialKind::kPublicKey, Permission::kAgree);
    common::RequestParameters small_output{
        std::string_view{kAlgorithm},
        static_cast<std::uint64_t>(public_key),
        score::cpp::span<std::uint8_t>{ciphertext_out.data(), ciphertext_out.size() - 1U}};
    auto small_output_result = key_executor->Execute(
        context, {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_ENCAPSULATE}, small_output);
    ASSERT_FALSE(small_output_result.has_value());
    EXPECT_EQ(small_output_result.error(), Error::kInsufficientBufferSize);
    EXPECT_EQ(factory->encapsulate_calls, 0U);
}

// ---------------------------------------------------------------------------
// Executor export request validation
// ---------------------------------------------------------------------------

TEST_F(KeyManagementExecutorKemTest, ExportOperationsValidateFormatsAndPermissionsInTheDaemon)
{
    struct Case
    {
        key_management::KeyMaterialKind kind;
        Permission permissions;
        score::crypto::FormatType format;
        Error expected_error;
    };
    const std::array<Case, 3U> cases{{
        {key_management::KeyMaterialKind::kPublicKey,
         Permission::kExport,
         static_cast<score::crypto::FormatType>(3U),
         Error::kInvalidArgument},
        {key_management::KeyMaterialKind::kPublicKey,
         Permission::kNone,
         score::crypto::FormatType::kRaw,
         Error::kKeyOperationNotPermitted},
        {key_management::KeyMaterialKind::kSharedSecret,
         Permission::kDerive,
         score::crypto::FormatType::kRaw,
         Error::kKeyOperationNotPermitted},
    }};

    for (const auto& test_case : cases)
    {
        const auto key_id = RegisterSource(test_case.kind, test_case.permissions);
        std::array<std::uint8_t, 4U> output{{0xA5U, 0xA5U, 0xA5U, 0xA5U}};
        const auto original_output = output;
        for (const auto action : {operations::KEY_GET_EXPORT_SIZE, operations::KEY_EXPORT})
        {
            common::RequestParameters request{
                static_cast<std::uint64_t>(key_id), static_cast<std::uint32_t>(test_case.format)};
            if (action == operations::KEY_EXPORT)
            {
                request.emplace_back(score::cpp::span<std::uint8_t>{output.data(), output.size()});
            }

            auto result = key_executor->Execute(
                context, {common::actors::OP_ACTOR_KEY_MANAGEMENT, action}, request);

            ASSERT_FALSE(result.has_value());
            EXPECT_EQ(result.error(), test_case.expected_error);
            EXPECT_EQ(output, original_output);
        }
    }
}

// ---------------------------------------------------------------------------
// KEM parameter-set test instantiation
// ---------------------------------------------------------------------------

// Run the parameter-set dispatch test for every standardized ML-KEM variant.
INSTANTIATE_TEST_SUITE_P(AllStandardKemParameterSets,
                         KeyManagementExecutorKemVariantTest,
                         ::testing::Values(kKemAlgorithms[0], kKemAlgorithms[1], kKemAlgorithms[2]));

}  // namespace
