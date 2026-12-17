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

/// @file key_management_context_impl_test.cpp
/// @brief Key-management request encoding, response decoding, validation and resource guards.

#include "score/crypto/contexts/src/key_management_context_impl.hpp"

#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/api/data_plane/src/buffer_shm_transcoder.hpp"
#include "score/crypto/src/api/data_plane/src/shm_region_registry.hpp"
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/key_management/interfaces/key_management_operations.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace score::crypto
{
namespace
{

namespace proto = ::score::crypto::daemon::control_plane::protocol;
namespace actors = ::score::crypto::daemon::common::actors;
namespace km_ops = ::score::crypto::daemon::key_management::operations;
using ::score::crypto::daemon::common::OwnedString;
using ::score::crypto::daemon::common::ResponseParameters;

constexpr std::uint64_t kContextId = 42U;
constexpr std::uint64_t kSlotId = 0x1234U;
constexpr proto::OperationIdentifier kSlotInfo{actors::OP_ACTOR_KEY_MANAGEMENT, km_ops::KEY_SLOT_INFO};

/// Records slot info requests and answers each with the same canned response.
class FakeConnection final : public api::control_plane::IConnection
{
  public:
    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request) override
    {
        return SendRequest(request, std::chrono::milliseconds::max());
    }

    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request,
                                                                  std::chrono::milliseconds /*timeout*/) override
    {
        if (!request.operations.empty() &&
            (request.operations.front().operationId.operationAction == kSlotInfo.operationAction))
        {
            requests.push_back(request);
        }
        return response;
    }

    proto::DataNodeId GetConnectionNodeId() const override
    {
        return 0U;
    }

    std::vector<proto::ControlRequest> requests;
    Expected<proto::ControlResponse, CryptoErrorCode> response{make_unexpected(CryptoErrorCode::kInternalError)};
};

/// Response parameters of a well-formed reply: state, occupied, permissions,
/// algorithm and primary provider, followed by the compatible provider ids.
ResponseParameters SlotInfoParameters(std::uint64_t state = static_cast<std::uint64_t>(KeySlotState::kOccupied),
                                      std::string algorithm = "HMAC-SHA256")
{
    return {state,
            std::uint64_t{1U},
            static_cast<std::uint64_t>(KeyOperationPermission::kMac),
            OwnedString{std::move(algorithm)},
            std::uint16_t{3U}};
}

proto::ControlResponse Reply(ResponseParameters parameters)
{
    proto::ControlResponse response{};
    response.operations.push_back(
        proto::SingleOperationResponse{kSlotInfo, proto::OPERATION_RESULT_SUCCESS, std::move(parameters)});
    return response;
}

class GetKeySlotInfoTest : public ::testing::Test
{
  protected:
    static CryptoResourceId Slot()
    {
        CryptoResourceId slot{};
        slot.type = ResourceType::kKeySlot;
        slot.id = kSlotId;
        return slot;
    }

    void ExpectMalformed(ResponseParameters parameters)
    {
        connection_->response = Reply(std::move(parameters));

        const auto info = key_mgmt_.GetKeySlotInfo(Slot());

        ASSERT_FALSE(info.has_value());
        EXPECT_EQ(*info.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kOperationFailed));
    }

    std::shared_ptr<FakeConnection> connection_{std::make_shared<FakeConnection>()};
    KeyManagementContextImpl key_mgmt_{connection_, kContextId};
};

TEST_F(GetKeySlotInfoTest, SendsTheSlotIdAndDecodesTheMetadata)
{
    connection_->response = Reply(SlotInfoParameters());

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info.value().state, KeySlotState::kOccupied);
    EXPECT_EQ(std::string_view{info.value().algorithm}, "HMAC-SHA256");
    EXPECT_EQ(info.value().permitted_operations, KeyOperationPermission::kMac);
    EXPECT_EQ(info.value().primary_provider, 3U);
    EXPECT_EQ(info.value().compatible_provider_count, 0U);

    ASSERT_EQ(connection_->requests.size(), 1U);
    const auto& request = connection_->requests.front();
    EXPECT_EQ(request.data_node_id, kContextId);
    ASSERT_EQ(request.operations.size(), 1U);
    ASSERT_EQ(request.operations.front().parameters.size(), 1U);
    const auto* const slot_id = std::get_if<std::uint64_t>(&request.operations.front().parameters.front());
    ASSERT_NE(slot_id, nullptr);
    EXPECT_EQ(*slot_id, kSlotId);
}

TEST_F(GetKeySlotInfoTest, EmptySlotWithoutAlgorithmIsDecoded)
{
    connection_->response = Reply(SlotInfoParameters(static_cast<std::uint64_t>(KeySlotState::kEmpty), ""));

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info.value().state, KeySlotState::kEmpty);
    EXPECT_TRUE(std::string_view{info.value().algorithm}.empty());
}

TEST_F(GetKeySlotInfoTest, PermissionsOutsideTheKnownBitsAreDropped)
{
    auto parameters = SlotInfoParameters();
    parameters.at(2) = static_cast<std::uint64_t>(KeyOperationPermission::kMac) | (std::uint64_t{1U} << 40U);
    connection_->response = Reply(std::move(parameters));

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info.value().permitted_operations, KeyOperationPermission::kMac);
}

TEST_F(GetKeySlotInfoTest, CompatibleProvidersUpToCapacityAreDecoded)
{
    auto parameters = SlotInfoParameters();
    for (std::size_t i = 0U; i < KeySlotInfo::kMaxCompatibleProviders; ++i)
    {
        parameters.push_back(static_cast<std::uint16_t>(10U + i));
    }
    connection_->response = Reply(std::move(parameters));

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    ASSERT_EQ(info.value().compatible_provider_count, KeySlotInfo::kMaxCompatibleProviders);
    for (std::size_t i = 0U; i < KeySlotInfo::kMaxCompatibleProviders; ++i)
    {
        EXPECT_EQ(info.value().compatible_providers.at(i), 10U + i);
    }
}

TEST_F(GetKeySlotInfoTest, MoreCompatibleProvidersThanCapacityAreRejected)
{
    auto parameters = SlotInfoParameters();
    for (std::size_t i = 0U; i <= KeySlotInfo::kMaxCompatibleProviders; ++i)
    {
        parameters.push_back(static_cast<std::uint16_t>(10U + i));
    }
    ExpectMalformed(std::move(parameters));
}

TEST_F(GetKeySlotInfoTest, MistypedCompatibleProviderIsRejected)
{
    auto parameters = SlotInfoParameters();
    parameters.push_back(std::uint16_t{10U});
    parameters.push_back(std::uint64_t{11U});
    ExpectMalformed(std::move(parameters));
}

TEST_F(GetKeySlotInfoTest, MissingParametersAreRejected)
{
    for (std::size_t count = 0U; count < SlotInfoParameters().size(); ++count)
    {
        SCOPED_TRACE(count);
        auto parameters = SlotInfoParameters();
        parameters.resize(count);
        ExpectMalformed(std::move(parameters));
    }
}

TEST_F(GetKeySlotInfoTest, MistypedParametersAreRejected)
{
    const std::vector<std::pair<std::size_t, ResponseParameters::value_type>> mistyped{
        {0U, std::uint16_t{1U}},  // state
        {2U, std::uint16_t{1U}},  // permissions
        {3U, std::uint64_t{1U}},  // algorithm
        {4U, std::uint64_t{3U}},  // primary provider
    };
    for (const auto& [index, value] : mistyped)
    {
        SCOPED_TRACE(index);
        auto parameters = SlotInfoParameters();
        parameters.at(index) = value;
        ExpectMalformed(std::move(parameters));
    }
}

TEST_F(GetKeySlotInfoTest, UnknownSlotStateIsRejected)
{
    ExpectMalformed(SlotInfoParameters(static_cast<std::uint64_t>(KeySlotState::kLocked) + 1U));
}

TEST_F(GetKeySlotInfoTest, AlgorithmNameBeyondAlgorithmIdCapacityIsRejected)
{
    ExpectMalformed(SlotInfoParameters(static_cast<std::uint64_t>(KeySlotState::kOccupied),
                                       std::string(AlgorithmId::max_capacity + 1U, 'A')));
}

TEST_F(GetKeySlotInfoTest, DaemonErrorIsForwarded)
{
    proto::ControlResponse response{};
    response.operations.push_back(proto::SingleOperationResponse{
        kSlotInfo, static_cast<proto::OperationResult>(CryptoErrorCode::kProviderNotAvailable), {}});
    connection_->response = response;

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_FALSE(info.has_value());
    EXPECT_EQ(*info.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kProviderNotAvailable));
}

TEST_F(GetKeySlotInfoTest, NonSlotResourceIsRejectedWithoutARequest)
{
    CryptoResourceId key{};
    key.type = ResourceType::kKey;

    const auto info = key_mgmt_.GetKeySlotInfo(key);

    ASSERT_FALSE(info.has_value());
    EXPECT_EQ(*info.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kInvalidArgument));
    EXPECT_TRUE(connection_->requests.empty());
}

namespace key_management_requests
{
namespace api = ::score::crypto::api::control_plane;
namespace common = ::score::crypto::daemon::common;
namespace control = ::score::crypto::daemon::control_plane::protocol;
namespace operations = ::score::crypto::daemon::key_management::operations;
using Permission = ::score::crypto::KeyOperationPermission;

constexpr common::ProviderId kProviderId{3U};
constexpr std::string_view kAlgorithm{"ML-KEM-768"};

class RecordingConnection final : public api::IConnection
{
  public:
    std::vector<control::ControlRequest> requests;
    std::vector<std::chrono::milliseconds> timeouts;
    std::vector<score::crypto::Expected<control::ControlResponse, score::crypto::CryptoErrorCode>> replies;
    std::function<void(const control::ControlRequest&)> on_request;

    score::crypto::Expected<control::ControlResponse, score::crypto::CryptoErrorCode> SendRequest(
        control::ControlRequest& request) override
    {
        requests.push_back(request);
        if (on_request)
        {
            on_request(request);
        }
        if (!replies.empty())
        {
            auto response = std::move(replies.front());
            replies.erase(replies.begin());
            return response;
        }
        return Success(request.operations.front().operationId, {});
    }

    score::crypto::Expected<control::ControlResponse, score::crypto::CryptoErrorCode> SendRequest(
        control::ControlRequest& request,
        std::chrono::milliseconds timeout) override
    {
        timeouts.push_back(timeout);
        return SendRequest(request);
    }

    control::DataNodeId GetConnectionNodeId() const override
    {
        return 1U;
    }

    static control::ControlResponse Success(const common::OperationIdentifier& operation,
                                            common::ResponseParameters parameters)
    {
        return control::ControlResponse{
            0U,
            {control::SingleOperationResponse{operation, control::OPERATION_RESULT_SUCCESS, std::move(parameters)}}};
    }
};

score::crypto::CryptoResourceId KeyId(std::uint64_t id)
{
    return {id, score::crypto::ResourceType::kKey, score::crypto::ResourcePersistence::kEphemeral, kProviderId};
}

TEST(KeyManagementContextTest, GenerateKeySendsItsParametersAndReturnsAnEphemeralGuard)
{
    auto connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GENERATE},
        {std::uint64_t{81U}, kProviderId}));
    score::crypto::GenerateKeyParams params{};
    params.SetAlgorithm("ML-KEM-768").SetPermissions(Permission::kAgree);

    auto result = context.GenerateKey(params);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->Id().id, 81U);
    EXPECT_EQ(result->Id().type, score::crypto::ResourceType::kKey);
    EXPECT_EQ(result->Id().persistence, score::crypto::ResourcePersistence::kEphemeral);
    EXPECT_EQ(result->Id().primary_provider, kProviderId);
    ASSERT_EQ(connection->requests.size(), 1U);
    const auto& request = connection->requests.front();
    EXPECT_EQ(request.data_node_id, 44U);
    ASSERT_EQ(request.operations.size(), 1U);
    const auto& operation = request.operations.front();
    EXPECT_EQ(operation.operationId.operationActor, score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT);
    EXPECT_EQ(operation.operationId.operationAction, operations::KEY_GENERATE);
    ASSERT_EQ(operation.parameters.size(), 2U);
    EXPECT_EQ(std::get<std::string_view>(operation.parameters[0]), kAlgorithm);
    EXPECT_EQ(std::get<std::uint32_t>(operation.parameters[1]), static_cast<std::uint32_t>(Permission::kAgree));

    ASSERT_TRUE(result->Release().has_value());
    ASSERT_EQ(connection->requests.size(), 2U);
    const auto& release = connection->requests.back().operations.front();
    EXPECT_EQ(release.operationId.operationAction, operations::KEY_RELEASE);
    EXPECT_EQ(std::get<std::uint64_t>(release.parameters.front()), 81U);
}

TEST(KeyManagementContextTest, GenerateKeySendsPublicKeyPermissionsOnlyWhenSpecified)
{
    auto connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GENERATE},
        {std::uint64_t{81U}}));
    score::crypto::GenerateKeyParams params{};
    params.SetAlgorithm("ML-KEM-768").SetPublicKeyPermissions(Permission::kAgree);

    auto result = context.GenerateKey(params);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(connection->requests.size(), 1U);
    const auto& parameters = connection->requests.front().operations.front().parameters;
    ASSERT_EQ(parameters.size(), 3U);
    EXPECT_EQ(std::get<std::uint32_t>(parameters[2]), static_cast<std::uint32_t>(Permission::kAgree));
}

TEST(KeyManagementContextTest, GenerateKeyKeepsTheProviderIdOptional)
{
    const std::vector<common::ResponseParameters> replies{{std::uint64_t{81U}},
                                                         {std::uint64_t{81U}, std::uint32_t{3U}}};
    for (const auto& parameters : replies)
    {
        auto connection = std::make_shared<RecordingConnection>();
        score::crypto::KeyManagementContextImpl context{connection, 44U};
        connection->replies.push_back(RecordingConnection::Success(
            {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GENERATE}, parameters));
        score::crypto::GenerateKeyParams params{};
        params.SetAlgorithm("ML-KEM-768");

        auto result = context.GenerateKey(params);

        ASSERT_TRUE(result.has_value());
        EXPECT_EQ(result->Id().id, 81U);
        EXPECT_EQ(result->Id().primary_provider, score::crypto::CryptoResourceId{}.primary_provider);
    }
}

TEST(KeyManagementContextTest, GenerateKeyPreservesItsExistingResponseLayoutHandling)
{
    auto connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    auto response = RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GENERATE},
        {std::uint64_t{81U}, kProviderId, std::uint32_t{7U}});
    response.operations.push_back(control::SingleOperationResponse{
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_LOAD},
        control::OPERATION_RESULT_SUCCESS,
        {}});
    connection->replies.push_back(std::move(response));
    score::crypto::GenerateKeyParams params{};
    params.SetAlgorithm("ML-KEM-768");

    auto result = context.GenerateKey(params);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->Id().id, 81U);
    EXPECT_EQ(result->Id().primary_provider, kProviderId);
}

TEST(KeyManagementContextTest, GenerateKeyForwardsTransportFailure)
{
    auto connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    connection->replies.push_back(score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kConnectionFailed));
    score::crypto::GenerateKeyParams params{};
    params.SetAlgorithm("ML-KEM-768");

    auto result = context.GenerateKey(params);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kConnectionFailed));
}

TEST(KeyManagementContextTest, GenerateKeyForwardsDaemonErrorCode)
{
    auto connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    auto response = RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GENERATE}, {});
    response.operations.front().result =
        static_cast<control::OperationResult>(score::crypto::CryptoErrorCode::kUnsupportedAlgorithm);
    connection->replies.push_back(std::move(response));
    score::crypto::GenerateKeyParams params{};
    params.SetAlgorithm("ML-KEM-768");

    auto result = context.GenerateKey(params);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kUnsupportedAlgorithm));
}

TEST(KeyManagementContextTest, GenerateKeyRejectsMissingOrMistypedResourceIds)
{
    const std::vector<common::ResponseParameters> replies{{}, {std::uint32_t{81U}}};
    for (const auto& parameters : replies)
    {
        auto connection = std::make_shared<RecordingConnection>();
        score::crypto::KeyManagementContextImpl context{connection, 44U};
        connection->replies.push_back(RecordingConnection::Success(
            {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GENERATE}, parameters));
        score::crypto::GenerateKeyParams params{};
        params.SetAlgorithm("ML-KEM-768");

        auto result = context.GenerateKey(params);

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kInternalError));
    }
}

TEST(KeyManagementContextTest, GenerateKeyRejectsWrongOperationResponses)
{
    auto connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_LOAD}, {std::uint64_t{81U}}));
    score::crypto::GenerateKeyParams params{};
    params.SetAlgorithm("ML-KEM-768");

    auto result = context.GenerateKey(params);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::crypto::MakeError(score::crypto::CryptoErrorCode::kKeyGenerationFailed));
}

TEST(KeyManagementContextKemTest, ValidatesTypedParamsBeforeSendingARequest)
{
    auto connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    score::crypto::EncapsulateKeyParams encapsulate{};
    score::crypto::DecapsulateKeyParams decapsulate{};

    EXPECT_FALSE(encapsulate.Validate().has_value());
    EXPECT_FALSE(decapsulate.Validate().has_value());
    EXPECT_FALSE(context.GetEncapsulationCiphertextSize(score::crypto::AlgorithmId{}).has_value());
    EXPECT_FALSE(context.DecapsulateKey(decapsulate).has_value());
    EXPECT_TRUE(connection->requests.empty());
}

TEST(KeyManagementContextKemTest, MaterialOperationsUseTheirKeyManagementIpcContracts)
{
    auto connection = std::make_shared<RecordingConnection>();
    auto registry = std::make_shared<score::crypto::ShmRegionRegistry>(1024U);
    auto transcoder = std::make_shared<score::crypto::BufferShmTranscoder>(nullptr, registry);
    constexpr std::chrono::milliseconds kTimeout{37U};
    score::crypto::KeyManagementContextImpl context{connection, 44U, transcoder, kTimeout};
    const std::array<std::uint8_t, 3U> raw_key{{0x21U, 0x22U, 0x23U}};
    registry->Register({89U, reinterpret_cast<std::uintptr_t>(raw_key.data()), raw_key.size(), false});
    score::crypto::ImportKeyParams import{};
    import.algorithm = "ML-KEM-768";
    import.key_data = {raw_key.data(), raw_key.size()};
    import.format = score::crypto::FormatType::kRaw;
    import.permissions = Permission::kAgree;

    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_IMPORT},
        {static_cast<std::uint64_t>(81U), kProviderId}));
    auto imported = context.ImportKey(import);
    ASSERT_TRUE(imported.has_value());
    EXPECT_EQ(imported->Id().id, 81U);
    EXPECT_EQ(imported->Id().type, score::crypto::ResourceType::kKey);
    ASSERT_TRUE(imported->Release().has_value());

    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GET_EXPORT_SIZE},
        {static_cast<std::uint64_t>(3U)}));
    auto size = context.GetExportKeySize(KeyId(81U), score::crypto::FormatType::kRaw);
    ASSERT_TRUE(size.has_value());
    EXPECT_EQ(size.value(), 3U);

    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_EXPORT},
        {static_cast<std::uint64_t>(raw_key.size())}));
    std::array<std::uint8_t, 3U> exported{};
    registry->Register({90U, reinterpret_cast<std::uintptr_t>(exported.data()), exported.size(), false});
    connection->on_request = [&](const control::ControlRequest& request) {
        const auto& operation = request.operations[0];
        if (operation.operationId.operationAction == operations::KEY_EXPORT)
        {
            std::copy(raw_key.begin(), raw_key.end(), exported.begin());
        }
    };
    auto export_size = context.ExportKey(KeyId(81U), {exported.data(), exported.size()}, score::crypto::FormatType::kRaw);
    ASSERT_TRUE(export_size.has_value());
    EXPECT_EQ(export_size.value(), exported.size());
    EXPECT_EQ(exported, raw_key);
    connection->on_request = {};

    ASSERT_GE(connection->requests.size(), 4U);
    EXPECT_EQ(connection->requests[0].operations[0].operationId.operationAction, operations::KEY_IMPORT);
    EXPECT_EQ(std::get<common::DataShm>(connection->requests[0].operations[0].parameters[3]).direction,
              common::ShmDirection::In);
    EXPECT_EQ(connection->requests[2].operations[0].operationId.operationAction, operations::KEY_GET_EXPORT_SIZE);
    EXPECT_EQ(connection->requests[3].operations[0].operationId.operationAction, operations::KEY_EXPORT);
    EXPECT_EQ(std::get<common::DataShm>(connection->requests[3].operations[0].parameters[2]).direction,
              common::ShmDirection::InOut);
    ASSERT_EQ(connection->timeouts.size(), connection->requests.size());
    for (const auto timeout : connection->timeouts)
    {
        EXPECT_EQ(timeout, kTimeout);
    }
}

TEST(KeyManagementContextKemTest, UsesDedicatedOperationsAndReturnsOnlyGuardsForSecrets)
{
    auto connection = std::make_shared<RecordingConnection>();
    auto registry = std::make_shared<score::crypto::ShmRegionRegistry>(1024U);
    auto transcoder = std::make_shared<score::crypto::BufferShmTranscoder>(nullptr, registry);
    score::crypto::KeyManagementContextImpl context{connection, 44U, transcoder};
    score::crypto::EncapsulateKeyParams encapsulate{};
    encapsulate.SetPeerPublicKey(KeyId(20U)).SetAlgorithm(score::crypto::AlgorithmId{kAlgorithm});
    const std::array<std::uint8_t, 4U> ciphertext{{0U, 0U, 0U, 0U}};
    registry->Register({89U, reinterpret_cast<std::uintptr_t>(ciphertext.data()), ciphertext.size(), false});
    score::crypto::DecapsulateKeyParams decapsulate{};
    decapsulate.SetPrivateKey(KeyId(21U))
        .SetAlgorithm(score::crypto::AlgorithmId{kAlgorithm})
        .SetCiphertext({ciphertext.data(), ciphertext.size()});

    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_GET_ENCAPSULATION_SIZE}, {static_cast<std::uint64_t>(4U)}));
    const score::crypto::AlgorithmId algorithm{kAlgorithm};
    auto size = context.GetEncapsulationCiphertextSize(algorithm);
    ASSERT_TRUE(size.has_value());
    EXPECT_EQ(size.value(), 4U);

    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_ENCAPSULATE},
        {static_cast<std::uint64_t>(4U), static_cast<std::uint64_t>(71U), kProviderId}));
    std::array<std::uint8_t, 4U> output{};
    registry->Register({90U, reinterpret_cast<std::uintptr_t>(output.data()), output.size(), false});
    connection->on_request = [&](const control::ControlRequest& request) {
        if (request.operations[0].operationId.operationAction == operations::KEY_ENCAPSULATE)
        {
            output = {{0x10U, 0x11U, 0x12U, 0x13U}};
        }
    };
    auto encapsulated = context.EncapsulateKey(encapsulate, {output.data(), output.size()});
    ASSERT_TRUE(encapsulated.has_value());
    EXPECT_EQ(encapsulated->ciphertext_size, output.size());
    EXPECT_EQ(output, (std::array<std::uint8_t, 4U>{{0x10U, 0x11U, 0x12U, 0x13U}}));
    connection->on_request = {};
    EXPECT_EQ(encapsulated->shared_secret.Id().id, 71U);
    EXPECT_EQ(encapsulated->shared_secret.Id().type, score::crypto::ResourceType::kSharedSecret);
    EXPECT_EQ(encapsulated->shared_secret.Id().persistence, score::crypto::ResourcePersistence::kEphemeral);
    EXPECT_EQ(encapsulated->shared_secret.Id().primary_provider, kProviderId);

    score::crypto::DeriveKeyParams derive{};
    derive.SetSourceKey(encapsulated->shared_secret)
        .SetDerivedKeyAlgorithm("AES-256")
        .SetKdf(score::crypto::KdfParameters{}.SetKdfAlgorithm("HKDF-SHA256"));
    EXPECT_TRUE(derive.Validate().has_value());
    ASSERT_TRUE(encapsulated->shared_secret.Release().has_value());

    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_DECAPSULATE}, {static_cast<std::uint64_t>(72U), kProviderId}));
    auto decapsulated = context.DecapsulateKey(decapsulate);
    ASSERT_TRUE(decapsulated.has_value());
    EXPECT_EQ(decapsulated->Id().id, 72U);
    EXPECT_EQ(decapsulated->Id().type, score::crypto::ResourceType::kSharedSecret);
    EXPECT_EQ(decapsulated->Id().persistence, score::crypto::ResourcePersistence::kEphemeral);
    EXPECT_EQ(decapsulated->Id().primary_provider, kProviderId);
    derive.SetSourceKey(decapsulated.value());
    EXPECT_TRUE(derive.Validate().has_value());
    ASSERT_TRUE(decapsulated->Release().has_value());

    ASSERT_GE(connection->requests.size(), 5U);
    EXPECT_EQ(connection->requests[0].operations[0].operationId.operationAction,
              operations::KEY_GET_ENCAPSULATION_SIZE);
    EXPECT_EQ(connection->requests[1].operations[0].operationId.operationAction, operations::KEY_ENCAPSULATE);
    EXPECT_EQ(connection->requests[3].operations[0].operationId.operationAction, operations::KEY_DECAPSULATE);
    const auto& size_parameters = connection->requests[0].operations[0].parameters;
    ASSERT_EQ(size_parameters.size(), 1U);
    EXPECT_EQ(std::get<std::string_view>(size_parameters.front()), kAlgorithm);
    EXPECT_EQ(connection->requests[1].operations[0].parameters.size(), 3U);
    EXPECT_EQ(connection->requests[3].operations[0].parameters.size(), 3U);
    EXPECT_EQ(std::get<common::DataShm>(connection->requests[1].operations[0].parameters[2]).direction,
              common::ShmDirection::InOut);
    EXPECT_EQ(std::get<common::DataShm>(connection->requests[3].operations[0].parameters[2]).direction,
              common::ShmDirection::In);
    for (const std::size_t index : {2U, 4U})
    {
        const control::ControlRequest& release_request = connection->requests[index];
        EXPECT_EQ(release_request.data_node_id, 44U);
        const control::SingleOperationRequest& release = release_request.operations.front();
        EXPECT_EQ(release.operationId.operationActor, score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT);
        EXPECT_EQ(release.operationId.operationAction, operations::KEY_RELEASE);
        ASSERT_EQ(release.parameters.size(), 1U);
        EXPECT_EQ(std::get<std::uint64_t>(release.parameters.front()), index == 2U ? 71U : 72U);
    }
}

TEST(KeyManagementContextTest, ExportRequestsDeferResourceAndFormatValidationToTheDaemon)
{
    struct Case
    {
        score::crypto::ResourceType type;
        score::crypto::FormatType format;
        score::crypto::CryptoErrorCode daemon_error;
    };
    const std::array<Case, 3U> cases{{
        {score::crypto::ResourceType::kKeySlot,
         score::crypto::FormatType::kRaw,
         score::crypto::CryptoErrorCode::kInvalidResourceId},
        {score::crypto::ResourceType::kKey,
         static_cast<score::crypto::FormatType>(3U),
         score::crypto::CryptoErrorCode::kInvalidArgument},
        {score::crypto::ResourceType::kSharedSecret,
         score::crypto::FormatType::kRaw,
         score::crypto::CryptoErrorCode::kKeyOperationNotPermitted},
    }};

    for (const auto& test_case : cases)
    {
        auto connection = std::make_shared<RecordingConnection>();
        auto registry = std::make_shared<score::crypto::ShmRegionRegistry>(1024U);
        auto transcoder = std::make_shared<score::crypto::BufferShmTranscoder>(nullptr, registry);
        score::crypto::KeyManagementContextImpl context{connection, 44U, transcoder};
        auto key = KeyId(81U);
        key.type = test_case.type;
        std::array<std::uint8_t, 4U> output{};
        registry->Register({90U, reinterpret_cast<std::uintptr_t>(output.data()), output.size(), false});

        for (const auto action : {operations::KEY_GET_EXPORT_SIZE, operations::KEY_EXPORT})
        {
            auto reply = RecordingConnection::Success({common::actors::OP_ACTOR_KEY_MANAGEMENT, action}, {});
            reply.operations.front().result = static_cast<control::OperationResult>(test_case.daemon_error);
            connection->replies.push_back(std::move(reply));
        }

        auto size = context.GetExportKeySize(key, test_case.format);
        auto exported = context.ExportKey(key, {output.data(), output.size()}, test_case.format);

        ASSERT_FALSE(size.has_value());
        ASSERT_FALSE(exported.has_value());
        EXPECT_EQ(size.error(), score::crypto::MakeError(test_case.daemon_error));
        EXPECT_EQ(exported.error(), score::crypto::MakeError(test_case.daemon_error));
        ASSERT_EQ(connection->requests.size(), 2U);
        for (std::size_t i = 0U; i < connection->requests.size(); ++i)
        {
            const auto& operation = connection->requests[i].operations.front();
            EXPECT_EQ(operation.operationId.operationAction,
                      i == 0U ? operations::KEY_GET_EXPORT_SIZE : operations::KEY_EXPORT);
            ASSERT_GE(operation.parameters.size(), 2U);
            EXPECT_EQ(std::get<std::uint64_t>(operation.parameters[0]), key.id);
            EXPECT_EQ(std::get<std::uint32_t>(operation.parameters[1]), static_cast<std::uint32_t>(test_case.format));
        }
    }
}

TEST(KeyManagementContextKemTest, RejectsSharedSecretsAsKemInputKeys)
{
    const std::shared_ptr<RecordingConnection> connection = std::make_shared<RecordingConnection>();
    score::crypto::KeyManagementContextImpl context{connection, 44U};
    score::crypto::CryptoResourceId secret = KeyId(71U);
    secret.type = score::crypto::ResourceType::kSharedSecret;
    score::crypto::EncapsulateKeyParams encapsulate{};
    encapsulate.SetPeerPublicKey(secret).SetAlgorithm(score::crypto::AlgorithmId{kAlgorithm});
    std::array<std::uint8_t, 4U> output{};
    score::crypto::DecapsulateKeyParams decapsulate{};
    decapsulate.SetPrivateKey(secret)
        .SetAlgorithm(score::crypto::AlgorithmId{kAlgorithm})
        .SetCiphertext({output.data(), output.size()});

    const score::Result<score::crypto::EncapsulationResult> encapsulated =
        context.EncapsulateKey(encapsulate, {output.data(), output.size()});
    const score::Result<score::crypto::CryptoResourceGuard> decapsulated = context.DecapsulateKey(decapsulate);

    ASSERT_FALSE(encapsulated.has_value());
    ASSERT_FALSE(decapsulated.has_value());
    const score::result::Error invalid_argument =
        score::crypto::MakeError(score::crypto::CryptoErrorCode::kInvalidArgument);
    EXPECT_EQ(encapsulated.error(), invalid_argument);
    EXPECT_EQ(decapsulated.error(), invalid_argument);
    EXPECT_TRUE(connection->requests.empty());
}

TEST(KeyManagementContextKemTest, SharedSecretGuardDestructionSendsKeyRelease)
{
    const std::shared_ptr<RecordingConnection> connection = std::make_shared<RecordingConnection>();
    const std::shared_ptr<score::crypto::ShmRegionRegistry> registry =
        std::make_shared<score::crypto::ShmRegionRegistry>(1024U);
    const std::shared_ptr<score::crypto::BufferShmTranscoder> transcoder =
        std::make_shared<score::crypto::BufferShmTranscoder>(nullptr, registry);
    score::crypto::KeyManagementContextImpl context{connection, 44U, transcoder};
    const std::array<std::uint8_t, 4U> ciphertext{};
    registry->Register({89U, reinterpret_cast<std::uintptr_t>(ciphertext.data()), ciphertext.size(), false});
    score::crypto::DecapsulateKeyParams params{};
    params.SetPrivateKey(KeyId(21U))
        .SetAlgorithm(score::crypto::AlgorithmId{kAlgorithm})
        .SetCiphertext({ciphertext.data(), ciphertext.size()});
    connection->replies.push_back(RecordingConnection::Success(
        {score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT, operations::KEY_DECAPSULATE},
        {std::uint64_t{72U}, kProviderId}));
    {
        const score::Result<score::crypto::CryptoResourceGuard> secret = context.DecapsulateKey(params);
        ASSERT_TRUE(secret.has_value());
        EXPECT_EQ(secret->Id().type, score::crypto::ResourceType::kSharedSecret);
        ASSERT_EQ(connection->requests.size(), 1U);
    }

    ASSERT_EQ(connection->requests.size(), 2U);
    const control::ControlRequest& request = connection->requests.back();
    EXPECT_EQ(request.data_node_id, 44U);
    const control::SingleOperationRequest& release = request.operations.front();
    EXPECT_EQ(release.operationId.operationActor, score::crypto::daemon::common::actors::OP_ACTOR_KEY_MANAGEMENT);
    EXPECT_EQ(release.operationId.operationAction, operations::KEY_RELEASE);
    ASSERT_EQ(release.parameters.size(), 1U);
    EXPECT_EQ(std::get<std::uint64_t>(release.parameters.front()), 72U);
}

}  // namespace key_management_requests

}  // namespace
}  // namespace score::crypto
