// Fabric Registry — cases that hold the registry to its stated contract.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "fabric_registry/coordinator.hpp"
#include "fabric_registry/discovery.hpp"
#include "fabric_registry/persistence.hpp"
#include "fabric_registry/publisher.hpp"
#include "fabric_registry/transport.hpp"
#include "registry_test_support.hpp"
#include "test_harness.hpp"

namespace {

using namespace fabric_registry;

std::unique_ptr<Registry> registry_with(const std::function<void(RegistryLimits&)>& adjust, std::uint64_t seed) {
  RegistryOptions options = frtest::test_options(seed);
  adjust(options.limits);
  return std::make_unique<Registry>(options);
}

/// The checks of the harness leave the function they stand in, so a helper that
/// returns something uses this one.
void require(bool holds, const std::string& message) {
  if (!holds) {
    frtest::fail(__FILE__, __LINE__, message);
  }
}

std::shared_ptr<const EntityRecord> record_of(const Registry& registry, const CanonicalId& id) {
  std::shared_ptr<const EntityRecord> record;
  require(registry.lookup(id, record).code == OutcomeCode::Committed, "a step of the test did not succeed");
  require(record != nullptr, "the record is missing");
  return record;
}

CanonicalId register_device(Registry& registry, const std::string& label, const std::string& serial,
                            EntityClass entity_class = EntityClass::Switch) {
  const Outcome outcome = registry.register_entity(frtest::device_request(registry, label, serial, entity_class));
  require(outcome.committed(), outcome.render());
  return *outcome.record;
}

CanonicalId explicit_id(EntityClass entity_class, std::uint8_t tag) {
  IdBytes bytes{};
  bytes.fill(tag);
  return CanonicalId(entity_class, bytes);
}

/// A request for an identity the caller names, without any strong fact.
RegisterEntityRequest named_request(Registry& registry, const std::string& label, const CanonicalId& id) {
  RegisterEntityRequest request = frtest::device_request(registry, label, "unused", id.entity_class());
  request.canonical_id = id;
  request.derivation_namespace.clear();
  request.facts.clear();
  return request;
}

UpdateEvidenceRequest extension(Registry& registry, const std::string& label, const CanonicalId& target,
                                std::vector<IdentityFact> facts) {
  UpdateEvidenceRequest request;
  request.attempt = frtest::attempt_from(label);
  request.authority = registry.local_authority();
  request.target = target;
  request.facts = std::move(facts);
  request.provenance = frtest::real_provenance();
  request.evidence_class = EvidenceClass::DurableAuthority;
  request.merge_facts = true;
  return request;
}

RevalidateEntityRequest revalidation(Registry& registry, const std::string& label, const CanonicalId& target,
                                     std::vector<IdentityFact> facts) {
  RevalidateEntityRequest request;
  request.attempt = frtest::attempt_from(label);
  request.authority = registry.local_authority();
  request.target = target;
  request.facts = std::move(facts);
  request.provenance = frtest::real_provenance();
  request.evidence_class = EvidenceClass::DurableAuthority;
  request.merge_facts = true;
  return request;
}

/// Two facts that no device of these tests carries.
std::vector<IdentityFact> two_more_facts() {
  return {frtest::fact_of(IdentityFactKind::DeviceModel, "model-7"),
          frtest::fact_of(IdentityFactKind::ChassisId, "chassis-7")};
}

RetireEntityRequest retirement(Registry& registry, const std::string& label, const CanonicalId& target,
                               const std::string& reason) {
  RetireEntityRequest request;
  request.attempt = frtest::attempt_from(label);
  request.authority = registry.local_authority();
  request.target = target;
  request.reason = reason;
  return request;
}

SupersedeEntityRequest supersession(Registry& registry, const std::string& label, const CanonicalId& target,
                                    const CanonicalId& successor) {
  SupersedeEntityRequest request;
  request.attempt = frtest::attempt_from(label);
  request.authority = registry.local_authority();
  request.target = target;
  request.successor = successor;
  request.reason = "replaced";
  return request;
}

/// An observation that names `target` but disagrees with its serial number.
RegisterEntityRequest contradiction(Registry& registry, const std::string& label, const CanonicalId& target) {
  RegisterEntityRequest request = named_request(registry, label, target);
  request.facts.push_back(frtest::serial_fact("CONTRADICTION"));
  request.record_conflict = true;
  return request;
}

ResolveConflictRequest keep_current(Registry& registry, const std::string& label, const CanonicalId& target) {
  ResolveConflictRequest request;
  request.attempt = frtest::attempt_from(label);
  request.authority = registry.local_authority();
  request.target = target;
  request.resolution = ConflictResolution::KeepCurrent;
  request.reason = "the claimant keeps the identity";
  return request;
}

AuthorityClaim attach(Registry& registry, const std::string& name, const PublisherId& publisher = PublisherId{}) {
  PublisherAttachRequest request;
  request.publisher = publisher;
  request.name = name;
  const PublisherAttachResult result = registry.attach_publisher(request);
  require(result.outcome.committed(), result.outcome.render());
  AuthorityClaim claim;
  claim.publisher = result.publisher;
  claim.worker_boot = result.worker_boot;
  claim.epoch = result.epoch;
  return claim;
}

/// Saves `source` and loads the result into `target`.
Outcome carry_over(const Registry& source, Registry& target, const std::string& label) {
  const std::filesystem::path path = frtest::temporary_state_path("contract-" + label);
  frtest::remove_state(path);
  const Outcome saved = source.save(path);
  require(saved.committed(), saved.render());
  RecoveryReport report;
  const Outcome loaded = target.load(path, report);
  frtest::remove_state(path);
  return loaded;
}

persistence::DurableState durable_state_of(const Registry& registry, const std::string& label) {
  const std::filesystem::path path = frtest::temporary_state_path("contract-" + label);
  frtest::remove_state(path);
  require(registry.save(path).code == OutcomeCode::Committed, "a step of the test did not succeed");
  persistence::DurableState state;
  const Outcome read = persistence::read_state_file(path, registry.limits(), state);
  require(read.committed(), read.render());
  frtest::remove_state(path);
  return state;
}

/// Waits for a state that must come about. There is no way out: if it never
/// does, the run stands here and says so.
void wait_until(const std::function<bool()>& reached) {
  while (!reached()) {
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
}

std::unique_ptr<Coordinator> start_coordinator(const CoordinatorOptions& options) {
  std::string error;
  std::unique_ptr<Coordinator> coordinator = Coordinator::start(options, error);
  require(coordinator != nullptr, error);
  return coordinator;
}

std::unique_ptr<PublisherClient> connect_client(const Endpoint& endpoint, const std::string& name,
                                                const PublisherId& publisher = PublisherId{}) {
  PublisherClientOptions options;
  options.coordinator = endpoint;
  options.name = name;
  options.publisher = publisher;
  // These clients send no heartbeats and are compared by what they do.
  options.transport.heartbeat_timeout = std::chrono::minutes(10);
  std::string error;
  std::unique_ptr<PublisherClient> client = PublisherClient::connect(options, error);
  require(client != nullptr, error);
  return client;
}

RegisterEntityRequest remote_device(const std::string& label, const std::string& serial) {
  RegisterEntityRequest request;
  request.attempt = frtest::attempt_from(label);
  request.entity_class = EntityClass::Switch;
  request.derivation_namespace = "test/namespace-a";
  request.friendly_name = label;
  request.facts.push_back(frtest::serial_fact(serial));
  request.provenance = frtest::real_provenance();
  request.evidence_class = EvidenceClass::ProcessBound;
  return request;
}

CoordinatorOptions patient_coordinator() {
  CoordinatorOptions options;
  options.transport.heartbeat_timeout = std::chrono::minutes(10);
  return options;
}

/// Serves one client: completes its handshake and hands every later frame to
/// `serve`.
class ScriptedCoordinator {
public:
  using Serve = std::function<void(Connection&, const Frame&)>;

  explicit ScriptedCoordinator(Serve serve) : serve_(std::move(serve)) {
    std::string error;
    std::optional<TcpListener> listener = TcpListener::bind(Endpoint{"127.0.0.1", 0}, error);
    FR_CHECK_MSG(listener.has_value(), error);
    listener_ = std::make_unique<TcpListener>(std::move(*listener));
    thread_ = std::thread([this]() { run(); });
  }
  ~ScriptedCoordinator() {
    stop_.store(true);
    thread_.join();
  }
  ScriptedCoordinator(const ScriptedCoordinator&) = delete;
  ScriptedCoordinator& operator=(const ScriptedCoordinator&) = delete;

  Endpoint endpoint() const { return listener_->endpoint(); }

private:
  void run() {
    std::string error;
    std::optional<Socket> socket;
    while (!socket.has_value() && !stop_.load()) {
      socket = listener_->accept(std::chrono::milliseconds(20), stop_, error);
    }
    if (!socket.has_value()) {
      return;
    }
    Connection connection(std::move(*socket), TransportConfig{});
    while (!stop_.load()) {
      const FrameDecodeResult result = connection.receive(std::chrono::milliseconds(20), error);
      if (result.status != FrameDecodeStatus::Complete) {
        if (!error.empty()) {
          return;
        }
        continue;
      }
      if (result.frame.type == MessageType::Hello) {
        HelloResponse hello;
        hello.accepted = true;
        hello.protocol_version = 1;
        hello.coordinator_epoch = CoordinatorEpoch::first();
        connection.send(MessageType::HelloAck, result.frame.request_id, encode_hello_response(hello), error);
      } else if (result.frame.type == MessageType::AttachPublisher) {
        IdBytes bytes{};
        bytes.fill(7);
        PublisherAttachResult attached;
        attached.outcome = Outcome(OutcomeCode::Committed, "attached");
        attached.publisher = PublisherId::from_bytes(bytes);
        attached.worker_boot = WorkerBootId::from_bytes(bytes);
        attached.epoch = CoordinatorEpoch::first();
        connection.send(MessageType::AttachPublisherAck, result.frame.request_id, encode_attach_response(attached),
                        error);
      } else {
        serve_(connection, result.frame);
      }
    }
  }

  Serve serve_;
  std::unique_ptr<TcpListener> listener_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
};

} // namespace

// ----- what a record may become -------------------------------------------

FR_TEST_CASE(contract, an_update_obeys_the_fact_bound) {
  auto registry = registry_with([](RegistryLimits& limits) { limits.max_facts_per_entity = 2; }, 1);
  const CanonicalId id = register_device(*registry, "bound-update", "BOUND-1");
  const Outcome outcome = registry->update_evidence(extension(*registry, "bound-extend", id, two_more_facts()));
  FR_CHECK_MSG(outcome.code == OutcomeCode::ResourceLimit, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->facts.size(), std::size_t{1});
}

FR_TEST_CASE(contract, a_revalidation_obeys_the_fact_bound) {
  auto registry = registry_with([](RegistryLimits& limits) { limits.max_facts_per_entity = 2; }, 2);
  const CanonicalId id = register_device(*registry, "bound-revalidate", "BOUND-2");
  const Outcome outcome = registry->revalidate_entity(revalidation(*registry, "bound-fresh", id, two_more_facts()));
  FR_CHECK_MSG(outcome.code == OutcomeCode::ResourceLimit, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->facts.size(), std::size_t{1});
}

FR_TEST_CASE(contract, a_repeated_registration_obeys_the_fact_bound) {
  auto registry = registry_with([](RegistryLimits& limits) { limits.max_facts_per_entity = 2; }, 3);
  const CanonicalId id = register_device(*registry, "bound-first", "BOUND-3");
  const char* const models[] = {"model-7", "model-8"};
  RegisterEntityRequest second = frtest::device_request(*registry, "bound-second", "BOUND-3");
  second.facts.push_back(frtest::fact_of(IdentityFactKind::DeviceModel, models[0]));
  FR_CHECK_EQ(registry->register_entity(second).code, OutcomeCode::Committed);
  RegisterEntityRequest third = frtest::device_request(*registry, "bound-third", "BOUND-3");
  third.facts.push_back(frtest::fact_of(IdentityFactKind::FirmwareFamily, models[1]));
  const Outcome outcome = registry->register_entity(third);
  FR_CHECK_MSG(outcome.code == OutcomeCode::ResourceLimit, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->facts.size(), std::size_t{2});
}

FR_TEST_CASE(contract, a_record_grown_by_updates_obeys_its_size) {
  auto registry = registry_with([](RegistryLimits& limits) { limits.max_record_bytes = 512; }, 4);
  const CanonicalId id = register_device(*registry, "size-first", "SIZE-1");
  const std::string long_model(300, 'm');
  const std::string long_family(300, 'f');
  FR_CHECK_EQ(registry->update_evidence(extension(*registry, "size-model", id,
                                                  {frtest::fact_of(IdentityFactKind::DeviceModel, long_model)})).code,
              OutcomeCode::Committed);
  const Outcome outcome = registry->update_evidence(extension(
      *registry, "size-family", id, {frtest::fact_of(IdentityFactKind::FirmwareFamily, long_family)}));
  FR_CHECK_MSG(outcome.code == OutcomeCode::ResourceLimit, outcome.render());
}

FR_TEST_CASE(contract, the_alias_table_bound_covers_updates) {
  auto registry = registry_with([](RegistryLimits& limits) { limits.max_alias_entries = 1; }, 5);
  RegisterEntityRequest first = frtest::device_request(*registry, "alias-first", "ALIAS-1");
  first.aliases.push_back(frtest::alias_of(AliasNamespace::ExternalCmdbId, "cmdb-1"));
  FR_CHECK_EQ(registry->register_entity(first).code, OutcomeCode::Committed);
  RegisterEntityRequest second = frtest::device_request(*registry, "alias-second", "ALIAS-1");
  second.aliases.push_back(frtest::alias_of(AliasNamespace::ExternalCmdbId, "cmdb-2"));
  const Outcome outcome = registry->register_entity(second);
  FR_CHECK_MSG(outcome.code == OutcomeCode::ResourceLimit, outcome.render());
  FR_CHECK_EQ(registry->stats().indexed_aliases, std::size_t{1});
}

FR_TEST_CASE(contract, an_extension_cannot_contradict_the_record) {
  auto registry = frtest::make_registry(6);
  const CanonicalId id = register_device(*registry, "extend", "TRUE-SERIAL");
  const Outcome outcome =
      registry->update_evidence(extension(*registry, "extend-other", id, {frtest::serial_fact("OTHER-SERIAL")}));
  FR_CHECK_MSG(outcome.code == OutcomeCode::IdentityConflict, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->facts.size(), std::size_t{1});
}

FR_TEST_CASE(contract, a_revalidation_cannot_contradict_the_record) {
  auto registry = frtest::make_registry(7);
  const CanonicalId id = register_device(*registry, "refresh", "TRUE-SERIAL");
  const Outcome outcome =
      registry->revalidate_entity(revalidation(*registry, "refresh-other", id, {frtest::serial_fact("OTHER-SERIAL")}));
  FR_CHECK_MSG(outcome.code == OutcomeCode::IdentityConflict, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->facts.size(), std::size_t{1});
}

FR_TEST_CASE(contract, a_reason_obeys_the_string_bound) {
  auto registry = frtest::make_registry(8);
  const CanonicalId id = register_device(*registry, "reason", "REASON-1");
  const std::string too_long(registry->limits().max_string_bytes + 1, 'r');
  const Outcome outcome = registry->retire_entity(retirement(*registry, "reason-long", id, too_long));
  FR_CHECK_MSG(outcome.code == OutcomeCode::ResourceLimit, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->lifecycle, Lifecycle::Current);
}

FR_TEST_CASE(contract, a_reason_must_be_text_that_can_be_stored) {
  auto registry = frtest::make_registry(9);
  const CanonicalId first = register_device(*registry, "text-first", "TEXT-1");
  const CanonicalId second = register_device(*registry, "text-second", "TEXT-2");
  const std::string unusable("line\x01break");
  SupersedeEntityRequest supersede = supersession(*registry, "text-supersede", first, second);
  supersede.reason = unusable;
  FR_CHECK_EQ(registry->supersede_entity(supersede).code, OutcomeCode::MalformedRequest);
  FR_CHECK_EQ(registry->register_entity(contradiction(*registry, "text-conflict", second)).code,
              OutcomeCode::Committed);
  ResolveConflictRequest resolve = keep_current(*registry, "text-resolve", second);
  resolve.reason = unusable;
  FR_CHECK_EQ(registry->resolve_conflict(resolve).code, OutcomeCode::MalformedRequest);
  FR_CHECK_EQ(registry->retire_entity(retirement(*registry, "text-retire", first, "done")).code,
              OutcomeCode::Committed);
  TombstoneEntityRequest tombstone;
  tombstone.attempt = frtest::attempt_from("text-tombstone");
  tombstone.authority = registry->local_authority();
  tombstone.target = first;
  tombstone.reason = unusable;
  FR_CHECK_EQ(registry->tombstone_entity(tombstone).code, OutcomeCode::MalformedRequest);
}

// ----- what an observation may do -----------------------------------------

FR_TEST_CASE(contract, an_observation_leaves_an_existing_record_untouched) {
  auto registry = frtest::make_registry(10);
  const CanonicalId id = register_device(*registry, "observed", "OBS-1");
  RegisterEntityRequest observation = frtest::device_request(*registry, "observation", "OBS-1");
  observation.admission = AdmissionMode::AllowObservation;
  observation.aliases.push_back(frtest::alias_of(AliasNamespace::ExternalCmdbId, "cmdb-observed"));
  const Outcome outcome = registry->register_entity(observation);
  FR_CHECK_MSG(outcome.code == OutcomeCode::Idempotent, outcome.render());
  const std::shared_ptr<const EntityRecord> record = record_of(*registry, id);
  FR_CHECK_EQ(record->record_generation.value(), std::uint64_t{1});
  FR_CHECK(record->aliases.empty());
}

FR_TEST_CASE(contract, an_observation_cannot_freeze_a_record) {
  auto registry = frtest::make_registry(11);
  const CanonicalId id = register_device(*registry, "frozen", "FREEZE-1");
  RegisterEntityRequest observation = contradiction(*registry, "freeze", id);
  observation.admission = AdmissionMode::AllowObservation;
  const Outcome outcome = registry->register_entity(observation);
  FR_CHECK_MSG(outcome.code == OutcomeCode::IdentityConflict, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->lifecycle, Lifecycle::Current);
}

FR_TEST_CASE(contract, a_conflict_respects_the_expected_generation) {
  auto registry = frtest::make_registry(12);
  const CanonicalId id = register_device(*registry, "expected", "EXPECT-1");
  FR_CHECK_EQ(registry->update_evidence(extension(*registry, "expected-model", id,
                                                  {frtest::fact_of(IdentityFactKind::DeviceModel, "m")})).code,
              OutcomeCode::Committed);
  RegisterEntityRequest stale = contradiction(*registry, "expected-stale", id);
  stale.expected_generation = RecordGeneration::first();
  const Outcome outcome = registry->register_entity(stale);
  FR_CHECK_MSG(outcome.code == OutcomeCode::StaleGeneration, outcome.render());
  FR_CHECK_EQ(record_of(*registry, id)->lifecycle, Lifecycle::Current);
}

// ----- one identity, one record -------------------------------------------

FR_TEST_CASE(contract, one_piece_of_hardware_is_not_two_kinds_of_entity) {
  auto registry = frtest::make_registry(13);
  const CanonicalId nic = register_device(*registry, "kind-nic", "KIND-1", EntityClass::Nic);
  const Outcome outcome = registry->register_entity(
      frtest::device_request(*registry, "kind-smartnic", "KIND-1", EntityClass::SmartNic));
  FR_CHECK_MSG(outcome.code == OutcomeCode::IdentityConflict, outcome.render());
  const std::shared_ptr<const EntityRecord> record = record_of(*registry, nic);
  FR_CHECK_EQ(record->record_generation.value(), std::uint64_t{1});
  FR_CHECK_EQ(record->friendly_name, std::string("kind-nic"));
}

FR_TEST_CASE(contract, an_attachment_stays_inside_the_entity_class) {
  auto registry = frtest::make_registry(14);
  const CanonicalId nic = register_device(*registry, "class-nic", "CLASS-1", EntityClass::Nic);
  RegisterEntityRequest foreign = frtest::device_request(*registry, "class-switch", "CLASS-2", EntityClass::Switch);
  foreign.facts = {frtest::fact_of(IdentityFactKind::ChassisId, "chassis-foreign")};
  foreign.resolution = ReconcileResolution::ForceExisting;
  foreign.resolve_to = nic;
  const Outcome outcome = registry->register_entity(foreign);
  FR_CHECK_MSG(outcome.code == OutcomeCode::IdentityConflict, outcome.render());
  FR_CHECK_EQ(record_of(*registry, nic)->facts.size(), std::size_t{1});
}

FR_TEST_CASE(contract, an_attachment_cannot_duplicate_live_hardware) {
  auto registry = frtest::make_registry(15);
  const CanonicalId holder = register_device(*registry, "dup-holder", "DUP-1");
  const CanonicalId other = explicit_id(EntityClass::Switch, 0x51);
  FR_CHECK_EQ(registry->register_entity(named_request(*registry, "dup-other", other)).code, OutcomeCode::Committed);
  RegisterEntityRequest attachment = frtest::device_request(*registry, "dup-attach", "DUP-1");
  attachment.resolution = ReconcileResolution::ForceExisting;
  attachment.resolve_to = other;
  const Outcome outcome = registry->register_entity(attachment);
  FR_CHECK_MSG(outcome.code == OutcomeCode::DuplicateIdentity, outcome.render());
  FR_CHECK(outcome.record == std::optional<CanonicalId>(holder));
  FR_CHECK(record_of(*registry, other)->facts.empty());
}

FR_TEST_CASE(contract, a_derived_identity_never_merges_into_a_foreign_record) {
  auto registry = frtest::make_registry(16);
  const RegisterEntityRequest device = frtest::device_request(*registry, "collision", "COLLISION-1");
  const CanonicalIdResult derived =
      derive_canonical_id(device.entity_class, device.derivation_namespace, device.facts, 1024);
  FR_CHECK(derived.id.has_value());
  FR_CHECK_EQ(registry->register_entity(named_request(*registry, "collision-holder", *derived.id)).code,
              OutcomeCode::Committed);
  const Outcome outcome = registry->register_entity(device);
  FR_CHECK_MSG(outcome.code == OutcomeCode::DuplicateIdentity, outcome.render());
  FR_CHECK_EQ(record_of(*registry, *derived.id)->record_generation.value(), std::uint64_t{1});
}

FR_TEST_CASE(contract, a_closed_record_cannot_become_a_successor) {
  auto registry = frtest::make_registry(17);
  const CanonicalId live = register_device(*registry, "closed-live", "CLOSED-1");
  const CanonicalId retired = register_device(*registry, "closed-retired", "CLOSED-2");
  const CanonicalId superseded = register_device(*registry, "closed-superseded", "CLOSED-3");
  FR_CHECK_EQ(registry->retire_entity(retirement(*registry, "closed-retire", retired, "gone")).code,
              OutcomeCode::Committed);
  FR_CHECK_EQ(registry->supersede_entity(supersession(*registry, "closed-supersede", superseded, live)).code,
              OutcomeCode::Committed);
  FR_CHECK_EQ(registry->supersede_entity(supersession(*registry, "closed-to-retired", live, retired)).code,
              OutcomeCode::IllegalTransition);
  FR_CHECK_EQ(registry->supersede_entity(supersession(*registry, "closed-to-superseded", live, superseded)).code,
              OutcomeCode::IllegalTransition);
  FR_CHECK_EQ(record_of(*registry, live)->lifecycle, Lifecycle::Current);
}

FR_TEST_CASE(contract, another_successor_is_not_an_idempotent_replay) {
  auto registry = frtest::make_registry(18);
  const CanonicalId old_id = register_device(*registry, "succession-old", "SUCC-1");
  const CanonicalId first = register_device(*registry, "succession-first", "SUCC-2");
  const CanonicalId second = register_device(*registry, "succession-second", "SUCC-3");
  FR_CHECK_EQ(registry->supersede_entity(supersession(*registry, "succession-one", old_id, first)).code,
              OutcomeCode::Committed);
  const Outcome outcome = registry->supersede_entity(supersession(*registry, "succession-two", old_id, second));
  FR_CHECK_MSG(outcome.code == OutcomeCode::Superseded, outcome.render());
  FR_CHECK_EQ(registry->supersede_entity(supersession(*registry, "succession-same", old_id, first)).code,
              OutcomeCode::Idempotent);
}

FR_TEST_CASE(contract, an_alias_can_be_released_after_the_record_moved) {
  auto registry = frtest::make_registry(19);
  IdBytes bytes{};
  bytes.fill(0x31);
  const FabricId first = FabricId::from_bytes(bytes);
  bytes.fill(0x32);
  const FabricId second = FabricId::from_bytes(bytes);
  RegisterEntityRequest request = frtest::device_request(*registry, "moved", "MOVED-1");
  request.scope.fabric = first;
  request.aliases.push_back(frtest::alias_of(AliasNamespace::HostName, "sw1.example.net"));
  const Outcome created = registry->register_entity(request);
  FR_CHECK_MSG(created.committed(), created.render());
  RegisterEntityRequest move = frtest::device_request(*registry, "moved-again", "MOVED-1");
  move.scope.fabric = second;
  FR_CHECK_EQ(registry->register_entity(move).code, OutcomeCode::Committed);

  AliasMutationRequest release;
  release.attempt = frtest::attempt_from("moved-release");
  release.authority = registry->local_authority();
  release.target = *created.record;
  release.alias = frtest::alias_of(AliasNamespace::HostName, "sw1.example.net");
  const Outcome outcome = registry->detach_alias(release);
  FR_CHECK_MSG(outcome.committed(), outcome.render());
  FR_CHECK(record_of(*registry, *created.record)->aliases.empty());
  FR_CHECK_EQ(registry->stats().indexed_aliases, std::size_t{0});
}

FR_TEST_CASE(contract, reconciliation_refuses_what_registration_refuses) {
  auto registry = frtest::make_registry(20);
  const CanonicalId id = register_device(*registry, "agree", "AGREE-1");
  ReconcileObservationRequest request;
  request.attempt = frtest::attempt_from("agree-force");
  request.authority = registry->local_authority();
  request.entity_class = EntityClass::Switch;
  request.facts = {frtest::serial_fact("AGREE-OTHER")};
  request.provenance = frtest::real_provenance();
  request.resolution = ReconcileResolution::ForceExisting;
  request.resolve_to = id;
  const ReconcileResult result = registry->reconcile_observation(request);
  FR_CHECK_MSG(result.outcome.code == OutcomeCode::IdentityConflict, result.outcome.render());
  FR_CHECK_EQ(result.detail.match, MatchClass::Conflicting);
  FR_CHECK_EQ(result.detail.conflicting_facts.size(), std::size_t{1});
}

FR_TEST_CASE(contract, reconciliation_reports_an_alias_that_points_elsewhere) {
  auto registry = frtest::make_registry(21);
  const CanonicalId first = register_device(*registry, "elsewhere-first", "ELSE-1");
  RegisterEntityRequest second = frtest::device_request(*registry, "elsewhere-second", "ELSE-2");
  second.aliases.push_back(frtest::alias_of(AliasNamespace::ExternalCmdbId, "cmdb-second"));
  FR_CHECK_EQ(registry->register_entity(second).code, OutcomeCode::Committed);
  ReconcileObservationRequest request;
  request.attempt = frtest::attempt_from("elsewhere-observation");
  request.authority = registry->local_authority();
  request.entity_class = EntityClass::Switch;
  request.facts = {frtest::serial_fact("ELSE-1")};
  request.aliases = second.aliases;
  request.provenance = frtest::real_provenance();
  const ReconcileResult result = registry->reconcile_observation(request);
  FR_CHECK_MSG(result.outcome.code == OutcomeCode::AliasConflict, result.outcome.render());
  FR_CHECK_EQ(result.detail.match, MatchClass::Conflicting);
  FR_CHECK(result.detail.matched == std::optional<CanonicalId>(first));
}

// ----- authority that has lapsed ------------------------------------------

FR_TEST_CASE(contract, a_lapsed_claim_does_not_return_as_current) {
  auto registry = frtest::make_registry(22);
  const AuthorityClaim claim = attach(*registry, "agent");
  RegisterEntityRequest request =
      frtest::device_request(*registry, "lapsed", "LAPSED-1", EntityClass::Switch, "test/namespace-a",
                             EvidenceClass::ProcessBound);
  request.authority = claim;
  const Outcome created = registry->register_entity(request);
  FR_CHECK_MSG(created.committed(), created.render());
  FR_CHECK_EQ(registry->register_entity(contradiction(*registry, "lapsed-conflict", *created.record)).code,
              OutcomeCode::Committed);
  std::size_t demoted = 0;
  FR_CHECK_EQ(registry->fence_publisher(claim.publisher, FenceReason::SessionLost, demoted).code,
              OutcomeCode::Committed);
  FR_CHECK_EQ(registry->resolve_conflict(keep_current(*registry, "lapsed-keep", *created.record)).code,
              OutcomeCode::Committed);
  FR_CHECK_EQ(record_of(*registry, *created.record)->lifecycle, Lifecycle::RevalidationRequired);
  FR_CHECK(!registry->is_current(*created.record));
  auto next = frtest::make_registry(23);
  const Outcome loaded = carry_over(*registry, *next, "lapsed");
  FR_CHECK_MSG(loaded.committed(), loaded.render());
}

FR_TEST_CASE(contract, a_restart_ends_the_evidence_of_a_frozen_record) {
  auto registry = frtest::make_registry(24);
  const Outcome created = registry->register_entity(
      frtest::device_request(*registry, "frozen-restart", "FROZEN-1", EntityClass::Switch, "test/namespace-a",
                             EvidenceClass::ProcessBound));
  FR_CHECK_MSG(created.committed(), created.render());
  FR_CHECK_EQ(registry->register_entity(contradiction(*registry, "frozen-conflict", *created.record)).code,
              OutcomeCode::Committed);
  auto next = frtest::make_registry(25);
  FR_CHECK_EQ(carry_over(*registry, *next, "frozen").code, OutcomeCode::Committed);
  FR_CHECK(!record_of(*next, *created.record)->evidence.valid);
  FR_CHECK_EQ(next->resolve_conflict(keep_current(*next, "frozen-keep", *created.record)).code,
              OutcomeCode::Committed);
  FR_CHECK(!next->is_current(*created.record));
}

// ----- what is saved can be loaded ----------------------------------------

FR_TEST_CASE(contract, a_long_alias_leaves_the_state_loadable) {
  auto registry = frtest::make_registry(26);
  const CanonicalId id = register_device(*registry, "long-alias", "LONG-1");
  AliasMutationRequest request;
  request.attempt = frtest::attempt_from("long-alias-attach");
  request.authority = registry->local_authority();
  request.target = id;
  request.alias = frtest::alias_of(AliasNamespace::CloudResourceId, std::string(1024, 'a'));
  FR_CHECK_EQ(registry->attach_alias(request).code, OutcomeCode::Committed);
  auto next = frtest::make_registry(27);
  const Outcome loaded = carry_over(*registry, *next, "long-alias");
  FR_CHECK_MSG(loaded.committed(), loaded.render());
  FR_CHECK_EQ(record_of(*next, id)->aliases.size(), std::size_t{1});
}

FR_TEST_CASE(contract, a_small_string_bound_leaves_the_state_loadable) {
  const auto small = [](RegistryLimits& limits) { limits.max_string_bytes = 32; };
  auto registry = registry_with(small, 28);
  const CanonicalId id = register_device(*registry, "small", "SMALL-1");
  auto next = registry_with(small, 29);
  const Outcome loaded = carry_over(*registry, *next, "small");
  FR_CHECK_MSG(loaded.committed(), loaded.render());
  auto third = registry_with(small, 30);
  const Outcome again = carry_over(*next, *third, "small");
  FR_CHECK_MSG(again.committed(), again.render());
  FR_CHECK_EQ(record_of(*third, id)->lifecycle, Lifecycle::Current);
}

FR_TEST_CASE(contract, a_record_at_its_bound_leaves_the_state_loadable) {
  const auto bounded = [](RegistryLimits& limits) { limits.max_record_bytes = 1024; };
  auto registry = registry_with(bounded, 31);
  RegisterEntityRequest request = frtest::device_request(*registry, "full", "FULL-1");
  request.metadata.push_back(MetadataEntry{"note", std::string(850, 'n')});
  const Outcome created = registry->register_entity(request);
  FR_CHECK_MSG(created.committed(), created.render());
  auto next = registry_with(bounded, 32);
  const Outcome loaded = carry_over(*registry, *next, "full");
  FR_CHECK_MSG(loaded.committed(), loaded.render());
}

FR_TEST_CASE(contract, fenced_incarnations_stay_bounded_across_restarts) {
  const auto bounded = [](RegistryLimits& limits) { limits.max_fenced_boots_per_publisher = 2; };
  auto registry = registry_with(bounded, 33);
  const PublisherId publisher = attach(*registry, "agent").publisher;
  for (int round = 0; round < 2; ++round) {
    FR_CHECK_EQ(attach(*registry, "agent", publisher).publisher, publisher);
  }
  auto second = registry_with(bounded, 34);
  FR_CHECK_EQ(carry_over(*registry, *second, "fenced").code, OutcomeCode::Committed);
  auto third = registry_with(bounded, 35);
  const Outcome again = carry_over(*second, *third, "fenced");
  FR_CHECK_MSG(again.committed(), again.render());
  FR_CHECK_EQ(third->publisher(publisher)->fenced_boots.size(), std::size_t{2});
}

FR_TEST_CASE(contract, restarts_do_not_add_publishers) {
  auto registry = frtest::make_registry(36);
  FR_CHECK_EQ(registry->stats().publishers, std::size_t{1});
  for (std::uint64_t round = 0; round < 4; ++round) {
    auto next = frtest::make_registry(40 + round);
    FR_CHECK_EQ(carry_over(*registry, *next, "publishers").code, OutcomeCode::Committed);
    registry = std::move(next);
  }
  FR_CHECK_EQ(registry->stats().publishers, std::size_t{1});
  FR_CHECK_EQ(registry->stats().active_publishers, std::size_t{1});
}

FR_TEST_CASE(contract, a_replay_by_the_embedded_publisher_survives_a_restart) {
  auto registry = frtest::make_registry(45);
  RegisterEntityRequest request = frtest::device_request(*registry, "embedded", "EMBEDDED-1");
  FR_CHECK_EQ(registry->register_entity(request).code, OutcomeCode::Committed);
  auto next = frtest::make_registry(46);
  FR_CHECK_EQ(carry_over(*registry, *next, "embedded").code, OutcomeCode::Committed);
  request.authority = next->local_authority();
  const Outcome replayed = next->register_entity(request);
  FR_CHECK_MSG(replayed.code == OutcomeCode::Idempotent, replayed.render());
}

FR_TEST_CASE(contract, the_idempotency_log_keeps_its_order_across_a_restart) {
  const auto bounded = [](RegistryLimits& limits) { limits.max_idempotency_entries_per_publisher = 3; };
  const auto attempt = [](std::uint8_t tag) {
    IdBytes bytes{};
    bytes.fill(tag);
    return RegistrationId::from_bytes(bytes);
  };
  auto registry = registry_with(bounded, 47);
  AuthorityClaim claim = attach(*registry, "agent");
  // The newest attempt carries the smallest identifier.
  RegisterEntityRequest newest;
  const std::uint8_t tags[] = {0x30, 0x20, 0x10};
  for (const std::uint8_t tag : tags) {
    newest = frtest::device_request(*registry, "ordered", "ORDER-" + std::to_string(tag));
    newest.attempt = attempt(tag);
    newest.authority = claim;
    FR_CHECK_EQ(registry->register_entity(newest).code, OutcomeCode::Committed);
  }
  auto next = registry_with(bounded, 48);
  FR_CHECK_EQ(carry_over(*registry, *next, "ordered").code, OutcomeCode::Committed);
  claim = attach(*next, "agent", claim.publisher);
  RegisterEntityRequest one_more = frtest::device_request(*next, "ordered", "ORDER-MORE");
  one_more.attempt = attempt(0x40);
  one_more.authority = claim;
  FR_CHECK_EQ(next->register_entity(one_more).code, OutcomeCode::Committed);
  newest.authority = claim;
  const Outcome replayed = next->register_entity(newest);
  FR_CHECK_MSG(replayed.code == OutcomeCode::Idempotent, replayed.render());
}

FR_TEST_CASE(contract, loading_never_moves_the_epoch_back) {
  auto registry = frtest::make_registry(49);
  register_device(*registry, "epoch", "EPOCH-1");
  RegistryOptions options = frtest::test_options(50);
  options.initial_epoch = CoordinatorEpoch(10);
  Registry next(options);
  FR_CHECK_EQ(carry_over(*registry, next, "epoch-back").code, OutcomeCode::Committed);
  FR_CHECK_EQ(next.epoch().value(), std::uint64_t{11});
}

FR_TEST_CASE(contract, every_byte_of_the_integrity_digest_counts) {
  auto registry = frtest::make_registry(51);
  register_device(*registry, "integrity", "INTEGRITY-1");
  const persistence::DurableState state = durable_state_of(*registry, "integrity");
  std::vector<std::uint8_t> image = persistence::encode_state(state, registry->limits());
  persistence::DurableState decoded;
  FR_CHECK_EQ(persistence::decode_state(image, registry->limits(), decoded).code, OutcomeCode::Committed);
  image.back() = static_cast<std::uint8_t>(image.back() ^ 0x01u);
  FR_CHECK_EQ(persistence::decode_state(image, registry->limits(), decoded).code, OutcomeCode::IntegrityFailure);
}

FR_TEST_CASE(contract, a_unique_alias_bound_twice_is_not_loaded) {
  auto registry = frtest::make_registry(52);
  RegisterEntityRequest request = frtest::device_request(*registry, "twice-first", "TWICE-1");
  request.aliases.push_back(frtest::alias_of(AliasNamespace::ExternalCmdbId, "cmdb-twice"));
  FR_CHECK_EQ(registry->register_entity(request).code, OutcomeCode::Committed);
  register_device(*registry, "twice-second", "TWICE-2");
  persistence::DurableState state = durable_state_of(*registry, "twice");
  FR_CHECK_EQ(state.records.size(), std::size_t{2});
  const std::vector<AliasKey> alias = state.records[0].aliases.empty() ? state.records[1].aliases
                                                                      : state.records[0].aliases;
  state.records[0].aliases = alias;
  state.records[1].aliases = alias;
  state.digest = state.recompute_digest();
  persistence::DurableState decoded;
  const Outcome outcome =
      persistence::decode_state(persistence::encode_state(state, registry->limits()), registry->limits(), decoded);
  FR_CHECK_MSG(outcome.code == OutcomeCode::IntegrityFailure, outcome.render());
}

FR_TEST_CASE(contract, facts_out_of_order_are_not_loaded) {
  auto registry = frtest::make_registry(53);
  RegisterEntityRequest request = frtest::device_request(*registry, "order", "ORDER-1");
  request.facts.push_back(frtest::fact_of(IdentityFactKind::ChassisId, "chassis-order"));
  const Outcome created = registry->register_entity(request);
  FR_CHECK_MSG(created.committed(), created.render());
  persistence::DurableState state = durable_state_of(*registry, "order");
  FR_CHECK_EQ(state.records.size(), std::size_t{1});
  // A binary search over these would no longer find what the record says.
  std::reverse(state.records[0].facts.begin(), state.records[0].facts.end());
  state.digest = state.recompute_digest();
  persistence::DurableState decoded;
  const Outcome outcome =
      persistence::decode_state(persistence::encode_state(state, registry->limits()), registry->limits(), decoded);
  FR_CHECK_MSG(outcome.code == OutcomeCode::IntegrityFailure, outcome.render());
}

FR_TEST_CASE(contract, concurrent_saves_do_not_cost_each_other) {
  auto registry = frtest::make_registry(54);
  register_device(*registry, "saves", "SAVES-1");
  const std::filesystem::path path = frtest::temporary_state_path("contract-saves");
  frtest::remove_state(path);
  std::atomic<int> waiting{0};
  std::atomic<int> refused{0};
  std::vector<std::thread> savers;
  for (int index = 0; index < 4; ++index) {
    savers.emplace_back([&]() {
      ++waiting;
      while (waiting.load() < 4) {
        std::this_thread::yield();
      }
      for (int round = 0; round < 15; ++round) {
        if (!registry->save(path, false).committed()) {
          ++refused;
        }
      }
    });
  }
  for (std::thread& saver : savers) {
    saver.join();
  }
  FR_CHECK_EQ(refused.load(), 0);
  frtest::remove_state(path);
}

FR_TEST_CASE(contract, a_reader_does_not_cost_a_save) {
  auto registry = frtest::make_registry(55);
  register_device(*registry, "reader", "READER-1");
  const std::filesystem::path path = frtest::temporary_state_path("contract-reader");
  frtest::remove_state(path);
  FR_CHECK_EQ(registry->save(path).code, OutcomeCode::Committed);
  std::ifstream reading(path, std::ios::binary);
  FR_CHECK(reading.good());
  std::atomic<bool> done{false};
  // The reader lets go once the writer has the new state ready next to the old.
  std::thread reader([&]() {
    const std::filesystem::path temporary = persistence::temporary_path_for(path);
    std::error_code error;
    while (!done.load() && !std::filesystem::exists(temporary, error)) {
      std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    reading.close();
  });
  const Outcome saved = registry->save(path);
  done.store(true);
  reader.join();
  FR_CHECK_MSG(saved.committed(), saved.render());
  frtest::remove_state(path);
}

// ----- discovery ----------------------------------------------------------

FR_TEST_CASE(contract, observations_of_one_host_do_not_share_a_unique_alias) {
  const DiscoveryReport report = discover_local_host(DiscoveryOptions{});
  std::set<std::pair<AliasNamespace, std::string>> held;
  for (const DiscoveryObservation& observation : report.observations) {
    for (const AliasInput& alias : observation.aliases) {
      if (alias_is_unique(alias.alias_namespace)) {
        FR_CHECK_MSG(held.emplace(alias.alias_namespace, alias.value).second,
                     "two observations carry the unique alias " + alias.value);
      }
    }
  }
}

// ----- coordinator and client ---------------------------------------------

FR_TEST_CASE(contract, the_end_of_an_old_session_leaves_the_successor_attached) {
  std::unique_ptr<Coordinator> coordinator = start_coordinator(patient_coordinator());
  std::unique_ptr<PublisherClient> first = connect_client(coordinator->endpoint(), "agent");
  std::unique_ptr<PublisherClient> second =
      connect_client(coordinator->endpoint(), "agent", first->authority().publisher);
  first->close();
  wait_until([&]() { return coordinator->active_sessions() == 1; });
  const Outcome outcome = second->register_entity(remote_device("successor", "SUCCESSOR-1")).outcome;
  FR_CHECK_MSG(outcome.committed(), outcome.render());
}

FR_TEST_CASE(contract, detaching_another_publisher_does_not_end_the_own_duty) {
  std::unique_ptr<Coordinator> coordinator = start_coordinator(patient_coordinator());
  std::unique_ptr<PublisherClient> other = connect_client(coordinator->endpoint(), "other");
  std::string error;
  std::optional<Socket> socket = connect_to(coordinator->endpoint(), std::chrono::milliseconds(60000), error);
  FR_CHECK_MSG(socket.has_value(), error);
  Connection connection(std::move(*socket), TransportConfig{});
  Frame response;
  PublisherAttachRequest attach_request;
  attach_request.name = "own";
  FR_CHECK_MSG(connection.round_trip(MessageType::AttachPublisher, 1, encode_attach_request(attach_request), response,
                                     error),
               error);
  FR_CHECK_MSG(connection.round_trip(MessageType::DetachPublisher, 2,
                                     encode_detach_request(other->authority(), FenceReason::ExplicitDetach), response,
                                     error),
               error);
  FR_CHECK_EQ(coordinator->stats().active_publishers, std::size_t{2});
  connection.close();
  wait_until([&]() { return coordinator->active_sessions() == 1; });
  // Only the embedded publisher of the coordinator is left.
  FR_CHECK_EQ(coordinator->stats().active_publishers, std::size_t{1});
}

FR_TEST_CASE(contract, a_committed_answer_is_already_durable) {
  CoordinatorOptions options = patient_coordinator();
  options.state_path = frtest::temporary_state_path("contract-durable");
  frtest::remove_state(options.state_path);
  std::unique_ptr<Coordinator> coordinator = start_coordinator(options);
  std::unique_ptr<PublisherClient> client = connect_client(coordinator->endpoint(), "agent");
  for (std::size_t index = 1; index <= 8; ++index) {
    const std::string label = "durable-" + std::to_string(index);
    FR_CHECK_EQ(client->register_entity(remote_device(label, label)).outcome.code, OutcomeCode::Committed);
    persistence::DurableState state;
    const Outcome read = persistence::read_state_file(options.state_path, RegistryLimits{}, state);
    FR_CHECK_MSG(read.committed(), read.render());
    FR_CHECK_EQ(state.records.size(), index);
  }
  client->close();
  coordinator->stop();
  frtest::remove_state(options.state_path);
}

FR_TEST_CASE(contract, a_change_that_cannot_be_saved_is_not_reported_as_committed) {
  CoordinatorOptions options = patient_coordinator();
  options.state_path = frtest::temporary_state_path("contract-unsaved");
  frtest::remove_state(options.state_path);
  std::unique_ptr<Coordinator> coordinator = start_coordinator(options);
  std::unique_ptr<PublisherClient> client = connect_client(coordinator->endpoint(), "agent");
  // A directory in place of the temporary file makes every write fail. It can
  // be put there once no write is under way.
  const std::filesystem::path obstacle = persistence::temporary_path_for(options.state_path);
  wait_until([&]() {
    std::error_code occupied;
    std::filesystem::create_directories(obstacle / "occupied", occupied);
    return !occupied;
  });
  const RegisterEntityRequest request = remote_device("unsaved", "UNSAVED-1");
  const Outcome refused = client->register_entity(request).outcome;
  std::filesystem::remove_all(obstacle);
  FR_CHECK_MSG(refused.code == OutcomeCode::PersistenceFailure, refused.render());
  // The same attempt succeeds once the state can be written, and is written.
  const Outcome repeated = client->register_entity(request).outcome;
  FR_CHECK_MSG(repeated.code == OutcomeCode::Idempotent, repeated.render());
  persistence::DurableState state;
  FR_CHECK_EQ(persistence::read_state_file(options.state_path, RegistryLimits{}, state).code, OutcomeCode::Committed);
  FR_CHECK_EQ(state.records.size(), std::size_t{1});
  client->close();
  coordinator->stop();
  frtest::remove_state(options.state_path);
}

FR_TEST_CASE(contract, the_epoch_is_durable_before_anyone_learns_it) {
  CoordinatorOptions options = patient_coordinator();
  options.state_path = frtest::temporary_state_path("contract-epoch");
  frtest::remove_state(options.state_path);
  {
    auto registry = frtest::make_registry(56);
    register_device(*registry, "learned", "LEARNED-1");
    FR_CHECK_EQ(registry->save(options.state_path).code, OutcomeCode::Committed);
  }
  std::unique_ptr<Coordinator> coordinator = start_coordinator(options);
  persistence::DurableState state;
  FR_CHECK_EQ(persistence::read_state_file(options.state_path, RegistryLimits{}, state).code, OutcomeCode::Committed);
  FR_CHECK_EQ(state.epoch, coordinator->epoch());
  coordinator->stop();
  frtest::remove_state(options.state_path);
}

FR_TEST_CASE(contract, an_answer_that_does_not_fit_is_refused_and_not_withheld) {
  CoordinatorOptions options = patient_coordinator();
  options.transport.max_payload_bytes = 1024;
  std::unique_ptr<Coordinator> coordinator = start_coordinator(options);
  std::unique_ptr<PublisherClient> client = connect_client(coordinator->endpoint(), "agent");
  RegisterEntityRequest request = remote_device("oversized", "OVERSIZED-1");
  request.metadata.push_back(MetadataEntry{"note", std::string(600, 'n')});
  const Outcome created = client->register_entity(request).outcome;
  FR_CHECK_MSG(created.committed(), created.render());
  Outcome outcome;
  std::shared_ptr<const EntityRecord> record;
  std::string error;
  FR_CHECK_MSG(client->lookup(*created.record, outcome, record, error), error);
  FR_CHECK_MSG(outcome.code == OutcomeCode::ResourceLimit, outcome.render());
}

FR_TEST_CASE(contract, a_metadata_value_reaches_its_bound_over_the_wire) {
  std::unique_ptr<Coordinator> coordinator = start_coordinator(patient_coordinator());
  std::unique_ptr<PublisherClient> client = connect_client(coordinator->endpoint(), "agent");
  RegisterEntityRequest request = remote_device("metadata", "METADATA-1");
  request.metadata.push_back(MetadataEntry{"note", std::string(RegistryLimits{}.max_metadata_value_bytes, 'n')});
  const Outcome outcome = client->register_entity(request).outcome;
  FR_CHECK_MSG(outcome.committed(), outcome.render());
}

FR_TEST_CASE(contract, a_peer_that_stops_reading_holds_nothing) {
  CoordinatorOptions options;
  options.transport.heartbeat_timeout = std::chrono::milliseconds(1500);
  std::unique_ptr<Coordinator> coordinator = start_coordinator(options);
  std::string error;
  std::optional<Socket> socket = connect_to(coordinator->endpoint(), std::chrono::milliseconds(60000), error);
  FR_CHECK_MSG(socket.has_value(), error);
  TransportConfig config;
  config.heartbeat_timeout = std::chrono::milliseconds(300);
  Connection connection(std::move(*socket), config);
  Frame response;
  PublisherAttachRequest attach_request;
  attach_request.name = "deaf";
  FR_CHECK_MSG(connection.round_trip(MessageType::AttachPublisher, 1, encode_attach_request(attach_request), response,
                                     error),
               error);
  PublisherAttachResult attached;
  FR_CHECK_MSG(decode_attach_response(response.payload, attached, error), error);
  RegisterEntityRequest request = remote_device("deaf", "DEAF-1");
  request.authority.publisher = attached.publisher;
  request.authority.worker_boot = attached.worker_boot;
  request.authority.epoch = attached.epoch;
  for (int index = 0; index < 12; ++index) {
    request.metadata.push_back(MetadataEntry{"note-" + std::to_string(index), std::string(1000, 'n')});
  }
  FR_CHECK_MSG(connection.round_trip(MessageType::RegisterEntity, 2, encode_register_request(request), response, error),
               error);
  Outcome created;
  FR_CHECK_MSG(decode_outcome(response.payload, created, error), error);
  FR_CHECK_MSG(created.committed(), created.render());
  // Asks for the large record again and again and never reads an answer.
  LookupRequest lookup;
  lookup.target = *created.record;
  const std::vector<std::uint8_t> question = encode_lookup_request(lookup);
  std::uint64_t id = 3;
  while (connection.send(MessageType::LookupEntity, id, question, error)) {
    ++id;
  }
  wait_until([&]() { return coordinator->fenced_publisher_count() == 1; });
  FR_CHECK_EQ(coordinator->stats().active_publishers, std::size_t{1});
  coordinator->stop();
}

FR_TEST_CASE(contract, closing_a_client_ends_a_request_that_waits) {
  std::atomic<bool> asked{false};
  ScriptedCoordinator server([&asked](Connection&, const Frame&) { asked.store(true); });
  std::unique_ptr<PublisherClient> client = connect_client(server.endpoint(), "waiting");
  Outcome outcome;
  std::thread request([&]() { outcome = client->register_entity(remote_device("waiting", "WAITING-1")).outcome; });
  wait_until([&]() { return asked.load(); });
  client->close();
  request.join();
  FR_CHECK_MSG(outcome.code == OutcomeCode::TransportFailure, outcome.render());
}

FR_TEST_CASE(contract, an_unconfirmed_detach_is_not_reported_as_committed) {
  ScriptedCoordinator server([](Connection& connection, const Frame& frame) {
    std::string error;
    const std::vector<std::uint8_t> nothing;
    connection.send(MessageType::HeartbeatAck, frame.request_id, nothing, error);
  });
  std::unique_ptr<PublisherClient> client = connect_client(server.endpoint(), "unconfirmed");
  const Outcome outcome = client->detach();
  FR_CHECK_MSG(outcome.code == OutcomeCode::ProtocolViolation, outcome.render());
}

int main(int argc, char** argv) { return frtest::run_all(argc, argv); }
