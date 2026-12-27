#pragma once

#include "sync/sync.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace data_sync::firehose
{

struct Event {
  std::string service;
  std::string entity_group;
  int32_t     entity_group_id = 0;
  std::string bytes;
  uint64_t    generation = 0;
  uint64_t    sequence  = 0;
};

inline constexpr size_t kMaxPayloadBytes = 1024 * 1024;

std::string GameKindLabel(EntityGroup::Kind kind);
std::string PlatformKindLabel(PlatformEntityGroup::Kind kind);

// Strict comma-separated allowlists of lowercase service names, Kind names or numeric Kind ordinals.
// "*" allows any entry; an empty list allows nothing. Exclude always wins over include.
std::vector<std::string> SplitList(std::string_view value);
bool ServiceAllowed(const SyncConfig& cfg, std::string_view service);
bool GroupAllowed(const SyncConfig& cfg, std::string_view name, int32_t id);
bool EnabledFor(const SyncConfig& cfg, std::string_view service, std::string_view group, int32_t id);

// Discovery metadata only: no payload bytes, credentials, tokens or cookies.
json MakeDiscoveryRecord(const Event& ev, uint64_t frequency);

// Bounded, drop-oldest queue. No Config or I/O dependencies so unit tests can exercise it without the game.
bool               Enqueue(Event event);
std::vector<Event> WaitDrain();
void               Reset();
size_t             DroppedForTest();
size_t             QueuedBytesForTest();

} // namespace data_sync::firehose
