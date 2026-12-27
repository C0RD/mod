// Bounded, RAM-only queue for opt-in Firehose discovery metadata (T245). No game-thread I/O or hashing: hooks copy
// owned bytes into the queue, and the sync worker builds metadata records for the existing upload path.

#include "sync/firehose.h"

#include "sync/sha256.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace data_sync::firehose
{
namespace
{

constexpr size_t kMaxEntries = 256;
constexpr size_t kMaxQueueBytes = 32 * 1024 * 1024;

struct QueueState {
  std::mutex              mutex;
  std::condition_variable ready;
  std::deque<Event>       items;
  size_t                  bytes      = 0;
  size_t                  dropped    = 0;
  uint64_t                sequence   = 0;
  uint64_t                generation = 0;
  bool                    wake       = false;
};

QueueState& Q()
{
  static auto* q = new QueueState();
  return *q;
}

bool IsAsciiSpace(char c)
{
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

std::string TrimLowerAscii(std::string_view value)
{
  size_t start = 0;
  while (start < value.size() && IsAsciiSpace(value[start]))
    ++start;
  size_t end = value.size();
  while (end > start && IsAsciiSpace(value[end - 1]))
    --end;
  std::string out;
  out.reserve(end - start);
  for (size_t i = start; i < end; ++i) {
    char c = value[i];
    if (c >= 'A' && c <= 'Z')
      c = static_cast<char>(c - 'A' + 'a');
    out.push_back(c);
  }
  return out;
}

using KindName = std::pair<int32_t, std::string_view>;

// Name catalogs transcribed from src/mod/game/server.h's EntityGroup::Kind and PlatformEntityGroup::Kind.
constexpr KindName kGameKinds[] = {
    {0, "UserProfiles"},
    {1, "HullSpecs"},
    {2, "ResourceSpecs"},
    {3, "ResourceConversionSpecs"},
    {4, "JobSpeedupResourceSpecs"},
    {5, "StarbaseSpecs"},
    {7, "OfficerSpecs"},
    {8, "FactionSpecs"},
    {9, "FactionBehaviourSpecs"},
    {10, "UserConsumableSpecs"},
    {11, "PlayerXpSpecs"},
    {12, "ComponentSpecs"},
    {13, "ObjectiveDefinitions"},
    {14, "AllianceRankSpecs"},
    {15, "AllianceLevelSpecs"},
    {16, "AlliancePermissionSpecs"},
    {17, "OfficerAbilityBuffSpecs"},
    {18, "OfficerCoreStatSpecs"},
    {19, "OfficerIntelRequirementSpecs"},
    {20, "OfficerSynergyFactorSpecs"},
    {21, "BlueprintSpecs"},
    {22, "NavigationConfig"},
    {23, "FleetConfig"},
    {24, "FleetIconConfig"},
    {25, "AllianceConfig"},
    {26, "ConsistencyConfig"},
    {27, "FtueConfig"},
    {28, "PlacementConfig"},
    {29, "DialogConfig"},
    {30, "FactionConfig"},
    {31, "ResourceConfig"},
    {32, "FtueProgressionConfig"},
    {33, "NewPlayerConfig"},
    {34, "ThreatConfig"},
    {35, "StationShieldConfig"},
    {36, "PlanetSlotsConfig"},
    {37, "OfficerConfig"},
    {38, "BattleConfig"},
    {39, "StarbaseConfig"},
    {40, "ShipXpConfig"},
    {41, "OptimisedGalaxy"},
    {42, "Json"},
    {43, "Officers"},
    {44, "OfficerCoreStatThresholdsSpecs"},
    {45, "OfficerPromotionSpecs"},
    {46, "PlayerInventories"},
    {47, "Notifications"},
    {48, "ClientShipStatLookupSpecs"},
    {49, "BaseShipTierSpecs"},
    {50, "ShipTierSpecs"},
    {51, "ShipBonusBuffSpecs"},
    {52, "MitigationCapsSpecs"},
    {53, "GlobalDamageReductionConfig"},
    {54, "BuffTargetSpecs"},
    {55, "BuffTriggerSpecs"},
    {56, "Jobs"},
    {57, "StarbaseDetailedScan"},
    {58, "MissionSpecs"},
    {59, "AvailableMissions"},
    {60, "NodeMissions"},
    {61, "ActiveMissions"},
    {62, "ActionSpecs"},
    {63, "AllianceMembersStarbasesLocations"},
    {64, "CompletedMissions"},
    {65, "ShipLevelUpBonusBuffsSpecs"},
    {66, "ResearchSpecs"},
    {67, "ResearchTreesState"},
    {68, "StarbaseBuffs"},
    {69, "GlobalActiveBuffs"},
    {70, "Requirements"},
    {71, "AllianceProfiles"},
    {72, "AllianceInvites"},
    {73, "AllianceLeaderInvites"},
    {74, "PvpBanding"},
    {75, "UserTemplates"},
    {76, "ArmadaAttack"},
    {77, "ArmadaAttackSpecs"},
    {78, "ArmadaAttackSystemList"},
    {79, "ArmadaAttackUserList"},
    {80, "ArmadaConfig"},
    {81, "ArmadaAttackAllianceAttackingList"},
    {82, "ArmadaAttackIncomingThreatList"},
    {83, "ServerTransferConfig"},
    {84, "MiningSetupConfig"},
    {85, "ScrapyardSpecs"},
    {86, "ScrapyardJob"},
    {87, "CosmeticSpecs"},
    {88, "Ceasefire"},
    {89, "SetAllianceDiplomacy"},
    {90, "ArmadaPveSpecs"},
    {91, "ToolingLootRoll"},
    {92, "ToolingRespawnTimes"},
    {93, "ArmadaEnRouteInfoList"},
    {94, "FleetRepairCosts"},
    {95, "PrestigeData"},
    {96, "TerritoryStaticData"},
    {97, "TerritoryAllOwners"},
    {98, "TerritoryOwner"},
    {99, "TerritoryAllTakeovers"},
    {100, "TerritoryTakeover"},
    {101, "TerritoryTakeoverCanJoin"},
    {102, "AllianceGetBankResources"},
    {103, "TerritoryActiveServices"},
    {104, "TerritoryServiceSlots"},
    {105, "TerritoryAllianceSlots"},
    {106, "TerritoryCanActivateService"},
    {107, "WorkerSpecs"},
    {108, "BatchAttributeResponse"},
    {109, "BuffsGetAttribute"},
    {110, "AwayAssignmentsStatic"},
    {111, "AwayAssignmentsList"},
    {112, "AwayAssignmentsParameter"},
    {113, "AwayAssignmentsInstance"},
    {114, "ConsumableSpecs"},
    {115, "SlotSpecs"},
    {116, "ConsumableBuffs"},
    {117, "EntitySlots"},
    {118, "TraitsSpecs"},
    {119, "OfficerTraitsSpecs"},
    {120, "ActiveOfficerTraits"},
    {121, "EntitySlotsData"},
    {122, "LoyaltySpecs"},
    {123, "PeaceShieldRulesSpecs"},
    {124, "MarauderInfo"},
    {125, "AllianceStarbaseConfig"},
    {126, "StarbaseService"},
    {127, "Gameworld"},
    {128, "ActivatedAbilitySpecs"},
    {129, "AchievementsConfig"},
    {130, "ArmadaPvpSpecs"},
    {131, "OfficerProgressRewardSpecs"},
    {132, "CommanderSkillSpecs"},
    {133, "CommanderIntelRequirementSpecs"},
    {134, "HailingFreqConfig"},
    {135, "OfficerLevelRewardsSpecs"},
    {136, "ResourceGroupsSpec"},
    {137, "ChallengeLadderSpecs"},
    {138, "BundleRewardsSpecs"},
    {139, "ForbiddenTechSpecs"},
    {140, "ForbiddenTechs"},
    {141, "ForbiddenTechBuffs"},
    {142, "ForbiddenTechRemovalCosts"},
    {143, "ForbiddenTechInstance"},
    {144, "ForbiddenTechChances"},
    {145, "ForbiddenTechConfig"},
    {146, "ChallengeConfig"},
    {147, "ForbiddenTechUpgradeCosts"},
    {148, "HazardSpecs"},
    {149, "ActivatedShipAbilitiesConfigs"},
    {150, "WaveDefenseStaticData"},
    {151, "WaveDefensePartyData"},
    {152, "WaveDefenseSyncData"},
    {153, "WaveDefenseChallengeData"},
    {154, "UserProfileSettings"},
    {155, "ActiveWormholes"},
    {156, "MirrorUniversePortalData"},
    {157, "MirrorUniverseDuration"},
    {158, "CheckAccountResponse"},
    {159, "AllianceLoyaltyStaticData"},
    {160, "AllianceGetGameProperties"},
    {161, "LoyaltyTierRewards"},
    {162, "GameActivityRanksData"},
    {163, "GameActivity"},
    {164, "GameActivitySpecs"},
    {165, "GameActivityParticipantSpecs"},
    {166, "GameActivityDetailedSpec"},
    {167, "GameActivityScheduleSpec"},
    {168, "AllianceParties"},
    {169, "PlayerParty"},
    {200, "Party"},
    {201, "CreatedParty"},
    {202, "PartySpecs"},
    {203, "ResourceAutoConvertSpecs"},
    {204, "VisitedSystems"},
    {205, "LeasedQueueSpecs"},
    {206, "LeasedQueueRecord"},
    {207, "AllianceTagSpecs"},
    {208, "GameActivityRewardsSpec"},
    {209, "GameActivityIndex"},
    {210, "AllianceApplication"},
    {211, "ScrapyardRewards"},
    {212, "FactionStanding"},
    {213, "ArmadaAttackUserListSyncResponse"},
    {214, "ArmadaAttackGetFromAllianceResponse"},
    {215, "ArmadaAttackIncomingThreatListResponse"},
    {216, "CrossAllianceArmadasFromRegionalResponse"},
    {217, "PlayerPartyResponse"},
    {218, "UserHistory"},
    {219, "BattleResultHeaders"},
    {220, "HazardResultHeaders"},
    {221, "BattleReport"},
    {222, "ActivatedAbilityData"},
    {223, "MySkillData"},
    {224, "CheatConfig"},
    {225, "AllianceDetails"},
    {226, "AllianceMembers"},
    {227, "AllianceMember"},
    {228, "AllianceDiplomacy"},
    {229, "AllianceContributions"},
    {230, "AllianceMemberActivity"},
    {231, "AllianceJobHelpInfo"},
    {232, "AllianceRankChange"},
    {233, "AllianceCreateApplication"},
    {234, "Resources"},
    {235, "ResourcesDelta"},
    {236, "ResourcesDeltaAlliance"},
    {237, "OpenedChests"},
    {238, "MyShieldState"},
    {239, "StarbaseModules"},
    {240, "ResourceProducers"},
    {241, "Starbase"},
    {242, "NodeSystem"},
    {243, "DockingPoints"},
    {244, "PlayerContainer"},
    {245, "MarauderQuickScanData"},
    {246, "AllianceContainer"},
    {247, "QuickScanResults"},
    {248, "DeployedFleets"},
    {249, "MyDeployedFleets"},
    {250, "Fleets"},
    {251, "Ships"},
    {252, "ResourceHarvesters"},
    {1213, "PlanetaryBaseData"},
    {1214, "PlanetaryResourceProducers"},
    {1215, "PlanetaryMapData"},
    {1216, "PlanetaryMapProsperity"},
    {1217, "PlanetaryMapLock"},
    {1218, "PlanetaryMapClearablePoints"},
    {1219, "PlanetaryMapResponse"},
    {1220, "PlanetaryHelpResponse"},
    {1221, "PlanetaryHelpRecordsResponse"},
    {1222, "PlanetaryHelpData"},
    {1223, "PlanetaryStaticSpecs"},
    {8401, "OutpostStaticData"},
    {8402, "OutpostUpgradeResponse"},
    {8403, "OutpostSync"},
    {8404, "OutpostDefaultResponse"},
    {8405, "OutpostStaticSpecs"},
    {8501, "GalacticAnomalyBuffSpecs"},
    {8502, "DynamicGalaxyDataSync"},
    {9301, "Tracker"},
    {87001, "CrossAllianceArmadas"},
    {91100, "ResearchConfig"},
};

constexpr KindName kPlatformKinds[] = {
    {0, "StaticTranslations"},
    {1, "DynamicTranslations"},
    {2, "StoreOffers"},
    {3, "OrderVirtualGood"},
    {4, "Json"},
    {5, "TournamentBundles"},
    {6, "EventRanking"},
    {7, "EventsModel"},
    {8, "LeaderboardRanking"},
    {9, "LeaderboardsModel"},
    {10, "EventNotification"},
    {11, "PlayerStats"},
    {12, "GameNews"},
    {13, "FileSignedUrls"},
    {14, "GameInfo"},
    {15, "PlayerProfiles"},
    {16, "PlayerlifecycleNotification"},
    {17, "MinigamesList"},
    {18, "GameNewsVideo"},
    {19, "PromoCodeRedeem"},
    {20, "StoreGroups"},
    {21, "AllianceGameState"},
    {22, "AllianceGameChangeNotification"},
    {23, "ApmFiltersStatus"},
    {24, "ApmFiltersUpdated"},
    {25, "ListReferralConnections"},
    {26, "RewardRedeem"},
    {27, "LoginStreakRecalculate"},
    {28, "OrdersVirtualGood"},
};

template <size_t N>
const char* FindKindName(const KindName (&names)[N], int32_t ordinal)
{
  const auto it = std::lower_bound(names, names + N, ordinal,
                                   [](const KindName& entry, int32_t value) { return entry.first < value; });
  return it != names + N && it->first == ordinal ? it->second.data() : nullptr;
}

bool ListContains(const std::vector<std::string>& items, std::string_view name, int32_t id)
{
  const auto needle = TrimLowerAscii(name);
  const auto id_str = std::to_string(id);
  for (const auto& item : items) {
    if (item == "*" || item == needle || item == id_str)
      return true;
  }
  return false;
}

} // namespace

std::vector<std::string> SplitList(std::string_view value)
{
  std::vector<std::string> items;
  size_t start = 0;
  for (size_t i = 0; i <= value.size(); ++i) {
    if (i == value.size() || value[i] == ',') {
      auto token = TrimLowerAscii(value.substr(start, i - start));
      if (!token.empty())
        items.push_back(std::move(token));
      start = i + 1;
    }
  }
  return items;
}

std::string GameKindLabel(EntityGroup::Kind kind)
{
  const auto ordinal = static_cast<int32_t>(kind);
  if (const auto* name = FindKindName(kGameKinds, ordinal))
    return name;
  return "kind_" + std::to_string(ordinal);
}

std::string PlatformKindLabel(PlatformEntityGroup::Kind kind)
{
  const auto ordinal = static_cast<int32_t>(kind);
  if (const auto* name = FindKindName(kPlatformKinds, ordinal))
    return name;
  return "kind_" + std::to_string(ordinal);
}

bool ServiceAllowed(const SyncConfig& cfg, std::string_view service)
{
  return ListContains(SplitList(cfg.firehose_services), service, -1);
}

bool GroupAllowed(const SyncConfig& cfg, std::string_view name, int32_t id)
{
  if (ListContains(SplitList(cfg.firehose_exclude_groups), name, id))
    return false;
  return ListContains(SplitList(cfg.firehose_include_groups), name, id);
}

bool EnabledFor(const SyncConfig& cfg, std::string_view service, std::string_view group, int32_t id)
{
  if (!cfg.firehose || cfg.firehose_mode != "discovery")
    return false;
  if (!ServiceAllowed(cfg, service))
    return false;
  return GroupAllowed(cfg, group, id);
}

json MakeDiscoveryRecord(const Event& ev, uint64_t frequency)
{
  json record;
  record["mode"]             = "discovery";
  record["schema_version"]   = 1;
  record["service"]          = ev.service;
  record["entity_group"]     = ev.entity_group;
  record["entity_group_id"]  = ev.entity_group_id;
  record["message_type"]     = ev.entity_group;
  record["timestamp"]        = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count();
  record["payload_size"]     = ev.bytes.size();
  record["payload_sha256"]   = Sha256::HashHex(ev.bytes);
  record["frequency"]        = frequency;
  record["session_sequence"] = ev.sequence;
  return record;
}

bool Enqueue(Event event)
{
  auto& q = Q();
  {
    std::scoped_lock lock(q.mutex);
    if (q.generation != event.generation) {
      q.items.clear();
      q.bytes      = 0;
      q.generation = event.generation;
      q.sequence   = 0;
    }
    event.sequence = ++q.sequence;
    auto evict     = [&]() {
      if (q.items.empty())
        return;
      q.bytes -= q.items.front().bytes.size();
      q.items.pop_front();
      ++q.dropped;
    };
    while (!q.items.empty() && (q.items.size() >= kMaxEntries || q.bytes + event.bytes.size() > kMaxQueueBytes))
      evict();
    if (event.bytes.size() > kMaxQueueBytes) {
      ++q.dropped;
      return false;
    }
    q.bytes += event.bytes.size();
    q.items.push_back(std::move(event));
  }
  q.ready.notify_one();
  return true;
}

std::vector<Event> WaitDrain()
{
  auto& q = Q();
  std::vector<Event> out;
  std::unique_lock lock(q.mutex);
  q.ready.wait(lock, [&] { return q.wake || !q.items.empty(); });
  q.wake = false;
  while (!q.items.empty()) {
    out.push_back(std::move(q.items.front()));
    q.items.pop_front();
  }
  q.bytes = 0;
  return out;
}

void Reset()
{
  auto& q = Q();
  {
    std::scoped_lock lock(q.mutex);
    q.items.clear();
    q.bytes    = 0;
    q.dropped  = 0;
    q.sequence = 0;
    q.wake     = true;
  }
  q.ready.notify_one();
}

size_t DroppedForTest()
{
  auto& q = Q();
  std::scoped_lock lock(q.mutex);
  return q.dropped;
}

size_t QueuedBytesForTest()
{
  auto& q = Q();
  std::scoped_lock lock(q.mutex);
  return q.bytes;
}

} // namespace data_sync::firehose
