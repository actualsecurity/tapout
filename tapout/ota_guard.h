/*
 * ota_guard.h -- every DECISION about falling back from a bad pulled update,
 * with no Arduino calls, so tools/test_ota_guard.cpp can run it on a dev host.
 *
 * Two nets, both in tapout.ino:
 *   the 60 s TRIAL  -- commit only if ntfy answers AND the device can still do
 *                      its job (ring sampler ticking, detector armed, memory
 *                      for the crew page's TLS); else back to the previous image.
 *   the CRASH WATCH -- after the commit: 3 unexpected restarts, each within
 *                      30 min of its start, in the first 24 h of running, and
 *                      the other slot is booted instead, once.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// ---------------------------------------------------------------- trial
static const uint32_t OTA_TRIAL_MIN_FREE  = 50UL * 1024UL;   // INTERNAL RAM
static const uint32_t OTA_TRIAL_MIN_BLOCK = 17UL * 1024UL;   // mbedTLS wants ~16.7 KB in one piece
static const uint32_t OTA_TRIAL_MIN_TICKS = 100;             // 5 ms samples since the last look
static const int32_t  OTA_TRIAL_CALL_HOLD_MS = 120000;       // a call delays the rollback this long, no longer

enum OtaTrialFault : uint8_t { OTA_TRIAL_OK = 0, OTA_TRIAL_NTFY, OTA_TRIAL_SAMPLER, OTA_TRIAL_NOT_ARMED, OTA_TRIAL_MEMORY };

// What the device itself must show before ntfy is even asked.
static inline OtaTrialFault otaTrialLocal(bool timerOk, uint32_t ticks, bool armed, uint32_t freeInt, uint32_t blockInt) {
  if (!timerOk || ticks < OTA_TRIAL_MIN_TICKS) return OTA_TRIAL_SAMPLER;
  if (!armed) return OTA_TRIAL_NOT_ARMED;
  if (freeInt < OTA_TRIAL_MIN_FREE || blockInt < OTA_TRIAL_MIN_BLOCK) return OTA_TRIAL_MEMORY;
  return OTA_TRIAL_OK;
}
static inline const char* otaTrialFaultText(uint8_t f) {
  switch (f) {
    case OTA_TRIAL_SAMPLER:   return "ring sampler not running";
    case OTA_TRIAL_NOT_ARMED: return "ring detector not armed";
    case OTA_TRIAL_MEMORY:    return "too little internal memory";
    default:                  return "WiFi/ntfy unreachable";
  }
}

enum OtaTrialStep : uint8_t { OTA_TRIAL_WAIT = 0, OTA_TRIAL_COMMIT, OTA_TRIAL_ROLLBACK };
// pastMs = millis() - deadline (negative before it).
static inline OtaTrialStep otaTrialStep(bool healthy, int32_t pastMs, bool callInFlight) {
  if (healthy) return OTA_TRIAL_COMMIT;
  if (pastMs < 0 || (callInFlight && pastMs < OTA_TRIAL_CALL_HOLD_MS)) return OTA_TRIAL_WAIT;
  return OTA_TRIAL_ROLLBACK;
}

// ---------------------------------------------------------------- restart report
// What explains this boot: the reason the last one recorded, else the reset
// reason. A crash fall-back records a reason with OTA_FELL_BACK in it.
#define OTA_FELL_BACK "went back to"
enum OtaRestartWhy : uint8_t { OTA_WHY_RESET_REASON = 0, OTA_WHY_ASKED, OTA_WHY_FELL_BACK };
static inline OtaRestartWhy otaRestartWhy(const char* recorded) {
  if (!recorded[0]) return OTA_WHY_RESET_REASON;
  return strstr(recorded, OTA_FELL_BACK) ? OTA_WHY_FELL_BACK : OTA_WHY_ASKED;
}

// ---------------------------------------------------------------- crash watch
static const uint32_t OTA_WATCH_MAGIC    = 0x57415443;           // "WATC"
static const uint32_t OTA_WATCH_RUN_S    = 24UL * 3600UL;        // running time watched
static const uint32_t OTA_WATCH_EARLY_S  = 30UL * 60UL;          // a crash this soon after start counts
static const uint8_t  OTA_WATCH_CRASHES  = 3;

struct OtaWatch {                  // kept in NVS, so it survives restarts and power cuts
  uint32_t magic, ranS;
  uint8_t  count, early, switched, spare;
  char     ver[16];                // the committed version being watched
  char     prev[16];               // the version before it, "" if it did not say (<= v2.0.18)
  uint32_t check;
};

static inline uint32_t otaWatchSum(const OtaWatch& w) {      // FNV-1a over all but check
  const uint8_t* p = (const uint8_t*)&w;
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < offsetof(OtaWatch, check); i++) { h ^= p[i]; h *= 16777619u; }
  return h;
}
static inline void otaWatchSeal(OtaWatch& w) { w.check = otaWatchSum(w); }
static inline bool otaWatchValid(const OtaWatch& w) {
  return w.magic == OTA_WATCH_MAGIC && w.check == otaWatchSum(w) && !w.ver[sizeof(w.ver) - 1] && !w.prev[sizeof(w.prev) - 1];
}

// The trial passed: watch this version from now.
static inline void otaWatchStart(OtaWatch& w, const char* ver, const char* prev) {
  memset(&w, 0, sizeof(w));
  w.magic = OTA_WATCH_MAGIC;
  w.early = 1;
  strncpy(w.ver, ver, sizeof(w.ver) - 1);
  strncpy(w.prev, prev, sizeof(w.prev) - 1);
  otaWatchSeal(w);
}

// Once per boot. false = discard the record (corrupt or another version's):
// no fall-back. A trial boot only marks that the next restart is not ours.
static inline bool otaWatchBoot(OtaWatch& w, const char* running, bool onTrial, bool unexpected) {
  if (!otaWatchValid(w)) return false;
  if (onTrial) w.early = 0;
  else {
    if (strcmp(w.ver, running) != 0) return false;
    if (unexpected && w.early && w.count < 255) w.count++;
    w.early = 1;
  }
  otaWatchSeal(w);
  return true;
}

static inline bool otaWatchDue(const OtaWatch& w) { return w.count >= OTA_WATCH_CRASHES && !w.switched; }
static inline bool otaWatchOver(const OtaWatch& w) { return w.ranS >= OTA_WATCH_RUN_S && !otaWatchDue(w); }

// While running: upS = time since this start, addS = running time to book.
// true = the record changed (save it).
static inline bool otaWatchRun(OtaWatch& w, uint32_t upS, uint32_t addS) {
  bool changed = addS != 0;
  w.ranS += addS;
  if (w.early && upS >= OTA_WATCH_EARLY_S) { w.early = 0; changed = true; }
  if (changed) otaWatchSeal(w);
  return changed;
}

// May the other slot be booted? `bootable` = committed (VALID), intact and the
// boot loader accepts a rollback; `sameImage` = the very same build as this one.
// The image left behind is marked invalid, so the two can never swap back.
static inline bool otaCanSwitch(const OtaWatch& w, const char* running, const char* failed,
                                bool bootable, bool sameImage) {
  if (!bootable || sameImage) return false;
  return !w.prev[0] || (strcmp(w.prev, running) != 0 && strcmp(w.prev, failed) != 0);
}

enum OtaSwitch : uint8_t { OTA_SWITCH_NO = 0, OTA_SWITCH_NOW, OTA_SWITCH_AFTER_CALL };
// Asked at the top of setup(). A call saved before the restart gets one start in
// which to be paged; if that start crashes too, the older image pages it (the
// saved call stays in NVS across the switch).
static inline OtaSwitch otaSwitchAtBoot(const OtaWatch& w, bool canSwitch, bool savedCall) {
  if (!otaWatchDue(w) || !canSwitch) return OTA_SWITCH_NO;
  return savedCall && w.count == OTA_WATCH_CRASHES ? OTA_SWITCH_AFTER_CALL : OTA_SWITCH_NOW;
}
