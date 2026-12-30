// The fall-back decisions of tapout/ota_guard.h, run through a model of the two
// slots, the boot loader, NVS and both a new and a v2.0.18 image.
// Build + run from the repo root:
//   c++ -std=c++17 -Wall -o /tmp/tog tools/test_ota_guard.cpp && /tmp/tog
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include "../tapout/ota_guard.h"

static int passed = 0, failed = 0;
static void check(const std::string& name, bool ok) {
  if (ok) passed++; else { failed++; printf("FAIL %s\n", name.c_str()); }
}

// ------------------------------------------------------------------ the model
enum St { EMPTY, VALID, PENDING, NEW, INVALID, ABORTED };
enum Reset { POWER, BROWNOUT, ASKED, CRASH };

struct Dev {
  struct Slot { std::string ver; St st = EMPTY; bool guarded = true; } slot[2];   // guarded = has this code
  int active = 0;
  std::string failedVer, prevVer, pcall;
  OtaWatch w{}; bool haveW = false;
  bool onTrial = false, switchDue = false;
  bool refuse = false, cutBeforeMark = false;           // the rollback call fails / power is lost just before it
  int switches = 0;
  explicit Dev(const char* old = "2.0.18", bool oldGuarded = false) { slot[0] = {old, VALID, oldGuarded}; }
  Slot& run() { return slot[active]; }
  Slot& other() { return slot[active ^ 1]; }

  void start(Reset r) {                                  // boot loader + top of setup()
    if (run().st == PENDING) { run().st = ABORTED; active ^= 1; }
    else if (run().st == NEW) run().st = PENDING;
    onTrial = run().st == PENDING; switchDue = false;
    if (!run().guarded) return;
    if (onTrial) failedVer = run().ver;
    if (!haveW) return;
    haveW = otaWatchBoot(w, run().ver.c_str(), onTrial, r == CRASH);
    if (!haveW || onTrial || !otaWatchDue(w)) return;
    const OtaSwitch a = otaSwitchAtBoot(w, canSwitch(), !pcall.empty());
    if (a == OTA_SWITCH_NOW) goBack();
    else if (a == OTA_SWITCH_AFTER_CALL) switchDue = true;
  }
  bool canSwitch() {
    const bool ok = other().st == VALID;
    return otaCanSwitch(w, run().ver.c_str(), failedVer.c_str(), ok, ok && other().ver == run().ver);
  }
  void goBack() {
    failedVer = run().ver;
    if (cutBeforeMark) { cutBeforeMark = false; start(POWER); return; }
    if (refuse) { w.switched = 1; otaWatchSeal(w); return; }
    run().st = INVALID; active ^= 1; switches++;
    start(ASKED);
  }
  // an update check: false = not fetched
  bool update(const char* ver, bool guarded = true) {
    if (ver == run().ver || ver == failedVer || run().st != VALID || switchDue) return false;
    if (run().guarded) prevVer = run().ver;
    other() = {ver, NEW, guarded};
    active ^= 1; start(ASKED);
    return true;
  }
  // the 60 s trial ends: healthy at some point, or the deadline
  void trial(bool healthy) {
    if (!onTrial) return;
    if (otaTrialStep(healthy, healthy ? -1000 : 0, false) == OTA_TRIAL_COMMIT) {
      if (run().guarded) { otaWatchStart(w, run().ver.c_str(), prevVer.c_str()); haveW = true; prevVer.clear(); }
      run().st = VALID; onTrial = false; failedVer.clear();
    } else {
      failedVer = run().ver; run().st = INVALID; active ^= 1; start(ASKED);
    }
  }
  void ranFor(uint32_t seconds) {                       // otaWatchService()
    if (!run().guarded || !haveW) return;
    if (otaWatchRun(w, seconds, seconds) && otaWatchOver(w)) haveW = false;
  }
  void callDelivered() { pcall.clear(); if (switchDue) { switchDue = false; goBack(); } }
  bool is(const char* ver) { return run().ver == ver; }
};

static Dev updated(const char* old = "2.0.18", bool oldGuarded = false) {
  Dev d(old, oldGuarded); d.update("3.0.0"); d.trial(true); return d;
}

static void testDecisions() {
  const uint32_t mem = OTA_TRIAL_MIN_FREE, blk = OTA_TRIAL_MIN_BLOCK;
  check("trial: healthy device", otaTrialLocal(true, 1000, true, mem, blk) == OTA_TRIAL_OK);
  check("trial: no sampler timer / not ticking", otaTrialLocal(false, 1000, true, mem, blk) == OTA_TRIAL_SAMPLER
        && otaTrialLocal(true, OTA_TRIAL_MIN_TICKS - 1, true, mem, blk) == OTA_TRIAL_SAMPLER);
  check("trial: not armed", otaTrialLocal(true, 1000, false, mem, blk) == OTA_TRIAL_NOT_ARMED);
  check("trial: memory", otaTrialLocal(true, 1000, true, mem - 1, blk) == OTA_TRIAL_MEMORY
        && otaTrialLocal(true, 1000, true, mem, blk - 1) == OTA_TRIAL_MEMORY);
  check("trial: waits before the deadline", otaTrialStep(false, -1, false) == OTA_TRIAL_WAIT);
  check("trial: deadline -> back", otaTrialStep(false, 0, false) == OTA_TRIAL_ROLLBACK);
  check("trial: a call holds the rollback", otaTrialStep(false, 0, true) == OTA_TRIAL_WAIT
        && otaTrialStep(false, OTA_TRIAL_CALL_HOLD_MS - 1, true) == OTA_TRIAL_WAIT);
  check("trial: ...for 2 min at most", otaTrialStep(false, OTA_TRIAL_CALL_HOLD_MS, true) == OTA_TRIAL_ROLLBACK);
  check("trial: a call never causes it", otaTrialStep(true, 5000, true) == OTA_TRIAL_COMMIT);
}

static void testTrialOrders() {
  { Dev d; d.update("3.0.0"); d.start(CRASH);
    check("trial crash: back, and not fetched again", d.is("2.0.18") && d.failedVer == "3.0.0" && !d.update("3.0.0")); }
  { Dev d; d.update("3.0.0"); d.start(POWER);
    check("power cut in the trial: back; only a new number is taken", d.is("2.0.18") && !d.update("3.0.0") && d.update("3.0.1")); }
  { Dev d; d.update("3.0.0"); d.trial(false);
    check("deadline: back, not fetched again", d.is("2.0.18") && d.failedVer == "3.0.0" && !d.update("3.0.0")); }
  { Dev d = updated();
    check("normal update: committed, marker gone", d.is("3.0.0") && d.run().st == VALID && d.failedVer.empty()); }
  { Dev d = updated();
    for (int i = 0; i < 24 * 6; i++) d.ranFor(600);
    check("normal update: watch ends after 24 h of running", !d.haveW);
    for (Reset r : {ASKED, POWER, BROWNOUT, CRASH, CRASH, CRASH, CRASH}) d.start(r);
    check("normal update: never goes back", d.is("3.0.0") && !d.switches); }
  { Dev d = updated();
    for (int i = 0; i < 50; i++) { d.start(i % 3 == 0 ? POWER : i % 3 == 1 ? BROWNOUT : ASKED); d.ranFor(60); }
    check("power loss, brownout, asked restarts never count", d.is("3.0.0") && d.w.count == 0); }
  { Dev d = updated();
    for (int i = 0; i < 6; i++) { d.ranFor(1800); d.start(CRASH); }
    check("crashes after 30 min of running do not count", d.is("3.0.0") && d.w.count == 0); }
}

static void testWatchOrders() {
  { Dev d = updated(); d.start(CRASH); d.start(CRASH);
    check("2 crashes: stays", d.is("3.0.0"));
    d.start(CRASH);
    check("3 early crashes: back to v2.0.18", d.is("2.0.18") && d.switches == 1 && d.failedVer == "3.0.0");
    check("...which refuses that version, takes the next", !d.update("3.0.0") && d.other().st == INVALID);
    for (int i = 0; i < 9; i++) d.start(CRASH);
    check("...and there is no way back to the bad one", d.is("2.0.18") && d.switches == 1); }
  { Dev d = updated(); d.start(CRASH); d.ranFor(100); d.start(POWER); d.ranFor(3000); d.start(CRASH);
    d.start(BROWNOUT); d.start(CRASH); d.start(ASKED); d.start(CRASH);
    check("count survives power cuts and other restarts", d.is("2.0.18")); }
  { Dev d = updated("2.9.0", true); for (int i = 0; i < 3; i++) d.start(CRASH);
    check("back to a version with this code", d.is("2.9.0") && d.switches == 1 && !d.haveW);
    for (int i = 0; i < 9; i++) d.start(CRASH);
    check("both slots bad: no swapping", d.is("2.9.0") && d.switches == 1); }
  { Dev d("3.0.0", true); for (int i = 0; i < 9; i++) d.start(CRASH);
    check("serial flash only (no watch, no other slot): nothing", d.is("3.0.0") && !d.switches); }
  { Dev d = updated(); d.other().st = EMPTY; for (int i = 0; i < 9; i++) d.start(CRASH);
    check("no other slot: stays", d.is("3.0.0") && !d.switches); }
  for (St s : {INVALID, ABORTED, NEW, PENDING}) {
    Dev d = updated(); d.other().st = s; for (int i = 0; i < 5; i++) d.start(CRASH);
    check("other slot not committed: stays", d.is("3.0.0") && !d.switches);
  }
  { Dev d = updated(); d.other().ver = "3.0.0"; for (int i = 0; i < 5; i++) d.start(CRASH);
    check("same image in both: stays", !d.switches); }
  { Dev d = updated("2.9.0", true); d.failedVer = "2.9.0"; for (int i = 0; i < 5; i++) d.start(CRASH);
    check("other version is the failed one: stays", !d.switches); }
  { Dev d = updated("3.0.0x", true); strcpy(d.w.prev, "3.0.0"); otaWatchSeal(d.w); for (int i = 0; i < 5; i++) d.start(CRASH);
    check("previous version equal to this one: stays", !d.switches); }
  { Dev d = updated(); d.start(CRASH); d.w.count = 9; d.start(CRASH);
    check("corrupt record: dropped, no fall-back", d.is("3.0.0") && !d.haveW && !d.switches);
    OtaWatch g; memset(&g, 0, sizeof(g)); check("garbage is not valid", !otaWatchValid(g)); }
  { Dev d = updated(); d.start(CRASH); d.start(CRASH);
    d.update("3.1.0"); d.start(CRASH);                   // the newer one dies in its trial
    check("a later update failing its trial does not count against this one", d.is("3.0.0") && d.haveW && d.w.count == 2); }
  { Dev d = updated(); d.start(CRASH); d.start(CRASH); d.update("3.1.0"); d.trial(false);
    check("...nor does its deadline rollback", d.is("3.0.0") && d.w.count == 2); }
  { Dev d = updated(); d.update("3.1.0"); d.trial(true); for (int i = 0; i < 3; i++) d.start(CRASH);
    check("second update crashing goes back one", d.is("3.0.0") && d.failedVer == "3.1.0" && d.switches == 1); }
}

static void testSwitchWrites() {
  { Dev d = updated(); d.cutBeforeMark = true; for (int i = 0; i < 3; i++) d.start(CRASH);
    check("power cut before the slot is marked: the next boot goes back", d.is("2.0.18") && d.switches == 1); }
  { Dev d = updated(); d.refuse = true; for (int i = 0; i < 3; i++) d.start(CRASH);
    d.refuse = false; for (int i = 0; i < 5; i++) d.start(CRASH);
    check("refused: not asked again", d.is("3.0.0") && d.w.switched && !d.switches); }
}

static void testRestartWhy() {
  check("why: nothing recorded -> the reset reason", otaRestartWhy("") == OTA_WHY_RESET_REASON);
  for (const char* r : {"requested reboot", "/reboot from the web page", "OTA update to v3.0.0", "self-heal"})
    check(std::string("why: asked: ") + r, otaRestartWhy(r) == OTA_WHY_ASKED);
  check("why: fall-back", otaRestartWhy("Tapout went back to v2.9.0: v3.0.0 crashed 3 times") == OTA_WHY_FELL_BACK);
}

static void testCalls() {
  { Dev d = updated(); d.start(CRASH); d.start(CRASH); d.pcall = "call"; d.start(CRASH);
    check("saved call: this start pages it first", d.is("3.0.0") && d.switchDue && !d.switches);
    check("saved call: no update meanwhile", !d.update("3.2.0"));
    d.callDelivered();
    check("saved call: then back", d.is("2.0.18") && d.switches == 1); }
  { Dev d = updated(); d.start(CRASH); d.start(CRASH); d.pcall = "call"; d.start(CRASH); d.start(CRASH);
    check("saved call and it crashes again: the old image takes it", d.is("2.0.18") && d.pcall == "call"); }
  { Dev d = updated(); d.start(CRASH); d.start(CRASH); d.pcall = "call"; d.start(CRASH); d.start(POWER);
    check("power cut while waiting: still one start for the call", d.is("3.0.0") && d.switchDue); }
}

static void testSketch() {
  std::ifstream f("tapout/tapout.ino"); std::stringstream ss; ss << f.rdbuf();
  const std::string src = ss.str();
  const size_t setup = src.find("\nvoid setup() {");
  check("sketch: found (run from the repo root)", setup != std::string::npos);
  if (setup == std::string::npos) return;
  const size_t trial = src.find("otaCheckProbationOnBoot();", setup), watch = src.find("otaWatchAtBoot();", setup);
  check("sketch: trial marked, then watch, before the rest of setup", trial < watch
        && watch < src.find("loadRingLog();", setup) && watch < src.find("loadConfig();", setup));
  const size_t rec = src.find("otaWatchBegin();                              //"),
               commit = src.find("esp_ota_mark_app_valid_cancel_rollback();     // COMMIT");
  check("sketch: watch recorded before the commit", rec != std::string::npos && rec < commit);
  // the restart cause: one chain, so only an unrecorded restart reads the reset reason
  const size_t a = src.find("if (recorded == OTA_WHY_FELL_BACK)"), b = src.find("else if (recorded == OTA_WHY_ASKED)"),
               c = src.find("else switch (bootReason) {");
  check("sketch: restart cause is one if / else if / else switch", a < b && b < c && c != std::string::npos
        && src.substr(a, c - a).find("\n  if ") == std::string::npos);
  check("sketch: the fall-back reason carries the marker", src.find("\"Tapout \" OTA_FELL_BACK \" %s%s") != std::string::npos);
  const std::string sw = src.substr(src.find("\nstatic void otaWatchService() {"), 1200);
  check("sketch: the switch from loop() waits for a quiet line and hands over ntfy",
        sw.find("digitalRead(RING_PIN) == HIGH") < sw.find("otaSwitchBack(true)")
        && sw.find("RING_REARM_IDLE_MS") < sw.find("hubFlushForRestart()")
        && sw.find("hubFlushForRestart()") < sw.find("otaSwitchBack(true)"));
}

int main() {
  testDecisions();
  testTrialOrders();
  testWatchOrders();
  testSwitchWrites();
  testRestartWhy();
  testCalls();
  testSketch();
  printf("%d passed, %d failed\n", passed, failed);
  return failed ? 1 : 0;
}
