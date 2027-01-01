/*
 * Tapout
 * -------------------------------------------------------------------------
 * Detects when the station POTS line rings (via an ELK-930 ring detector)
 * and sends a push notification to crew phones over WiFi (ntfy.sh by default).
 *
 * THIS IS A SECONDARY / CONVENIENCE LAYER. The physical fire bell remains the
 * primary alert. This device must never be the only thing between a call and
 * the crew. The ring-detection path and watchdog feeding take priority over
 * every optional subsystem below; the device always boots to a working ring
 * alerter even if NTP, web, OTA and mDNS all fail.
 *
 * Board:  Arduino Nano ESP32 (ABX00083, ESP32-S3)
 * Core:   esp32 by Espressif (Boards Manager) -- v3.x assumed
 * Wiring: ELK-930 OUT -> D4 (active-low, internal pull-up)
 *         ELK-930 NEG -> GND
 *         Powered via USB-C
 *
 * IMPORTANT (Nano ESP32 pin gotcha):
 *   Always reference the pin as D4 -- the printed label -- never a bare `4`.
 *   The label resolves correctly regardless of Tools > Pin Numbering; a bare
 *   integer points at the wrong physical pin. Leave Pin Numbering at default.
 *
 * Features:
 *   - WiFi connect + non-blocking reconnect with exponential backoff
 *   - ELK-930 active-low ring detection, sampled every 5 ms off-loop, armed only
 *     after 3 s of idle line (boot/replug blips never page). ring_mode=single
 *     (default) pages once a ring lasts ring_min_ms (500 ms) -- the 1st ring;
 *     ring_mode=pattern pages only on a 2-ring pattern. One alert per call.
 *   - ntfy.sh HTTPS alert (Pushover alternative included, commented out)
 *   - NEVER-LOSE-A-CALL: a ring is latched + retried until delivered (or it
 *     surfaces a delivery-failure on the STATUS topic) so a WiFi/ntfy blip
 *     can't silently drop a real call
 *   - NTP wall-clock time (graceful uptime fallback) -> timestamped CALL alerts
 *   - Boot "online" ping now reports boot count + last reset reason + free heap
 *   - Boot-time D4 self-test (warns if the detector reads active at startup)
 *   - Persistent (NVS) rolling ring-event log that survives reboots/brownouts
 *   - Low-heap canary warning on the STATUS topic
 *   - ArduinoOTA WiFi reflash (password-protected, watchdog-safe, LED feedback)
 *   - ESPmDNS + LAN status web page (http://tapout.local) with a
 *     /status.json endpoint and auth-gated reboot / send-test actions
 *   - Hardware task watchdog (esp_task_wdt) with periodic feed
 *   - Hourly heartbeat ping (now carries a monotonic heartbeat_seq + largest
 *     free block) so silent failures and a fragmenting heap are both detectable
 *   - Onboard RGB LED status (boot / connected / ring / error / OTA)
 *   - Auth-gated SIMULATED-ring endpoint (POST /simulate-ring) that drives the
 *     REAL ring->NVS-log->latch->CALL/ntfy->web pipeline so it can be proven
 *     remotely; sims go to the STATUS topic + are tagged [SIM] and NEVER count
 *     as a real delivered call (separate lifetime real_calls_delivered counter)
 *   - Heap-fragmentation hardening: status JSON is fully streamed (no large
 *     String), and largest_free_block / min_free_heap / tls_ready are exposed
 *     so the contiguous block each mbedTLS CALL handshake needs is watchable
 *   - Dead-man's-switch: optional pull-based check-in to an external uptime
 *     monitor, WITHHELD when the device is degraded, so silence becomes the
 *     alarm; plus a machine-checkable "healthy" verdict + "faults" list in JSON
 *   - Optional sizeup hub (off until a hub key is provisioned): rings, heartbeats
 *     and status messages are also POSTed to the hub from a separate task with
 *     verified TLS. The crew page is unchanged and always goes first.
 *
 * NETWORK / FIREWALL (the IoT VLAN -- currently ONLY outbound TCP 443 to
 * ntfy.sh is allowed). Each optional feature degrades gracefully if its port
 * is still blocked. Rules the user must add to fully enable everything:
 *   - sizeup HUB ........ OUTBOUND TCP 443 to the hub's host name (behind
 *                         Cloudflare, so allow by name or Cloudflare's ranges)
 *   - ntfy ALERTS ....... OUTBOUND TCP 443 to ntfy.sh (159.203.148.75, already
 *                         allowed) PLUS OUTBOUND UDP 53 to the VLAN DNS resolver
 *                         (e.g. 192.168.10.1). EVERY ntfy send resolves the name
 *                         'ntfy.sh' first, so if DNS is blocked the CALL alert
 *                         itself fails after a multi-second timeout. This UDP 53
 *                         rule is REQUIRED for the alert path, not just for NTP.
 *   - NTP wall-clock .... OUTBOUND UDP 123 (and UDP 53 if using DNS names)
 *   - Web status page ... INBOUND  TCP 80   (from the viewing VLAN)
 *   - OTA reflash ....... INBOUND  TCP+UDP 3232 (from the dev host, attended)
 *   - mDNS (.local) ..... UDP 5353 + mDNS reflection for cross-VLAN name use
 *   (.local / inbound web / inbound OTA only work from the SAME VLAN unless
 *    mDNS reflection / cross-VLAN allow rules are configured. SECURITY: the web
 *    admin uses plaintext HTTP Basic Auth on TCP 80 -- credentials can be sniffed
 *    by a hostile host on the VLAN. ONLY use the reboot/send-test actions from a
 *    TRUSTED host on this isolated VLAN, and do NOT bridge TCP 80 or enable mDNS
 *    reflection for :80 across VLANs.)
 * -------------------------------------------------------------------------
 */

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <esp_task_wdt.h>
#include <ArduinoOTA.h>     // pulls in Update; bundled with esp32 core v3.x
#include <ESPmDNS.h>        // mDNS responder (tapout.local)
#include <WebServer.h>      // LAN status page + JSON
#include <Preferences.h>    // NVS: boot counter + persistent ring log
#include <esp_system.h>     // esp_reset_reason()
#include <esp_heap_caps.h>  // heap_caps_get_largest_free_block (fragmentation canary)
#include <time.h>           // configTzTime / localtime_r / strftime
#include <Update.h>         // pull-OTA staging: Update.begin/write/end (no core signing)
#include <mbedtls/sha256.h> // SHA-256 over the firmware image (RAIL A)
#include <mbedtls/pk.h>     // RSA-PSS public-key signature verification (RAIL A)
#include <mbedtls/md.h>     // MBEDTLS_MD_SHA256
#include <esp_ota_ops.h>    // esp_ota_* A/B partition + rollback (RAIL B)
#include <DNSServer.h>      // captive-portal DNS for the SoftAP setup mode
#include <esp_timer.h>      // 5 ms D4 sampler, independent of loop() (ring detection)
#include <esp_core_dump.h>  // read + report a saved crash dump after a crash reboot
#include <esp_app_desc.h>   // esp_app_get_elf_sha256: which build a crash dump came from
#include <stdarg.h>
#include "public_key.h"     // RSA-2048 signing public key (RAIL A) -- committed, not secret
#include "ring_detect.h"    // ring-PATTERN detector (rejects boot/replug/brownout blips)
#include <mbedtls/x509_crt.h>  // hub only: the server certificate's dates
#include <lwip/netdb.h>     // hub only: thread-safe name lookup
#include "ota_guard.h"
#include "hub_core.h"       // sizeup hub: every decision (host-tested)
#include "hub_roots.h"      // sizeup hub: the public roots its certificate must chain to

// ======================= USER CONFIG -- SECRET-FREE DEFAULTS =============
// v2.0.0: ALL secrets now live in NVS namespace "fhacfg" (Preferences), written
// either by the SoftAP setup portal (fresh units) or the authed POST /provision
// endpoint (already-deployed units). The COMPILED IMAGE below carries ONLY
// CHANGE-ME placeholders so the published .bin is SECRET-FREE and safe to host in
// a PUBLIC repo. loadConfig() reads NVS at boot into the runtime struct `C`; if a
// field is missing it falls back to these DEF_* defaults. An unprovisioned device
// (no NVS, or WiFi SSID still a placeholder) boots into the SoftAP setup portal
// instead of bricking. See README "provisioning" + migration runbook.
//
// >>> DO NOT put real secrets here. The .bin is meant to be published. <<<
static const char* DEF_WIFI_SSID    = "CHANGE-ME";
static const char* DEF_WIFI_PASS    = "";
static const char* DEF_NTFY_CALL    = "https://ntfy.sh/CHANGE-ME";
static const char* DEF_NTFY_STATUS  = "https://ntfy.sh/CHANGE-ME";
// Dedicated heartbeat topic -- OFF. The 1-minute beat shipped in v2.0.12/13
// burned through ntfy.sh's FREE-TIER QUOTA (250 publishes per day per IP) by
// 04:32 on its first night; from then until the daily reset every post from the
// station -- including a real crew page at 07:13 -- was refused with HTTP 429.
// A dedicated beat only makes sense on a paid/self-hosted ntfy; an NVS ntfy_hb
// value still enables it (period HB_FAST_MS) for that case.
static const char* DEF_NTFY_HB      = "";
static const char* DEF_OTA_PASS     = "CHANGE-ME";   // ArduinoOTA (attended LAN reflash) password
static const char* DEF_WEB_USER     = "crew";
static const char* DEF_WEB_PASS     = "CHANGE-ME";   // web admin (reboot/send-test/provision) password
static const char* DEF_TZ           = "EST5EDT,M3.2.0,M11.1.0";
static const char* DEF_NTP1         = "192.168.10.1";  // VLAN gateway (answers locally, no DNS)
static const char* DEF_NTP2         = "pool.ntp.org";  // needs DNS + UDP 123 outbound
static const char* DEF_NTP3         = "time.nist.gov";
static const char* DEF_DEADMAN      = "";              // dead-man's-switch URL ("" = disabled)
// Pull-OTA manifest URL. "" => pull-OTA disabled. Example:
//   https://raw.githubusercontent.com/<org>/tapout/main/ota/manifest.json
static const char* DEF_OTA_MANIFEST = "";

static const uint32_t DEADMAN_PING_MS = 15UL*60UL*1000UL;  // >= 5 min; longer than WiFi flaps

// Forward-declared so the Arduino-generated prototype for formatEvent() (which
// takes a const RingEvent&) is valid; the full definition lives further below.
// MUST precede the first function DEFINITION in this file (e.g. clampOtaInterval
// below): arduino-cli inserts all auto-generated prototypes just before the first
// function definition, so any type a prototype references must be declared above
// that point or the generated formatEvent() prototype fails to compile.
struct RingEvent;
struct BoxRec;      // same reason: boxCrc()/boxValid() prototypes reference it

// Pull-OTA manifest-check interval bounds (minutes). A 0 / non-numeric operator
// entry would otherwise make the loop scheduler fire otaCheckManifest() on EVERY
// pass (a blocking TLS GET) -- hammering GitHub and starving the ring path. The
// floor throttles that; the ceiling keeps otaIntervalMin * 60000UL from
// overflowing the 32-bit multiply.
static const uint32_t OTA_INTERVAL_MIN_MINUTES = 1;           // >= 1 min between checks (fast polling allowed for the testing/trial period; raise via OTA later)
static const uint32_t OTA_INTERVAL_MAX_MINUTES = 10080;       // <= 1 week (overflow-safe)
static inline uint32_t clampOtaInterval(uint32_t v) {
  if (v < OTA_INTERVAL_MIN_MINUTES) return OTA_INTERVAL_MIN_MINUTES;
  if (v > OTA_INTERVAL_MAX_MINUTES) return OTA_INTERVAL_MAX_MINUTES;
  return v;
}

// Single-mode ring threshold bounds: below ~100 ms is glitch territory. The
// ceiling stays well under a normal ~2 s US ring: at >= ~2 s every ring would end
// before reaching the threshold and NO call would ever page.
static const uint32_t RING_MIN_MS_MAX = 1500;
static inline uint32_t clampRingMinMs(uint32_t v) {
  if (v < 100)             return 100;
  if (v > RING_MIN_MS_MAX) return RING_MIN_MS_MAX;
  return v;
}

// ---- Runtime config struct (populated from NVS "fhacfg" by loadConfig) -------
static Preferences cfg;                       // NVS namespace "fhacfg"  (<=15 chars)
struct Cfg {
  String   wifiSsid, wifiPass, ntfyCall, ntfyStatus, ntfyHb;
  String   otaPass, webUser, webPass, tz, ntp1, ntp2, ntp3, deadman, otaManifest;
  String   otaFailedVer;   // version that just failed health probation (skip re-stage)
  String   ntfyToken;      // ntfy access token (reserved topics / paid quota); write-only, never echoed
  bool     otaEnabled;
  uint32_t otaIntervalMin;
  uint8_t  ringMode;       // RD_MODE_SINGLE (default: page on the 1st ring) | RD_MODE_PATTERN
  uint32_t ringMinMs;      // single mode: page once a ring has lasted this long
  bool     provisioned;
} C;

// Forward decl: the placeholder/blank-credential gate, defined in SECURITY HELPERS.
static bool looksLikePlaceholder(const char* s);

// Load NVS config into C (with secret-free DEF_* fallbacks). Never blocks; safe
// to call once at boot. Read-only open so a corrupt/missing namespace just yields
// defaults (-> device boots to setup mode, never bricks).
static void loadConfig() {
  cfg.begin("fhacfg", /*readOnly=*/true);
  C.wifiSsid    = cfg.getString("wifi_ssid",    DEF_WIFI_SSID);
  C.wifiPass    = cfg.getString("wifi_pass",    DEF_WIFI_PASS);
  C.ntfyCall    = cfg.getString("ntfy_call",    DEF_NTFY_CALL);
  C.ntfyStatus  = cfg.getString("ntfy_status",  DEF_NTFY_STATUS);
  C.ntfyHb      = cfg.getString("ntfy_hb",      DEF_NTFY_HB);
  C.ntfyToken   = cfg.getString("ntfy_token",   "");       // "" => anonymous (free tier, public topics)
  C.otaPass     = cfg.getString("ota_pass",     DEF_OTA_PASS);
  C.webUser     = cfg.getString("web_user",     DEF_WEB_USER);
  C.webPass     = cfg.getString("web_pass",     DEF_WEB_PASS);
  C.tz          = cfg.getString("tz",           DEF_TZ);
  C.ntp1        = cfg.getString("ntp1",         DEF_NTP1);
  C.ntp2        = cfg.getString("ntp2",         DEF_NTP2);
  C.ntp3        = cfg.getString("ntp3",         DEF_NTP3);
  C.deadman     = cfg.getString("deadman",      DEF_DEADMAN);
  C.otaManifest = cfg.getString("ota_manifest", DEF_OTA_MANIFEST);
  C.otaFailedVer   = cfg.getString("ota_failed_ver", "");  // last version that flunked probation
  C.otaEnabled     = cfg.getBool("ota_enabled", false);   // SAFE DEFAULT: off until provisioned
  // Clamp on READ too: defends against a 0/garbage value already committed to NVS
  // by an older build or a hand-edited namespace, not just the write path.
  C.otaIntervalMin = clampOtaInterval(cfg.getUInt("ota_interval", 360));  // 6 h default
  C.provisioned    = cfg.getBool("provisioned", false);
  C.ringMode       = cfg.getUChar("ring_mode", RD_MODE_SINGLE) == RD_MODE_PATTERN ? RD_MODE_PATTERN : RD_MODE_SINGLE;
  C.ringMinMs      = clampRingMinMs(cfg.getUInt("ring_min_ms", RD_SINGLE_MIN_DEFAULT_MS));
  cfg.end();
}

// "Has real WiFi config been written?" -- gates normal mode vs the setup portal.
static bool isProvisioned() {
  return C.provisioned && C.wifiSsid.length() && !looksLikePlaceholder(C.wifiSsid.c_str());
}
// ========================================================================

// ----------------------------- Pins -------------------------------------
static const int RING_PIN = D4;   // ELK-930 open-collector output (active LOW)

// --------------------------- Tunables -----------------------------------
// (Ring qualification -- arm delay, burst length, 2-burst pattern -- lives in
//  ring_detect.h; see RD_* there.)
static const uint32_t COOLDOWN_MS         = 60UL * 1000UL;  // absolute re-alert ceiling
// Re-arm for a NEW call once the line has been idle (HIGH) at least this long --
// longer than the within-call inter-ring silence (US cadence ~4 s off). This lets
// one call's ring cadence collapse to a single alert while two genuinely DISTINCT
// calls seconds apart each page. Trade-off: distinct calls closer together than
// this still merge into one alert; COOLDOWN_MS stays as an absolute ceiling so a
// line stuck ringing eventually re-alerts.
static const uint32_t RING_REARM_IDLE_MS  = 8000;
// Heartbeat: every HB_FAST_MS on the dedicated heartbeat topic when one is
// provisioned (mute that topic; it exists so a silent death is noticed in minutes,
// not hours), else every HB_SLOW_MS on STATUS so STATUS stays events-only.
static const uint32_t HB_FAST_MS          = 10UL * 60UL * 1000UL;   // 10 min (144/day) -- paid/self-hosted ntfy only
static const uint32_t HB_SLOW_MS          = 6UL * 60UL * 60UL * 1000UL;  // 6 h
static inline bool hbDedicated() { return C.ntfyHb.startsWith("https://") && !looksLikePlaceholder(C.ntfyHb.c_str()); }
static inline uint32_t heartbeatPeriodMs() { return hbDedicated() ? HB_FAST_MS : HB_SLOW_MS; }
#define HEARTBEAT_MS heartbeatPeriodMs()
static const uint32_t WDT_TIMEOUT_S       = 30;             // watchdog timeout (seconds)
static const uint32_t WIFI_BACKOFF_MIN_MS = 1000;          // reconnect backoff floor
static const uint32_t WIFI_BACKOFF_MAX_MS = 60UL * 1000UL; // reconnect backoff ceiling

// Bounded HTTP timeouts so a stuck ntfy socket can't stall the ring path or
// trip the 30 s watchdog (connect + read each < WDT_TIMEOUT_S).
static const uint16_t HTTP_CONNECT_TIMEOUT_MS = 4000;
static const uint16_t HTTP_READ_TIMEOUT_MS    = 4000;
// Bound the TLS HANDSHAKE too. WiFiClientSecure defaults to 120 s, which is NOT
// covered by setConnectTimeout()/setTimeout(); a slow/stalled handshake to
// ntfy.sh can therefore block the loop far past the 30 s watchdog -> reset.
// 10 s keeps handshake + connect + read well under WDT_TIMEOUT_S.
static const uint8_t  TLS_HANDSHAKE_TIMEOUT_S = 10;

// Never-lose-a-call retry of the CALL alert when WiFi/ntfy is down.
static const uint8_t  CALL_MAX_ATTEMPTS = 12;          // fast retries (~1 min), then slow ones
static const uint32_t CALL_RETRY_MS     = 5000;        // gap between the fast retries
static const uint32_t CALL_SLOW_RETRY_MS = 30000;      // gap after that
// A pre-alert is only useful within ~2 min of the ring: after that the real
// dispatch page (60 Control) has already gone out, so a late one is just noise.
// A REAL call is retried (WiFi down or up) until this long after the ring, then
// dropped and logged on STATUS. (v2.0.9 held it forever while WiFi was down and
// paged hours late; while WiFi was up it gave up after ~1 min with a notice that
// usually couldn't get out either.)
static const uint32_t CALL_STALE_MS     = 2UL * 60UL * 1000UL;

// Non-blocking red-LED hold after a ring (replaces the old blocking delay).
static const uint32_t RING_LED_HOLD_MS  = 1500;

// Low-heap canary (brownout/leak early warning to the STATUS topic).
static const uint32_t LOW_HEAP_THRESHOLD = 40000;      // bytes
static const uint32_t LOW_HEAP_CLEAR     = 60000;      // re-arm above this
static const uint32_t HEAP_CHECK_MS      = 10UL * 60UL * 1000UL;  // every 10 min

// Minimum CONTIGUOUS free block (bytes) each mbedTLS handshake (every CALL/ntfy
// POST) needs. Total free heap can look healthy while fragmentation has shrunk
// the largest block below this, silently poisoning the alert path. Single source
// of truth for the low-heap canary, the /status.json tls_ready flag, the web
// pill, and the dead-man's-switch health gate.
static const uint32_t TLS_MIN_CONTIG_BLOCK = 16000;

// Clock "is it real?" floor (~2023-11-14). Below this => not synced.
static const time_t   TIME_VALID_EPOCH  = 1700000000;

// Persistent rolling ring-event log (NVS).
static const uint8_t  RINGLOG_N         = 20;          // events kept on flash
static const uint8_t  RINGLOG_VERSION   = 2;           // bump if blob layout changes (v2 adds simMask)

// Web identity / build stamp.
static const char* FW_VERSION    = "2.0.18";
static const char* FW_BUILD_MARK = __DATE__ " " __TIME__;

// --------------------------- State --------------------------------------
static uint32_t lastAlertMs      = 0;
static volatile uint32_t lastRingActiveMs = 0;  // millis() the line was last active (>= 30 ms); written by the ring sampler
static bool     everAlerted      = false;
// ---- Ring detection state. ringSample() (the 5 ms esp_timer) owns everything
// below; loop() only reads it under ringMux or consumes the *Pending counters.
static RingDet      ringDet          = {};  // ring-pattern detector (ring_detect.h)
static portMUX_TYPE ringMux          = portMUX_INITIALIZER_UNLOCKED;
static esp_timer_handle_t ringTimer  = nullptr;
static bool         ringTimerOk      = false;   // false => loop() samples inline (fallback)
static volatile uint32_t ringTicks   = 0;       // timer samples taken (the update trial looks at it)
static bool         idleSinceAlert   = true;    // line idle >= RING_REARM_IDLE_MS since the last page (=> next pattern is a NEW call)
static uint32_t     ringPagesPending = 0;       // confirmed NEW calls not yet handed to the alert pipeline
static uint32_t     ringPageAtMs     = 0;       // millis() the newest one was confirmed
static uint32_t     ringDetectedAtMs = 0;       // ...as handed to triggerRingPipeline() (message age)
// Line activity that did NOT form a ring pattern (boot blip, power/cord replug,
// brownout...). Never pages; surfaced on STATUS (throttled), heartbeat and JSON.
static const uint32_t IGNORED_PING_MS = 10UL * 60UL * 1000UL;
static uint32_t     ignoredActivity    = 0;     // runs of >= 0.3 s activity that weren't a ring (since boot)
static uint32_t     glitchCount        = 0;     // isolated < 0.3 s blips (since boot; counted only)
static uint32_t     ignoredPending     = 0;
static uint32_t     lastIgnoredMs      = 0;
static uint32_t     lastIgnoredLenMs   = 0;
static uint32_t     lastIgnoredBursts  = 0;
static uint32_t     lastIgnoredPingMs  = 0;
static bool         ignoredPingPending = false;
// Last few bursts (>= 30 ms) for field validation of real D4 timing in /status.json.
struct BurstRec { uint32_t startMs, lenMs; };
static const uint8_t BURSTLOG_N = 8;
static BurstRec     burstLog[BURSTLOG_N];
static uint8_t      burstLogHead = 0, burstLogCount = 0;
static uint32_t lastHeartbeatMs  = 0;
static uint32_t wifiBackoffMs    = WIFI_BACKOFF_MIN_MS;
static uint32_t lastWifiAttempt  = 0;
static bool     onlineAnnounced  = false;   // send the "online" ping exactly once

// ----- Boot diagnostics (reset reason + boot count) -----
static Preferences  bootPrefs;
static uint32_t     bootCount   = 0;
// Lifetime count of GENUINE CALL alerts actually delivered (NVS, "fha"
// namespace). Distinct from ringCount: stays 0 through every simulation and
// ticks to 1 only on the first real delivered dispatch -- the "it works for
// real" milestone, and the guarantee a sim can never be read as a real call.
static uint32_t     realCallsDelivered = 0;
static esp_reset_reason_t bootReason = ESP_RST_UNKNOWN;
static const char*  gResetReason = "unknown";

// ----- Continuous "stuck line" detector monitor -----
// D4 LOW means the line is active. A real ring is brief (~2 s on / 4 s off), so
// D4 held LOW continuously past this threshold is NOT a normal call -- it means
// the detector is miswired/shorted, the ELK-930 has stuck active, or (harmless)
// no tip/ring is connected so the open-collector output isn't sitting idle-HIGH.
// Runs every loop, so it catches a line that drops low at boot OR any time later,
// and clears itself when the line returns to idle. (Replaces the old boot-only
// check, which false-fired on the brief LOW transient during startup.)
static const uint32_t LINE_STUCK_MS  = 20000;   // D4 LOW this long continuously = stuck
static uint32_t lineLowSinceMs   = 0;           // millis() D4 first went continuously LOW (0 = idle/HIGH)
static bool     lineStuckWarned  = false;       // warned about the current stuck episode

// ----- Black box / self-heal (defined in the BLACK BOX section) -----
static const uint32_t BOX_MAGIC          = 0x54504258;    // "TPBX"
static const uint8_t  BOX_VERSION        = 1;
static const uint8_t  BOX_EVENTS         = 16;
static const uint32_t BOX_RTC_MS         = 60UL * 1000UL;        // refresh the RTC checkpoint
static const uint32_t BOX_NVS_MS         = 5UL * 60UL * 1000UL;  // persist to flash
static const uint32_t NET_PROBE_MS       = 5UL * 60UL * 1000UL;  // probe if nothing succeeded this long
static const uint8_t  NET_HEAL_RECONNECT = 3;                    // failed probes -> reconnect WiFi
static const uint8_t  NET_HEAL_REBOOT    = 5;                    // failed probes -> reboot
static const uint32_t WIFI_DOWN_REBOOT_MS = 15UL * 60UL * 1000UL; // x 1/2/4/8 with the heal streak
static const uint32_t RESTORED_CALL_MAX_S = CALL_STALE_MS / 1000;  // same freshness rule after a restart

enum BoxEv : uint8_t {
  EV_BOOT = 1, EV_WIFI_LOST, EV_WIFI_UP, EV_NET_DOWN, EV_NET_UP, EV_SEND_FAIL,
  EV_HEAL_RECONNECT, EV_HEAL_REBOOT, EV_LOW_HEAP, EV_CALL, EV_REBOOT_REQ
};

struct __attribute__((packed)) BoxCp {
  uint32_t epoch;          // 0 = clock not synced
  uint32_t upS;
  uint32_t bootCount;
  uint32_t freeHeap, largest, minFree;
  uint32_t sinceOkS;       // s since the last successful network op; 0xFFFFFFFF = never
  uint32_t ringCount;
  uint16_t wifiDrops;
  uint16_t lastDisc;       // last WiFi disconnect reason code
  int8_t   rssi;
  uint8_t  wifiUp;
  uint8_t  failStreak;     // consecutive failed sends/probes while "connected"
  uint8_t  pad;
};
struct __attribute__((packed)) BoxEvt { uint32_t epoch, upS; uint8_t code, pad; uint16_t arg; };
struct __attribute__((packed)) BoxRec {
  uint32_t magic;
  uint8_t  version, head, count, pad;
  BoxCp    cp;
  BoxEvt   ev[BOX_EVENTS];
  uint32_t crc;
};

RTC_NOINIT_ATTR static BoxRec   boxRtc;     // survives crash/WDT/software resets (not power loss)
RTC_NOINIT_ATTR static uint32_t healMagic, healStreak;  // consecutive self-heal reboots without recovery
static BoxRec    box = {};                  // live recorder for this boot
static BoxRec    boxPrev = {};              // what the previous boot left behind
static bool      boxPrevValid = false;
static bool      boxPrevFromRtc = false;
static char      rebootWhy[96] = "";        // reason the PREVIOUS boot recorded before restarting
static uint32_t  lastBoxRtcMs = 0, lastBoxNvsMs = 0;
static uint32_t  lastNetOkMs = 0;           // millis() of the last successful send/probe
static bool      netEverOk = false;
static uint8_t   netFailStreak = 0;
static uint8_t   netFailProbes = 0;
static uint32_t  lastProbeMs = 0;
static uint32_t  wifiDownSinceMs = 0;
static uint16_t  wifiDrops = 0;
static volatile uint16_t lastDiscReason = 0;  // written by the WiFi event task
static bool      restartReported = false;
static bool      crashPending = false;
static esp_core_dump_summary_t crashSum;
static char      crashReason[64] = "";
static uint32_t  savedCallEpoch = 0;        // a real call detected before the restart (NVS), 0 = none
static bool      savedCallChecked = false;
static bool      savedCallForce = false;    // (legacy NVS flag; no longer pages stale calls)
static uint32_t  callExpireMs = 0;          // millis() after which the latched REAL call is stale (CALL_STALE_MS)
static char      expiredNote[320] = "";     // STATUS log for a pre-alert that was dropped as stale
static uint32_t  lastExpiredNoteTryMs = 0;
static uint8_t   bootEvHead = 0, bootEvPrior = 0;  // where this boot's events start in the ring

static uint32_t callRestoredEpoch = 0;   // != 0: the latched call was saved before a restart
static uint32_t callRingEpoch = 0;       // wall-clock time the phone rang (0 = unknown / clock unsynced)
static int      lastNtfyCode = 0;        // last sendNtfy() result (HTTP code, or <0 transport error)
// ntfy refusing to accept publishes (429 = rate limit / daily quota). Tracked so
// the device reports UNHEALTHY instead of "WiFi up, all fine", and so it can say
// exactly how long it was muted once the quota resets. (2026-10-29: muted from
// 04:32 to the daily reset with healthy:true the whole time.)
static uint32_t ntfyRefusedSinceMs = 0;  // 0 = not refused
static uint16_t ntfyRefusedCount   = 0;
static uint32_t ntfyRefusedCallEpoch = 0;   // a REAL crew page refused during the mute (0 = none)
static uint32_t ntfyLastProbeMs = 0;
static bool     ntfyAuthFailed = false;      // last refusal was 401/403 (token problem), not quota
static const uint32_t QUOTA_PROBE_MS = 15UL * 60UL * 1000UL;
// While ntfy is refusing publishes, every non-crew send must STOP: ntfy's limiter
// is a slowly refilling token bucket, and the v2.0.13 device spent each refilled
// token on heartbeats and held reports instead of the next crew page (two real
// rings went unpaged on 2026-10-29). One probe send per 15 min detects recovery.
static bool quotaHold() {
  if (!ntfyRefusedSinceMs) return false;
  if (millis() - ntfyLastProbeMs >= QUOTA_PROBE_MS) { ntfyLastProbeMs = millis(); return false; }  // this one may try
  return true;
}
static int      callLastFailCode = 0;    // last error of THIS call's crew sends (not polluted by STATUS sends)
// Crew-channel gate: sendNtfy() refuses the CALL topic unless this is set, and
// only fireCallAlert() sets it (around its one send). Nothing else -- status,
// health, OTA, diagnostics, future code -- can ever reach the crew channel.
static bool     crewSendOpen = false;
static int      callFirstFailCode = 0;   // error of the FIRST failed send of the current call (STATUS log)
static char     pendingRebootWhy[72] = "requested reboot";   // recorded by the deferred-reboot handler
static void boxBoot();
static void boxSaveCall();
static void boxClearCall();
static void boxClearCallIf(uint32_t expect);
static void boxEvent(uint8_t code, uint16_t arg);
static void netOk();
static void netFail(int code);
static void noteReboot(const char* why);
static void serviceBlackBox();
static void serviceRestartReport();
static void serviceCrashReport();
static void serviceSavedCall();
static bool logStatus(const char* title, const char* body, const char* prio, const char* tags);
static bool logStatusNtfy(const char* title, const char* body, const char* prio, const char* tags,
                          uint32_t atMs, uint32_t epoch);
static bool logStatusDirect(const char* title, const char* body, const char* prio, const char* tags);
static void serviceStatusLog();
// ----- sizeup hub (defined in the SIZEUP HUB section) -----
static void hubAfterCrewAttempt(bool simulated, const char* title, const char* body);
static bool hubRoutable();
static bool hubPost(uint8_t type, const char* code, const char* title, const char* body,
                    const char* prio, const char* tags, uint8_t kind);
static void hubApplyConfig();
static void hubBootGuard();
static void hubServiceGuard();
static void serviceHub();
static bool hubHeartbeatCovers();
static bool hubProvisionFields();
static String hubWebSummary();
static void hubStatusJson();
static const char* hubProvisionError = nullptr;
static const char* hubProvisionNote  = nullptr;
static bool hubFlushForRestart();
static bool     hubRestartWaiting = false, hubRestartViaNtfy = false;  // restart report offered to the hub
static bool     hubCrashWaiting   = false, hubCrashViaNtfy   = false;  // crash report offered to the hub
static uint32_t restartTryMs = 0, crashTryMs = 0;                       // report attempt throttles

// ----- Never-lose-a-call queue -----
static bool     callPending    = false;
static uint32_t callDetectedMs = 0;
static uint8_t  callAttempts   = 0;
static uint32_t lastCallTryMs  = 0;
// Whether the currently-latched call is a SIMULATION (so retries via
// serviceCallQueue() keep routing to the STATUS topic, never the crew CALL
// topic) and, for a deliberate commissioning sim, whether to route to CALL.
static bool     callSimulated  = false;
static bool     callSimToCall  = false;

// ----- Heartbeat sequence (monotonic; a gap on STATUS reveals a missed beat) --
static uint32_t heartbeatSeq   = 0;

// ----- Dead-man's-switch (external pull-based check-in) -----
static uint32_t lastDeadmanMs      = 0;
static uint32_t lastDeadmanOkEpoch = 0;   // 0 = never / clock unsynced
static bool     deadmanOk          = false;

// ----- Non-blocking ring-LED hold -----
static uint32_t ringLedUntil   = 0;   // 0 = not holding

// ----- Low-heap canary -----
static bool     lowHeapWarned  = false;
static uint32_t lastHeapCheckMs = 0;

// ----- OTA (ArduinoOTA attended reflash) -----
static bool otaInProgress = false;    // true only while an upload is streaming

// ----- Pull-OTA (signed GitHub auto-update + health-gated rollback) -----
enum OtaState { PULL_OTA_IDLE, PULL_OTA_DOWNLOADING, PULL_OTA_PENDING_REBOOT };
static OtaState  otaState        = PULL_OTA_IDLE;
static uint32_t  lastOtaCheckMs  = 0;        // throttles otaCheckManifest()
static bool      g_onProbation   = false;    // booted into a freshly-flashed image on trial
static OtaWatch  otaWatch;                   // crash watch over a committed pulled update (ota_guard.h)
static bool      otaWatchOn      = false;
static bool      otaSwitchDue    = false;    // go back once the saved call is dealt with
static uint32_t  otaWatchRanMs   = 0;
static uint32_t  trialDeadlineMs = 0;        // millis() by which the new image must prove healthy
static char      otaPendingVer[16] = {0};    // version we are staging / on trial (for status.json)
// OTA poll visibility: last poll outcome (shown on /status.json; survives the throttle)
static char      otaLastResult[100] = "(no OTA poll yet)";
static uint32_t  otaLastResultMs    = 0;
static uint32_t  lastNoUpdatePingMs = 0;     // throttles the routine "no new version" STATUS ping

// ----- SoftAP setup portal (fresh, unprovisioned units) -----
static DNSServer dns;
static bool      inSetupMode = false;        // true => SoftAP captive portal, no STA

// ----- Web / mDNS -----
static WebServer server(80);
static bool      netServicesArmed = false;  // OTA + mDNS advertised once up
static uint32_t  pendingRebootMs  = 0;      // 0 = no reboot scheduled
static uint32_t  ringCount        = 0;      // total rings since boot (RAM only)
static uint32_t  lastRingEpoch    = 0;      // 0 = never / clock unsynced
static uint32_t  lastRingUptimeMs = 0;      // millis() of last ring

// ----- Persistent ring-event log -----
struct RingEvent {
  uint32_t epoch;     // unix seconds; 0 = clock not synced when recorded
  uint32_t uptimeMs;  // millis() at record time; 0 = restored from NVS (pre-reboot)
};
struct __attribute__((packed)) RingLogBlob {
  uint8_t  version;
  uint8_t  count;
  uint8_t  head;
  uint8_t  reserved;
  uint32_t simMask;             // bit i set => physical slot i was a SIMULATION
  uint32_t epochs[RINGLOG_N];
};
static RingEvent   ringLog[RINGLOG_N];
static uint8_t     ringLogCount = 0;        // valid entries (<= N)
static uint8_t     ringLogHead  = 0;        // next write slot
static Preferences ringLogPrefs;
// "Was this entry a simulation?" flag, parallel to ringLog[]. Persisted to NVS as
// a bitmask in RingLogBlob (v2) so the [SIM] tag SURVIVES a reboot/brownout --
// otherwise a previously-simulated ring would reappear in the audit log untagged
// and be indistinguishable from a real dispatch. The authoritative lifetime
// real-vs-test counter remains realCallsDelivered above.
static bool        ringLogSim[RINGLOG_N] = {false};

// ----------------------- RGB LED helpers --------------------------------
// On the Nano ESP32 the onboard RGB LED is ACTIVE LOW (LOW = on).
static void ledOff() {
  digitalWrite(LED_RED, HIGH);
  digitalWrite(LED_GREEN, HIGH);
  digitalWrite(LED_BLUE, HIGH);
}
static void ledSet(bool r, bool g, bool b) {
  digitalWrite(LED_RED,   r ? LOW : HIGH);
  digitalWrite(LED_GREEN, g ? LOW : HIGH);
  digitalWrite(LED_BLUE,  b ? LOW : HIGH);
}
// Status colors
static void statusBoot()       { ledSet(false, false, true);  } // blue    = booting
static void statusConnected()  { ledSet(false, true,  false); } // green   = WiFi up / idle
static void statusRing()       { ledSet(true,  false, false); } // red     = ring detected
static void statusError()      { ledSet(true,  true,  false); } // yellow  = error/offline
static void statusOta()        { ledSet(true,  false, true);  } // magenta = OTA in progress

// ----------------------- Forward decls ----------------------------------
static bool sendNtfy(const char* url, const char* title, const char* message, const char* priority, const char* tags);
static void serviceWifi();
static void handleRing();
static void handleHeartbeat();
static void announceOnlineOnce();
static void serviceStuckLine();
static void serviceCredWarn();
static void serviceHeapCheck();
static void serviceIgnoredActivity();
static void serviceArmCheck();
static void handleBlackBoxJson();
static const char* evName(uint8_t c);
static void startRingSampler();
static void applyRingConfig();
static bool realCallInFlight();
static void fireCallAlert(bool simulated);
static void serviceCallQueue();
static void triggerRingPipeline(bool simulated);
static void handleSimulateRing();
static void serviceDeadman();
static bool httpGetBounded(const char* url);
static void setupOTA();
static void armNetworkServices();
static void recordRing(bool simulated);
static void loadRingLog();
static void persistRingLog();
static void formatTimestamp(char* out, size_t n);
static bool timeSynced();
// ---- v2.0.0: provisioning + pull-OTA ----
static void startSetupPortal();
static void handleSetupForm();
static void provisionFromArgs();
static void otaCheckProbationOnBoot();
static void otaServiceProbation();
static void otaWatchAtBoot();
static void otaWatchService();
static void otaWatchBegin();
static void otaCheckManifest();
static bool otaDownloadAndFlash(const String& url, size_t totalSize);
static bool otaEnabledAndSafe();
static bool otaSafeToStart();

// ===================== SECURITY HELPERS ================================
// A credential still set to its shipped CHANGE-ME placeholder (or left blank)
// must NOT be trusted: an un-edited flash would otherwise expose OTA reflash and
// the admin reboot/send-test endpoints to any LAN client who can read this
// source. Detect the placeholder so those services fail CLOSED until edited.
static bool looksLikePlaceholder(const char* s) {
  if (!s || s[0] == '\0') return true;
  return strstr(s, "CHANGE-ME") != nullptr || strstr(s, "change-me") != nullptr;
}

// ===================== TIME / FORMAT HELPERS ============================
// true once NTP has actually set the clock. Never blocks (reads RTC only).
static bool timeSynced() { return time(nullptr) > TIME_VALID_EPOCH; }

// Wall-clock timestamp if synced, else an uptime string. NEVER blocks (uses
// time()/localtime_r, never getLocalTime() with its 5 s default timeout).
static void formatTimestamp(char* out, size_t n) {
  time_t now = time(nullptr);
  if (now > TIME_VALID_EPOCH) {
    struct tm lt;
    localtime_r(&now, &lt);
    strftime(out, n, "%Y-%m-%d %H:%M:%S %Z", &lt);   // "2026-06-26 14:03:21 EDT"
    return;
  }
  uint32_t s = millis() / 1000UL;
  snprintf(out, n, "uptime %luh%02lum%02lus (clock not synced)",
           (unsigned long)(s / 3600UL),
           (unsigned long)((s % 3600UL) / 60UL),
           (unsigned long)(s % 60UL));
}

// "2d 03h 14m 07s"
static String fmtDuration(uint32_t ms) {
  uint32_t s = ms / 1000, d = s / 86400; s %= 86400;
  uint32_t h = s / 3600;  s %= 3600;
  uint32_t m = s / 60;    s %= 60;
  char buf[40];
  snprintf(buf, sizeof(buf), "%lud %02luh %02lum %02lus",
           (unsigned long)d, (unsigned long)h, (unsigned long)m, (unsigned long)s);
  return String(buf);
}

// Absolute epoch -> "YYYY-MM-DD HH:MM:SS" (or em-dash if unset/unsynced).
static String fmtEpoch(uint32_t t) {
  if (t < (uint32_t)TIME_VALID_EPOCH) return String("--");
  time_t tt = (time_t)t;
  struct tm tmv; localtime_r(&tt, &tmv);
  char buf[32];
  strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
  return String(buf);
}

static const char* rssiQuality(int dbm) {
  if (dbm >= -50) return "Excellent";
  if (dbm >= -60) return "Good";
  if (dbm >= -70) return "Fair";
  if (dbm >= -80) return "Weak";
  return "Very weak";
}

static const char* resetReasonToStr(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON:   return "Power-on";
    case ESP_RST_SW:        return "Software reset";
    case ESP_RST_PANIC:     return "PANIC / crash";
    case ESP_RST_INT_WDT:   return "Interrupt watchdog";
    case ESP_RST_TASK_WDT:  return "Task watchdog";
    case ESP_RST_WDT:       return "Other watchdog";
    case ESP_RST_BROWNOUT:  return "BROWNOUT";
    case ESP_RST_EXT:       return "External reset";
    case ESP_RST_DEEPSLEEP: return "Deep-sleep wake";
    case ESP_RST_SDIO:      return "SDIO";
    case ESP_RST_USB:       return "USB reset";
    case ESP_RST_JTAG:      return "JTAG reset";
    case ESP_RST_EFUSE:     return "eFuse error";
    case ESP_RST_PWR_GLITCH:return "Power glitch";
    case ESP_RST_CPU_LOCKUP:return "CPU lockup";
    default:                return "Unknown";
  }
}

// ===================== PERSISTENT RING-EVENT LOG =======================
// oldest = logical index 0
static uint8_t ringLogPhys(uint8_t logical) {
  return (uint8_t)((ringLogHead + RINGLOG_N - ringLogCount + logical) % RINGLOG_N);
}

static void persistRingLog() {
  RingLogBlob blob;
  blob.version  = RINGLOG_VERSION;
  blob.count    = ringLogCount;
  blob.head     = ringLogHead;
  blob.reserved = 0;
  blob.simMask  = 0;
  for (uint8_t i = 0; i < RINGLOG_N; i++) {
    blob.epochs[i] = ringLog[i].epoch;
    if (ringLogSim[i]) blob.simMask |= (1UL << i);   // preserve the [SIM] tag across reboots
  }

  ringLogPrefs.begin("ringlog", false);            // RW
  ringLogPrefs.putBytes("log", &blob, sizeof(blob));
  ringLogPrefs.end();
}

static void loadRingLog() {
  RingLogBlob blob;
  ringLogPrefs.begin("ringlog", true);             // read-only
  size_t n = ringLogPrefs.getBytes("log", &blob, sizeof(blob));
  ringLogPrefs.end();

  if (n != sizeof(blob) || blob.version != RINGLOG_VERSION) return;  // first boot / format change

  ringLogCount = blob.count > RINGLOG_N ? RINGLOG_N : blob.count;
  ringLogHead  = blob.head % RINGLOG_N;
  for (uint8_t i = 0; i < RINGLOG_N; i++) {
    ringLog[i].epoch    = blob.epochs[i];
    ringLog[i].uptimeMs = 0;                        // pre-reboot: uptime unknown
    ringLogSim[i]       = (blob.simMask >> i) & 1U; // restore the [SIM] tag
  }
}

// Fast, non-blocking record of a ring. Called from triggerRingPipeline().
// `simulated` tags the RAM-only ringLogSim[] slot; the persisted blob is
// unchanged (see ringLogSim[] note) so there is no NVS migration.
static void recordRing(bool simulated) {
  time_t now = time(nullptr);
  RingEvent &e = ringLog[ringLogHead];
  e.epoch    = (now > TIME_VALID_EPOCH) ? (uint32_t)now : 0;
  e.uptimeMs = millis();
  ringLogSim[ringLogHead] = simulated;             // RAM-only sim tag for this slot

  ringLogHead = (ringLogHead + 1) % RINGLOG_N;
  if (ringLogCount < RINGLOG_N) ringLogCount++;

  ringCount++;
  lastRingEpoch    = e.epoch;
  lastRingUptimeMs = e.uptimeMs;

  persistRingLog();
  esp_task_wdt_reset();                             // NVS commit can take a few ms
}

// Human string for one event (web + serial).
static void formatEvent(const RingEvent &e, char *out, size_t n) {
  if (e.epoch != 0) {
    time_t t = (time_t)e.epoch;
    struct tm tmv;
    localtime_r(&t, &tmv);
    char ts[24];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);
    if (e.uptimeMs) snprintf(out, n, "%s  (uptime %lus)", ts, (unsigned long)(e.uptimeMs / 1000));
    else            snprintf(out, n, "%s  (before last reboot)", ts);
  } else if (e.uptimeMs) {
    snprintf(out, n, "uptime +%lus  (clock not synced)", (unsigned long)(e.uptimeMs / 1000));
  } else {
    snprintf(out, n, "time unknown  (pre-reboot, clock not synced)");
  }
}

// (Newest-first HTML list is now streamed inline by handleRoot(), and the JSON
//  ring_log object is streamed per-event inline by handleStatusJson() -- both
//  avoid building a large String that would fragment the heap the CALL TLS
//  handshake needs. See the heap-fragmentation note.)

// ===================== BOOT / STATUS PINGS =============================
// Send the boot "online" ping the first time WiFi is up -- works whether the
// connection completes during setup() or later in the loop (serviceWifi).
// Now reports boot count + last reset reason + free heap (brownout canary).
// v2.0.10: replaced by the black-box restart report (cause, downtime, what it
// looked like just before, recent events) -- see serviceRestartReport().
static void announceOnlineOnce() {
  if (onlineAnnounced) return;
  serviceRestartReport();
}

// Boot-time D4 self-test: if the detector read LOW at startup it is miswired,
// shorted, or the line was actually ringing during boot. Retries until the
// warning is delivered. Non-blocking; safe to call every loop.
// Continuously watch for the detector line being STUCK active (D4 LOW far longer
// than any real ring). Warns once per stuck episode and again on recovery, so a
// miswired/shorted/stuck detector -- or simply tip/ring not yet connected -- is
// visible without false-firing on normal rings or the brief boot-time transient.
static void serviceStuckLine() {
  bool low = (digitalRead(RING_PIN) == LOW);
  uint32_t now = millis();

  if (!low) {                                  // line idle (HIGH) -> healthy
    if (lineStuckWarned && WiFi.status() == WL_CONNECTED) {
      if (logStatus("Detector line recovered",
                   "D4 returned to idle (HIGH). The ring line is no longer stuck active.",
                   "default", "white_check_mark")) {
        lineStuckWarned = false;
      }
    } else if (lineStuckWarned) {
      lineStuckWarned = false;                 // clear even if the ping couldn't go out
    }
    lineLowSinceMs = 0;
    return;
  }

  if (lineLowSinceMs == 0) lineLowSinceMs = now;        // line just went low
  if (lineStuckWarned) return;                          // already flagged this episode
  if ((now - lineLowSinceMs) < LINE_STUCK_MS) return;   // not stuck long enough yet (ignores normal rings + boot transient)
  if (WiFi.status() != WL_CONNECTED) return;

  char msg[200];
  snprintf(msg, sizeof(msg),
    "D4 has read LOW (line active) continuously for >%lus -- too long to be a real "
    "call. Likely the ELK-930 is miswired/shorted/stuck, or tip/ring isn't connected "
    "so the open-collector output isn't sitting idle-HIGH. Verify the detector. (Bell stays primary.)",
    (unsigned long)(LINE_STUCK_MS / 1000));
  if (logStatus("Detector line STUCK active", msg, "high", "warning")) {
    lineStuckWarned = true;
  }
}

// Low-heap canary: one throttled STATUS warning when free heap drops low.
static void serviceHeapCheck() {
  if (millis() - lastHeapCheckMs < HEAP_CHECK_MS) return;
  lastHeapCheckMs = millis();
  uint32_t h = ESP.getFreeHeap();
  // Total free heap can look healthy while the heap is fragmented into pieces too
  // small for the ~16 KB contiguous block each mbedTLS handshake (every CALL/ntfy
  // POST) needs. Watch the largest free block too, or fragmentation could silently
  // poison the alert path without tripping a total-free threshold.
  uint32_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
  bool low = (h < LOW_HEAP_THRESHOLD) || (largest < TLS_MIN_CONTIG_BLOCK);
  if (low && !lowHeapWarned) {
    char m[160];
    snprintf(m, sizeof(m),
             "Heap pressure: free %u B, largest block %u B. TLS alerts may start "
             "failing; consider a scheduled power-cycle.",
             (unsigned)h, (unsigned)largest);
    boxEvent(EV_LOW_HEAP, (uint16_t)(largest / 1024));
    logStatus("Low memory", m, "high", "warning");
    lowHeapWarned = true;
  } else if (h > LOW_HEAP_CLEAR && largest > 24000) {
    lowHeapWarned = false;
  }
}

// One-shot STATUS warning when the device booted with default OTA/admin creds,
// which forces those services to fail closed (see looksLikePlaceholder()).
static void serviceCredWarn() {
  static bool sent = false;
  if (sent) return;
  if (!looksLikePlaceholder(C.webPass.c_str()) && !looksLikePlaceholder(C.otaPass.c_str())) {
    sent = true;                                   // nothing to warn about
    return;
  }
  if (WiFi.status() != WL_CONNECTED) return;       // retry once WiFi is up
  if (logStatus("Default passwords in use",
               "OTA reflash and the admin reboot/send-test/provision actions are "
               "DISABLED: the web_pass and/or ota_pass NVS fields are still the "
               "shipped CHANGE-ME defaults. Re-provision (POST /provision or the "
               "SoftAP setup portal) with real values to enable them.",
               "high", "warning")) {
    sent = true;
  }
}

// ===================== NEVER-LOSE-A-CALL QUEUE =========================
// Sends the CALL alert; on failure leaves callPending true to retry until
// CALL_STALE_MS after the ring (a later pre-alert is useless: dispatch has paged),
// then drops it and logs that on the STATUS topic, so a ring is never silently lost.
static void fireCallAlert(bool simulated) {
  // Too late to be useful: the real dispatch page has gone out. Drop it, log it.
  if ((int32_t)(millis() - callExpireMs) >= 0) {
    if (simulated) {                       // a stale [TEST]/[SIM] must not page hours later either
      callPending = false;
      logStatus("Simulated ring expired", "The simulated ring could not be sent within 2 min (network down); "
                "it was dropped rather than paged late.", "default", "test_tube");
      return;
    }
    char ts[48];
    char why[120];
    if (callAttempts == 0)
      snprintf(why, sizeof(why), "No send was possible: WiFi was down the whole time");
    else
      snprintf(why, sizeof(why), "%u failed attempt%s while WiFi was up (first error HTTP %d, last HTTP %d), "
               "i.e. the internet / ntfy.sh was unreachable",
               (unsigned)callAttempts, callAttempts == 1 ? "" : "s", callFirstFailCode, callLastFailCode);
    if (callRingEpoch) { time_t t = (time_t)callRingEpoch; struct tm lt; localtime_r(&t, &lt);
                         strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S %Z", &lt); }
    else snprintf(ts, sizeof(ts), "(time unknown)");
    snprintf(expiredNote, sizeof(expiredNote),
      "The pre-alert for the %s ring was NOT sent: it could not be delivered within %lu min, and by then "
      "the real dispatch page has gone out. %s.",
      ts, (unsigned long)(CALL_STALE_MS / 60000UL), why);
    callPending = false;
    callRestoredEpoch = 0;
    boxClearCall();
    lastExpiredNoteTryMs = 0;
    Serial.println(F("[ring] CALL alert dropped as stale (> CALL_STALE_MS)"));
    statusError();
    return;
  }
  // NEVER burn a retry attempt when there is no link. sendNtfy() would return
  // false immediately without a real POST, so counting it would exhaust all
  // CALL_MAX_ATTEMPTS within ~60 s and SILENTLY drop a real call during any
  // WiFi/ntfy outage longer than a minute. Instead, leave the call latched and
  // wait for WiFi to return, then deliver it. The give-up cap is reserved for
  // genuine HTTP failures while actually CONNECTED.
  if (WiFi.status() != WL_CONNECTED) return;

  // The CREW message is ALWAYS the standard alert -- "Incoming call on the station
  // line at <when the phone rang>." -- whether it goes out first try, on a retry,
  // or after a restart. Delivery/health detail (late, retried, restored) never
  // goes on the CALL topic: it is reported on STATUS after delivery (below).
  // (v2.0.9 switched to "Phone rang ~Ns ago ... (alert delayed by network)" on a
  // retry, which leaked network-health detail into the crew channel.)
  // Clock not synced when the phone rang but synced since (WiFi was probably
  // down): back-fill the ring time from uptime. Never put the uptime/"clock not
  // synced" form on the crew channel -- that is health detail.
  if (!callRingEpoch && !callRestoredEpoch && timeSynced())
    callRingEpoch = (uint32_t)time(nullptr) - (millis() - callDetectedMs) / 1000;
  char ts[48];
  if (callRingEpoch) {
    time_t t = (time_t)callRingEpoch; struct tm lt; localtime_r(&t, &lt);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S %Z", &lt);   // same format as formatTimestamp()
  } else {
    ts[0] = 0;                                                 // time unknown: bare standard alert
  }
  char msg[224];
  if (ts[0]) snprintf(msg, sizeof(msg), "Incoming call on the station line at %s.", ts);
  else       snprintf(msg, sizeof(msg), "Incoming call on the station line.");

  // Real ring: byte-identical to v1.1.0 (CALL topic, max priority).
  // Simulation: same message body (so the full TLS POST path is exercised) but
  // routed to the STATUS topic and clearly tagged [SIM] so the crew is never
  // paged -- UNLESS this is a deliberate, auth+confirm-gated commissioning sim
  // (callSimToCall), which goes to the CALL topic with a [SIM/COMMISSIONING
  // TEST] title to prove the crew subscription actually receives.
  const char* url   = C.ntfyCall.c_str();
  const char* title = "STATION PHONE RINGING";
  const char* prio  = "max";
  const char* tags  = "rotating_light,fire_engine";
  if (simulated) {
    if (callSimToCall) {
      // DEFAULT test: exercise the REAL crew path -- CALL topic at MAX priority,
      // so it actually validates that crew phones alarm / break through DND --
      // but clearly TEST-labeled so nobody rolls a truck. Never counts as a real
      // delivered call (realCallsDelivered only ticks when !simulated).
      url   = C.ntfyCall.c_str();
      title = "[TEST] STATION PHONE RINGING";
      prio  = "max";
      tags  = "test_tube,rotating_light";
    } else {
      // Quiet plumbing test (?quiet=1 / ?topic=status): STATUS only, crew not paged.
      url   = C.ntfyStatus.c_str();
      title = "[SIM] STATION PHONE RINGING (quiet test, crew not paged)";
      prio  = "default";
      tags  = "test_tube";
    }
  }

  const int failCode = callLastFailCode; // error from this call's previous failed attempt (for the STATUS note)
  const bool wasRestored = callRestoredEpoch && !simulated;
  crewSendOpen = true;                   // the ONLY place allowed to post to the CALL topic
  const bool sent = sendNtfy(url, title, msg, prio, tags);
  crewSendOpen = false;
  hubAfterCrewAttempt(simulated, title, msg);   // copy only, never a send; no-op without a hub key
  if (!sent) {
    callLastFailCode = lastNtfyCode;
    if (callAttempts == 0) callFirstFailCode = lastNtfyCode;      // logged on STATUS later
  }
  if (sent) {
    callPending = false;                 // delivered
    if (!simulated) {
      boxClearCall();                    // delivered: nothing to re-send after a restart
      callRestoredEpoch = 0;
      // The unambiguous "it worked for real" milestone -- persisted so it
      // survives reboots and can NEVER be confused with a simulation.
      realCallsDelivered++;
      bootPrefs.begin("fha", false);
      bootPrefs.putUInt("realcalls", realCallsDelivered);
      bootPrefs.end();
      esp_task_wdt_reset();
      Serial.printf("[ring] CALL alert delivered (real_calls_delivered=%lu)\n",
                    (unsigned long)realCallsDelivered);
      // Late / retried / restored delivery: say so on STATUS -- the crew got the
      // standard alert above. (Captured before the restored flag is cleared.)
      uint32_t lateS = (millis() - callDetectedMs) / 1000;
      if (wasRestored || callAttempts > 0 || lateS >= 3) {
        char note[260];
        char after[40] = "";
        time_t wall = time(nullptr);
        if (callRingEpoch && wall > (time_t)callRingEpoch)
          snprintf(after, sizeof(after), ", ~%lu min after the ring", (unsigned long)((wall - callRingEpoch + 59) / 60));
        if (wasRestored)
          snprintf(note, sizeof(note), "The crew alert for the %s ring was delivered after a device restart%s. "
                   "The crew got the standard alert.", ts[0] ? ts : "(time unknown)", after);
        else if (callAttempts > 0)
          snprintf(note, sizeof(note), "The FIRST send of the crew alert for the %s ring failed (HTTP %d). "
                   "It went out %lus late on attempt %u%s. The crew got the standard alert.",
                   ts, callFirstFailCode, (unsigned long)lateS, (unsigned)callAttempts + 1,
                   callAttempts > 1 ? (failCode != callFirstFailCode ? " (later errors differed)" : "") : "");
        else
          snprintf(note, sizeof(note), "The crew alert for the %s ring went out %lus after the ring "
                   "(WiFi was down or the send was slow). The crew got the standard alert.", ts, (unsigned long)lateS);
        logStatus(callAttempts > 0 ? "Crew alert: first send failed" : "Crew alert delivered late",
                 note, "default", "hourglass");
      }
    } else {
      Serial.println(F("[sim] simulated ring alert delivered"));
    }
  } else if (callAttempts < 255 && ++callAttempts >= CALL_MAX_ATTEMPTS && simulated) {
    callPending = false;                 // give up (simulations only); surface on STATUS
    Serial.println(F("[sim] simulated alert FAILED after retries"));
    {
      char m[260];
      snprintf(m, sizeof(m), "A SIMULATED ring (%s) could not be delivered: %u attempts over %lu min "
               "(first error HTTP %d, last HTTP %d). WiFi was up, so the internet / outbound 443 to "
               "ntfy.sh was likely down.",
               ts[0] ? ts : "time unknown", (unsigned)callAttempts,
               (unsigned long)((millis() - callDetectedMs) / 60000UL), callFirstFailCode, callLastFailCode);
      logStatus("ALERT DELIVERY FAILED", m, "high", "warning");
    }
    statusError();
  } else {
    Serial.printf("[ring] CALL alert retry %u/%u pending\n",
                  callAttempts, CALL_MAX_ATTEMPTS);
  }
}

// Non-blocking retry pump: every CALL_RETRY_MS for the first CALL_MAX_ATTEMPTS
// tries, then every CALL_SLOW_RETRY_MS; a real call expires CALL_STALE_MS after the ring.
// Two crew sends must never share one loop pass: on a weak link each can take
// ~18 s (connect 4 + handshake 10 + read 4), and 18 + 18 exceeds the 30 s task
// watchdog. That is what reset the board after the 08:58 and 09:33 rings on
// 2026-10-29 -- the first send ran long, then this retry fired in the same pass
// because the gap was measured from when the first attempt STARTED. Now the gap
// runs from when the previous attempt ENDED, and the dog is fed first.
static void serviceCallQueue() {
  if (!callPending) return;
  uint32_t gap = callAttempts < CALL_MAX_ATTEMPTS ? CALL_RETRY_MS : CALL_SLOW_RETRY_MS;
  if (millis() - lastCallTryMs < gap) return;
  esp_task_wdt_reset();                  // fresh 30 s window for this one send
  fireCallAlert(callSimulated);          // retries keep the original real/sim routing
  lastCallTryMs = millis();              // measured from the END of the attempt
}

// ============================ OTA ======================================
// Keep hostname IDENTICAL to WiFi.setHostname() so mDNS, OTA and firewall
// lists all agree: "tapout" -> tapout.local:3232.
static void setupOTA() {
  ArduinoOTA.setHostname("tapout");
  ArduinoOTA.setPassword(C.otaPass.c_str());   // espota must present this to flash
  // Default OTA port 3232 (TCP) -- left default so the flash command is simple.

  ArduinoOTA.onStart([]() {
    noteReboot("ArduinoOTA reflash (attended, over WiFi)");
    otaInProgress = true;
    // A flash erase/write can block far longer than the 30 s WDT. Detach the
    // dog for the duration so a legitimate upload can't panic-reset mid-write.
    esp_task_wdt_delete(NULL);
    statusOta();                          // magenta = OTA in progress
    Serial.println(F("[ota] update starting -- watchdog detached"));
  });

  ArduinoOTA.onProgress([](unsigned int progress, unsigned int total) {
    esp_task_wdt_reset();                 // harmless even while detached
    static bool on = false;
    on = !on;
    if (on) statusOta(); else ledOff();   // blink so a human sees progress
    (void)progress; (void)total;
  });

  ArduinoOTA.onEnd([]() {
    Serial.println(F("[ota] update complete -- rebooting"));
    statusOta();
    // ArduinoOTA reboots into the new image on return; WDT re-inits in setup().
  });

  ArduinoOTA.onError([](ota_error_t error) {
    { Preferences bp; bp.begin("fhabox", false); bp.remove("why"); bp.remove("why_boot"); bp.end(); }
    Serial.printf("[ota] ERROR %u -- aborting, keeping old image\n", error);
    // Upload failed: NO reboot, old firmware keeps running. Re-arm the dog we
    // detached in onStart so normal protection resumes.
    esp_task_wdt_add(NULL);
    esp_task_wdt_reset();
    otaInProgress = false;
    statusError();                        // loop restores green/idle next pass
  });

  ArduinoOTA.begin();                     // also starts the mDNS responder
  Serial.println(F("[ota] ready: tapout.local:3232"));
}

// Arm OTA + advertise mDNS http service exactly once, after WiFi is up.
static void armNetworkServices() {
  if (netServicesArmed || WiFi.status() != WL_CONNECTED) return;
  if (looksLikePlaceholder(C.otaPass.c_str())) {
    // Fail CLOSED: do not arm OTA with the shipped default password -- anyone who
    // read this source could otherwise push arbitrary firmware. Still bring up the
    // mDNS responder so the read-only status page stays reachable at .local.
    MDNS.begin("tapout");
    MDNS.addService("http", "tcp", 80);
    netServicesArmed = true;
    Serial.println(F("[net] OTA DISABLED -- OTA_PASSWORD still default; mDNS http only"));
    return;
  }
  setupOTA();                             // ArduinoOTA.begin() starts mDNS too
  MDNS.addService("http", "tcp", 80);     // advertise the status page
  netServicesArmed = true;
  Serial.println(F("[net] OTA armed + mDNS advertising http on :80"));
}

// ========================= WEB HANDLERS ================================
// Gate a state-changing endpoint behind HTTP Basic Auth.
static bool requireAuth() {
  if (looksLikePlaceholder(C.webPass.c_str())) {
    // Fail CLOSED: an un-provisioned web_pass is public (CHANGE-ME default), so
    // refuse every state-changing action until a real one is provisioned to NVS.
    server.send(403, "text/plain",
                "Admin actions DISABLED: the web_pass NVS field is still the "
                "shipped CHANGE-ME default. Provision a real password "
                "(SoftAP portal or POST /provision) first.\n");
    return false;
  }
  if (server.authenticate(C.webUser.c_str(), C.webPass.c_str())) return true;
  server.requestAuthentication();         // 401 + WWW-Authenticate
  return false;
}

// GET /  -- auto-refreshing human status page. No secrets (SSID name only).
static void handleRoot() {
  const bool wifiUp = (WiFi.status() == WL_CONNECTED);
  int  rssi = wifiUp ? WiFi.RSSI() : 0;
  uint32_t now = millis();

  // Stream the page in small chunks rather than accumulating one large String.
  // Over a months-long uptime, repeated growth/free of a 4 KB+ String fragments
  // the heap and can starve the contiguous block each ntfy TLS handshake needs.
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "text/html", "");

  server.sendContent(F(
         "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
         "<meta name='viewport' content='width=device-width,initial-scale=1'>"
         "<meta http-equiv='refresh' content='10'>"
         "<title>Tapout</title><style>"
         "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;"
         "margin:0;background:#0f1115;color:#e6e6e6}"
         ".wrap{max-width:680px;margin:0 auto;padding:16px}"
         "h1{font-size:1.25rem;margin:.2rem 0}"
         ".sub{color:#9aa3af;font-size:.85rem;margin-bottom:14px}"
         ".card{background:#1a1d24;border:1px solid #262b34;border-radius:12px;"
         "padding:14px 16px;margin:12px 0}"
         "table{width:100%;border-collapse:collapse}"
         "td{padding:6px 4px;border-bottom:1px solid #262b34;vertical-align:top}"
         "td.k{color:#9aa3af;width:42%}"
         ".pill{display:inline-block;padding:2px 10px;border-radius:999px;"
         "font-size:.8rem;font-weight:600}"
         ".ok{background:#0f3d2e;color:#5ee0a8}"
         ".warn{background:#4a3a0f;color:#f5d061}"
         ".bad{background:#4a1717;color:#f08a8a}"
         ".log{font-family:ui-monospace,Menlo,monospace;font-size:.85rem}"
         "</style></head><body><div class='wrap'>"));

  server.sendContent(F("<h1>Tapout</h1>"));
  server.sendContent(String(F("<div class='sub'>tapout &nbsp;&bull;&nbsp; fw "))
                     + FW_VERSION + F("</div>"));

  // security banner if shipped default credentials are still in place
  if (looksLikePlaceholder(C.webPass.c_str()) || looksLikePlaceholder(C.otaPass.c_str()))
    server.sendContent(F("<div class='card'><span class='pill bad'>SECURITY</span> "
           "Default OTA/admin password still in use &mdash; OTA reflash and the "
           "admin reboot/send-test actions are DISABLED until you set real "
           "passwords and reflash.</div>"));

  // status pill
  server.sendContent(F("<div class='card'>"));
  if (!wifiUp)                            server.sendContent(F("<span class='pill bad'>WiFi DOWN</span>"));
  else if (digitalRead(RING_PIN) == LOW) server.sendContent(F("<span class='pill bad'>RINGING NOW</span>"));
  else if (!ringDet.armed)               server.sendContent(F("<span class='pill warn'>Arming -- waiting for 3 s of idle line</span>"));
  else                                   server.sendContent(F("<span class='pill ok'>Idle -- armed</span>"));
  if (callPending)                       server.sendContent(F(" <span class='pill warn'>CALL alert retrying</span>"));
  if (!timeSynced())                     server.sendContent(F(" <span class='pill warn'>NTP not synced</span>"));
  server.sendContent(F("</div>"));

  // main table
  server.sendContent(F("<div class='card'><table>"));
  auto row = [&](const String& k, const String& v) {
    server.sendContent("<tr><td class='k'>" + k + "</td><td>" + v + "</td></tr>");
  };
  row(F("Current time"),  timeSynced() ? fmtEpoch((uint32_t)time(nullptr))
                                       : String(F("NTP not synced")));
  row(F("Uptime"),        fmtDuration(now));
  row(F("Total rings (boot)"), String(ringCount));
  row(F("Last ring"),
      ringCount == 0 ? String(F("none yet"))
      : (lastRingEpoch ? fmtEpoch(lastRingEpoch)
                       : fmtDuration(now - lastRingUptimeMs) + F(" ago")));
  row(F("WiFi SSID"),     wifiUp ? WiFi.SSID() : String(F("--")));
  row(F("IP address"),    wifiUp ? WiFi.localIP().toString() : String(F("--")));
  row(F("Signal (RSSI)"),
      wifiUp ? String(rssi) + " dBm -- " + rssiQuality(rssi) : String(F("--")));
  row(F("Free heap"),     String(ESP.getFreeHeap()) + F(" bytes"));
  {
    uint32_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    bool ready = (largest >= TLS_MIN_CONTIG_BLOCK);
    String v = String(F("<span class='pill ")) + (ready ? F("ok'>TLS OK") : F("warn'>TLS LOW"))
             + F("</span> ") + String(largest) + F(" bytes contiguous");
    row(F("Largest free block"), v);
  }
  row(F("Real CALL alerts delivered (lifetime)"), String((unsigned long)realCallsDelivered));
  row(F("Ring mode"), C.ringMode == RD_MODE_PATTERN
      ? String(F("pattern &mdash; pages on the 2nd ring"))
      : String(F("single &mdash; pages once a ring lasts ")) + C.ringMinMs + F(" ms"));
  row(F("Ignored line activity (not a ring)"),
      String((unsigned long)ignoredActivity) + (ringDet.armed ? F("") : F(" &mdash; detector arming (line must be idle 3 s)")));
  row(F("Boot count"),    String(bootCount));
  row(F("Last reset"),    String(gResetReason));
  {
    uint32_t since = now - lastHeartbeatMs;
    const uint32_t period = hubHeartbeatCovers() ? HUB_NTFY_HB_COVERED_MS : HEARTBEAT_MS;
    uint32_t until = (since >= period) ? 0 : (period - since);
    row(F("Heartbeat"),   String(F("last ")) + fmtDuration(since) +
                          F(" ago, next in ") + fmtDuration(until));
  }
  row(F("sizeup hub"), hubWebSummary());
  row(F("Firmware build"), String(FW_BUILD_MARK));
  server.sendContent(F("</table></div>"));

  // recent ring log (persistent, newest first) -- streamed one entry at a time
  server.sendContent(F("<div class='card'><b>Recent rings</b> "
         "<span class='sub'>(persists across reboots)</span><ul>"));
  {
    char line[80];
    for (int i = ringLogCount - 1; i >= 0; i--) {
      uint8_t phys = ringLogPhys((uint8_t)i);
      formatEvent(ringLog[phys], line, sizeof(line));
      String pre = ringLogSim[phys] ? F("<b>[SIM]</b> ") : F("");
      server.sendContent(String(F("<li>")) + pre + line + F("</li>"));
    }
    if (ringLogCount == 0) server.sendContent(F("<li>(no rings recorded)</li>"));
  }
  server.sendContent(F("</ul></div>"));

  // admin actions (auth-gated POST)
  server.sendContent(F("<div class='card'><b>Actions</b> "
         "<span class='sub'>(require login)</span><br><br>"
         "<form method='POST' action='/send-test' style='display:inline'>"
         "<input name='msg' maxlength='400' placeholder='optional text (STATUS only)'> "
         "<button>Send test alert</button></form> &nbsp; "
         "<form method='POST' action='/simulate-ring' style='display:inline' "
         "onsubmit=\"var p=prompt('Page the REAL crew (CALL topic, MAX priority, "
         "[TEST]-labeled)? Type the web admin password to confirm:');if(!p)return false;"
         "this.action='/simulate-ring?topic=call&confirm='+encodeURIComponent(p);return true;\">"
         "<button>Test crew alert (pages CALL)</button></form> &nbsp; "
         "<form method='POST' action='/simulate-ring' style='display:inline' "
         "onsubmit=\"return confirm('Quiet plumbing test -> STATUS only, crew NOT paged?')\">"
         "<button>Quiet test (STATUS)</button></form> &nbsp; "
         "<form method='POST' action='/check-ota' style='display:inline' "
         "onsubmit=\"return confirm('Check GitHub for a firmware update now? If a newer "
         "signed version exists, the device will download + flash it.')\">"
         "<button>Check for update</button></form> &nbsp; "
         "<form method='POST' action='/reboot' style='display:inline' "
         "onsubmit=\"return confirm('Reboot the alerter?')\">"
         "<button>Reboot</button></form>"
         "<div class='sub' style='margin-top:8px'>Simulate ring drives the REAL "
         "record&rarr;latch&rarr;CALL&rarr;ntfy&rarr;web path, tagged [SIM]; it never pages "
         "the crew and never increments \"Real CALL alerts delivered\".</div></div>"));

  server.sendContent(F("<div class='sub'>Auto-refreshes every 10 s &bull; read-only data is "
         "unauthenticated on the LAN.</div></div></body></html>"));
  server.sendContent("");          // terminate the chunked response
  esp_task_wdt_reset();
}

// GET /status.json -- machine-readable; same data, no secrets.
static void handleStatusJson() {
  const bool wifiUp = (WiFi.status() == WL_CONNECTED);
  int rssi = wifiUp ? WiFi.RSSI() : 0;
  uint32_t now = millis();

  // Streamed in small chunks (same heap-fragmentation rationale as handleRoot).
  server.sendHeader("Cache-Control", "no-store");
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "application/json", "");

  server.sendContent(F("{\"device\":\"tapout\""));
  server.sendContent(String(F(",\"fw_version\":\""))   + FW_VERSION + "\"");
  server.sendContent(String(F(",\"fw_build\":\""))     + FW_BUILD_MARK + "\"");
  server.sendContent(String(F(",\"time_synced\":"))    + (timeSynced() ? "true" : "false"));
  server.sendContent(String(F(",\"epoch\":"))          + String((long)(timeSynced() ? time(nullptr) : 0)));
  server.sendContent(String(F(",\"uptime_ms\":"))      + String(now));
  server.sendContent(String(F(",\"boot_count\":"))     + String(bootCount));
  server.sendContent(String(F(",\"wifi_connected\":")) + (wifiUp ? "true" : "false"));
  server.sendContent(String(F(",\"ssid\":\""))         + (wifiUp ? WiFi.SSID() : String("")) + "\"");
  server.sendContent(String(F(",\"ip\":\""))           + (wifiUp ? WiFi.localIP().toString() : String("")) + "\"");
  server.sendContent(String(F(",\"rssi_dbm\":"))       + String(rssi));
  server.sendContent(String(F(",\"rssi_quality\":\"")) + String(wifiUp ? rssiQuality(rssi) : "n/a") + "\"");
  server.sendContent(String(F(",\"free_heap\":"))      + String(ESP.getFreeHeap()));
  server.sendContent(String(F(",\"reset_reason\":\"")) + String(gResetReason) + "\"");
  server.sendContent(String(F(",\"ring_count\":"))     + String(ringCount));
  server.sendContent(String(F(",\"last_ring_epoch\":")) + String((unsigned long)lastRingEpoch));
  server.sendContent(String(F(",\"last_ring_ms_ago\":")) + String(ringCount ? (now - lastRingUptimeMs) : 0));
  server.sendContent(String(F(",\"call_pending\":"))   + (callPending ? "true" : "false"));
  server.sendContent(String(F(",\"ringing_now\":"))    + (digitalRead(RING_PIN) == LOW ? "true" : "false"));
  server.sendContent(String(F(",\"heartbeat_ms_ago\":")) + String(now - lastHeartbeatMs));
  server.sendContent(String(F(",\"heartbeat_seq\":")) + String((unsigned long)heartbeatSeq));
  server.sendContent(String(F(",\"heartbeat_topic\":\"")) + (hbDedicated() ? "dedicated" : "status") + "\"");
  server.sendContent(String(F(",\"heartbeat_period_s\":")) + String((unsigned long)((hubHeartbeatCovers() ? HUB_NTFY_HB_COVERED_MS : HEARTBEAT_MS) / 1000)));
  server.sendContent(String(F(",\"real_calls_delivered\":")) + String((unsigned long)realCallsDelivered));

  // TLS-readiness telemetry: the largest CONTIGUOUS free block is the predictive
  // metric for the mbedTLS handshake every CALL/ntfy POST needs. Watch it trend.
  uint32_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
  bool frag = (largest < TLS_MIN_CONTIG_BLOCK);
  // SUSTAINED stuck (not instantaneous) -- a normal brief ring must NOT mark the device unhealthy.
  bool detectorStuck = (lineLowSinceMs != 0 && (millis() - lineLowSinceMs) >= LINE_STUCK_MS);
  server.sendContent(String(F(",\"largest_free_block\":")) + String((unsigned long)largest));
  server.sendContent(String(F(",\"min_free_heap\":")) + String((unsigned long)esp_get_minimum_free_heap_size()));
  server.sendContent(String(F(",\"tls_ready\":")) + (frag ? "false" : "true"));
  // INTERNAL RAM only (what TLS can use; the figures above include PSRAM).
  server.sendContent(String(F(",\"heap_internal\":"))
                     + String((unsigned long)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
  server.sendContent(String(F(",\"heap_internal_block\":"))
                     + String((unsigned long)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));

  // Single machine-checkable verdict + fault list. An external monitor can alarm
  // on healthy==false OR on this page going unreachable.
  bool healthy = wifiUp && timeSynced() && !frag && !lowHeapWarned && !detectorStuck && ringDet.armed
              && !ntfyRefusedSinceMs;
  server.sendContent(String(F(",\"healthy\":")) + (healthy ? "true" : "false"));
  server.sendContent(F(",\"faults\":["));
  {
    bool firstFault = true;
    auto fault = [&](const char* f) {
      if (!firstFault) server.sendContent(F(","));
      server.sendContent(String(F("\"")) + f + "\"");
      firstFault = false;
    };
    if (!wifiUp)        fault("wifi_down");
    if (!timeSynced())  fault("ntp_unsynced");
    if (frag)           fault("frag");
    if (lowHeapWarned)  fault("low_heap");
    if (detectorStuck)  fault("detector_stuck");
    if (g_onProbation)  fault("ota_probation");
    if (!ringDet.armed) fault("detector_unarmed");
    if (ntfyRefusedSinceMs) fault(ntfyAuthFailed ? "ntfy_auth_rejected_403" : "ntfy_refusing_429");
  }
  server.sendContent(F("]"));

  // Dead-man's-switch state (no secret URL ever exposed).
  server.sendContent(String(F(",\"deadman_ok\":")) + (deadmanOk ? "true" : "false"));
  server.sendContent(String(F(",\"last_deadman_epoch\":")) + String((unsigned long)lastDeadmanOkEpoch));

  // ---- Provisioning + pull-OTA telemetry (no secrets) ----
  server.sendContent(String(F(",\"provisioned\":")) + (isProvisioned() ? "true" : "false"));
  server.sendContent(String(F(",\"ota_enabled\":")) + (C.otaEnabled ? "true" : "false"));
  server.sendContent(String(F(",\"on_probation\":")) + (g_onProbation ? "true" : "false"));
  server.sendContent(String(F(",\"ota_pending_version\":\"")) + otaPendingVer + "\"");
  server.sendContent(String(F(",\"ota_failed_version\":\"")) + C.otaFailedVer + "\"");  // version that flunked probation (skipped)
  server.sendContent(String(F(",\"last_ota_check_ms_ago\":")) + String(lastOtaCheckMs ? (now - lastOtaCheckMs) : 0));
  server.sendContent(String(F(",\"ota_last_result\":\"")) + otaLastResult + "\"");
  server.sendContent(String(F(",\"ota_last_result_ms_ago\":")) + String(otaLastResultMs ? (now - otaLastResultMs) : 0));
  server.sendContent(String(F(",\"rollback_possible\":")) + (esp_ota_check_rollback_is_possible() ? "true" : "false"));
  {
    const esp_partition_t* run = esp_ota_get_running_partition();
    server.sendContent(String(F(",\"running_partition\":\"")) + (run ? run->label : "") + "\"");
    esp_app_desc_t desc;
    if (run && esp_ota_get_partition_description(run, &desc) == ESP_OK)
      server.sendContent(String(F(",\"running_image_version\":\"")) + desc.version + "\"");
    else
      server.sendContent(F(",\"running_image_version\":\"\""));
  }

  // Ring-pattern detector: armed yet? how much non-ring activity was ignored?
  {
    uint32_t ign, gl, lastIgn, lastLen; BurstRec bl[BURSTLOG_N]; uint8_t bc, bh;
    portENTER_CRITICAL(&ringMux);
    ign = ignoredActivity; gl = glitchCount; lastIgn = lastIgnoredMs; lastLen = lastIgnoredLenMs;
    memcpy(bl, burstLog, sizeof(bl)); bc = burstLogCount; bh = burstLogHead;
    portEXIT_CRITICAL(&ringMux);
    const uint32_t now = millis();      // AFTER the copy, so "ago" can't underflow
    server.sendContent(String(F(",\"ring_armed\":")) + (ringDet.armed ? "true" : "false"));
    server.sendContent(String(F(",\"ring_sampler\":\"")) + (ringTimerOk ? "timer" : "loop") + "\"");
    server.sendContent(String(F(",\"ring_mode\":\"")) + (C.ringMode == RD_MODE_PATTERN ? "pattern" : "single") + "\"");
    server.sendContent(String(F(",\"ring_min_ms\":")) + String((unsigned long)C.ringMinMs));
    server.sendContent(String(F(",\"ignored_line_activity\":")) + String((unsigned long)ign));
    server.sendContent(String(F(",\"line_glitches\":")) + String((unsigned long)gl));
    server.sendContent(String(F(",\"last_ignored_ms_ago\":")) + String(lastIgn ? (now - lastIgn) : 0));
    server.sendContent(String(F(",\"last_ignored_longest_ms\":")) + String((unsigned long)lastLen));
    // Newest first: how long ago each burst (>= 30 ms) started and how long it
    // lasted -- gaps follow from consecutive ago_ms. For checking real-call and
    // real-replug timing in the field.
    server.sendContent(F(",\"recent_bursts\":["));
    for (uint8_t i = 0; i < bc; i++) {
      const BurstRec& b = bl[(bh + BURSTLOG_N - 1 - i) % BURSTLOG_N];
      if (i) server.sendContent(F(","));
      server.sendContent(String(F("{\"ago_ms\":")) + String((unsigned long)(now - b.startMs))
                         + F(",\"len_ms\":") + String((unsigned long)b.lenMs) + F("}"));
    }
    server.sendContent(F("]"));
  }

  // ---- Black box / self-heal ----
  server.sendContent(String(F(",\"restart_why\":\"")) + rebootWhy + "\"");
  server.sendContent(String(F(",\"restart_reported\":")) + (restartReported ? "true" : "false"));
  server.sendContent(String(F(",\"wifi_drops\":")) + String((unsigned)wifiDrops));
  server.sendContent(String(F(",\"last_disconnect_reason\":")) + String((unsigned)lastDiscReason));
  server.sendContent(String(F(",\"net_ok_ms_ago\":")) + String(netEverOk ? (millis() - lastNetOkMs) : 0));
  server.sendContent(String(F(",\"net_fail_probes\":")) + String((unsigned)netFailProbes));
  server.sendContent(String(F(",\"heal_streak\":")) + String((unsigned long)healStreak));
  server.sendContent(String(F(",\"crash_dump_pending\":")) + (crashPending ? "true" : "false"));
  server.sendContent(String(F(",\"last_ntfy_code\":")) + String(lastNtfyCode));
  server.sendContent(String(F(",\"ntfy_refused_for_ms\":")) + String(ntfyRefusedSinceMs ? (now - ntfyRefusedSinceMs) : 0));
  server.sendContent(String(F(",\"ntfy_refused_count\":")) + String((unsigned)ntfyRefusedCount));
  server.sendContent(String(F(",\"ntfy_token_set\":")) + (C.ntfyToken.length() ? "true" : "false"));

  hubStatusJson();

  // ring_log streamed per-event (no large String). MUST be the last field.
  server.sendContent(F(",\"ring_log\":{\"count\":"));
  server.sendContent(String(ringLogCount));
  server.sendContent(F(",\"events\":["));
  {
    char line[80];
    for (int i = ringLogCount - 1; i >= 0; i--) {
      uint8_t phys = ringLogPhys((uint8_t)i);
      const RingEvent &e = ringLog[phys];
      formatEvent(e, line, sizeof(line));
      if (i != ringLogCount - 1) server.sendContent(F(","));
      server.sendContent(String(F("{\"epoch\":")) + e.epoch);
      server.sendContent(String(F(",\"uptime_ms\":")) + e.uptimeMs);
      server.sendContent(String(F(",\"sim\":")) + (ringLogSim[phys] ? "true" : "false"));
      server.sendContent(String(F(",\"text\":\"")) + (ringLogSim[phys] ? "[SIM] " : "") + line + F("\"}"));
    }
  }
  server.sendContent(F("]}"));

  server.sendContent(F("}"));
  server.sendContent("");          // terminate the chunked response
  esp_task_wdt_reset();
}

// POST /send-test (auth). Sends to STATUS topic so it never pages the crew.
// Optional msg=<text> (form or query) replaces the fixed body: STATUS topic only,
// never the crew (sendNtfy refuses CALL anyway). It goes in the POST body, never a
// header; the title stays fixed. Control chars except newline are dropped, and it
// is capped at TEST_MSG_MAX bytes.
static const size_t TEST_MSG_MAX = 400;
static void handleSendTest() {
  if (!requireAuth()) return;
  String body = "Manual test alert from the status page.";
  if (server.hasArg("msg")) {
    const String& in = server.arg("msg");
    String clean;
    clean.reserve(in.length() < TEST_MSG_MAX ? in.length() : TEST_MSG_MAX);
    for (size_t i = 0; i < in.length() && clean.length() < TEST_MSG_MAX; i++) {
      unsigned char c = (unsigned char)in[i];
      if (c == '\n' || c >= 0x20) clean += (char)c;   // keeps UTF-8 bytes (>= 0x80)
    }
    // The cap may split a multi-byte character; ntfy treats a non-UTF-8 body as a
    // file attachment, so drop any incomplete sequence left at the end.
    int n = clean.length(), lead = n - 1;
    while (lead >= 0 && ((unsigned char)clean[lead] & 0xC0) == 0x80) lead--;
    if (lead >= 0) {
      unsigned char b = (unsigned char)clean[lead];
      int need = b >= 0xF0 ? 4 : b >= 0xE0 ? 3 : b >= 0xC0 ? 2 : 1;
      if (n - lead < need) clean.remove(lead);
    }
    clean.trim();
    if (clean.length()) body = clean;
  }
  bool ok = sendNtfy(C.ntfyStatus.c_str(), "Tapout TEST", body.c_str(),
                     "default", "test_tube");
  esp_task_wdt_reset();
  server.send(ok ? 200 : 502, "text/plain",
              ok ? "Test alert sent to STATUS topic.\n"
                 : "Send FAILED (check WiFi / outbound 443).\n");
}

// POST /reboot (auth, DEFERRED so the handler never blocks the watchdog).
static void handleReboot() {
  if (!requireAuth()) return;
  strncpy(pendingRebootWhy, "web /reboot button", sizeof(pendingRebootWhy) - 1);
  pendingRebootMs = millis() + 600;       // reboot shortly after replying
  server.send(200, "text/plain", "Rebooting in ~1s...\n");
}

// POST /simulate-ring (auth). Injects a SIMULATED ring through the EXACT real
// pipeline (recordRing -> NVS log w/ real NTP timestamp -> latch -> fireCallAlert
// -> ntfy -> web) so the never-once-fired chain can be proven remotely today.
// Default route = STATUS topic, tagged [SIM]; it does NOT page the crew, does
// NOT touch real dedup state, and does NOT increment real_calls_delivered.
//
// Optional deliberate commissioning page to the CALL topic (proves the crew
// subscription actually receives) is double-gated: ?topic=call AND a
// ?confirm=<WEB_ADMIN_PASS> token, on top of Basic Auth. It still records as a
// SIMULATION (dedup-safe, real_calls_delivered stays 0); only the destination
// + title change. Use rarely, from a trusted same-VLAN host.
static void handleSimulateRing() {
  if (!requireAuth()) return;                 // fail-closed on default password
  // NEVER let a TEST clobber a REAL call that is still being delivered. There is a
  // single call latch; a genuine ring sits callPending=true / callSimulated=false
  // and retries while WiFi is UP but ntfy/DNS is failing. Injecting a sim here would
  // flip callSimulated=true, reset callAttempts, and re-route the (real) dispatch to
  // the STATUS topic tagged [SIM] -- the crew is never paged and real_calls_delivered
  // never increments, violating "never lose a call". Refuse during that window. (The
  // reverse -- a real ring overwriting a pending sim -- stays allowed and correct.)
  if (callPending && !callSimulated) {
    server.send(409, "text/plain",
                "A real CALL alert is currently in flight; refusing to inject a "
                "simulation now. Retry once it has cleared.\n");
    return;
  }
  esp_task_wdt_reset();
  // SAFE DEFAULT: a bare authenticated POST goes to the STATUS topic and does NOT
  // page the crew. Crew-paging is the DOUBLE-GATED opt-in documented above:
  // ?topic=call AND a ?confirm=<web_pass> token, ON TOP of Basic Auth -- enforced
  // HERE on the server, not merely by the browser confirm() in the dashboard form
  // (a curl/script with valid creds previously paged the crew with no args).
  bool wantCall = server.hasArg("topic") && server.arg("topic") == "call";
  if (wantCall && !(server.hasArg("confirm") && server.arg("confirm") == C.webPass)) {
    server.send(403, "text/plain",
                "Crew CALL test refused: ?topic=call requires a ?confirm=<web_admin_"
                "password> token. Crew NOT paged. (Omit topic/confirm for a STATUS-only "
                "plumbing test.)\n");
    return;
  }
  callSimToCall = wantCall;                      // read inside fireCallAlert(true)
  triggerRingPipeline(/*simulated=*/true);      // ALWAYS simulated -> dedup-safe
  esp_task_wdt_reset();
  server.send(200, "text/plain",
    !wantCall
      ? "Quiet test injected -> STATUS topic ([SIM] tagged, crew NOT paged). "
        "Watch ring_count++ and the [SIM] entry; real_calls_delivered stays 0.\n"
      : "TEST ring injected -> CALL topic at MAX priority ([TEST]-labeled -- crew "
        "IS paged, this IS the real alert path). ring_count++ and a [SIM] entry "
        "appear; real_calls_delivered stays 0 (still a test).\n");
}

static void handleNotFound() {
  server.send(404, "text/plain", "Not found\n");
}

// ==================== PROVISIONING (NVS "fhacfg") ======================
// Secrets are NEVER compiled into the published image; they are written to NVS
// either by the SoftAP setup portal (fresh units) or POST /provision (deployed
// units). Both funnel through provisionFromArgs(): only fields that are PRESENT
// in the request are written, so a single-field patch works and unspecified
// fields keep their prior NVS value. Password fields are WRITE-ONLY -- they are
// never echoed back on any page or in JSON.
static void saveField(const char* k, const String& v) {
  // Write when a non-empty value is supplied, or when overwriting an existing
  // key (lets an operator deliberately blank a field, e.g. clear the deadman URL).
  if (v.length() || cfg.isKey(k)) cfg.putString(k, v);
}

static void provisionFromArgs() {
  cfg.begin("fhacfg", /*readOnly=*/false);          // RW
  if (server.hasArg("wifi_ssid"))    saveField("wifi_ssid",    server.arg("wifi_ssid"));
  if (server.hasArg("wifi_pass"))    saveField("wifi_pass",    server.arg("wifi_pass"));
  if (server.hasArg("ntfy_call"))    saveField("ntfy_call",    server.arg("ntfy_call"));
  if (server.hasArg("ntfy_status"))  saveField("ntfy_status",  server.arg("ntfy_status"));
  if (server.hasArg("ntfy_token")) { // applied live; the ntfy account that owns the reserved topics
    saveField("ntfy_token", server.arg("ntfy_token"));
    C.ntfyToken = server.arg("ntfy_token");
    ntfyRefusedSinceMs = 0;            // a new token may end a 403/429 mute: let the next send try now
  }
  if (server.hasArg("ntfy_hb")) {    // applied live: heartbeat moves topics without a reboot
    saveField("ntfy_hb", server.arg("ntfy_hb"));
    C.ntfyHb = server.arg("ntfy_hb");
    lastHeartbeatMs = 0;            // beat on the new topic right away
  }
  if (server.hasArg("ota_pass"))     saveField("ota_pass",     server.arg("ota_pass"));
  if (server.hasArg("web_user"))     saveField("web_user",     server.arg("web_user"));
  if (server.hasArg("web_pass"))     saveField("web_pass",     server.arg("web_pass"));
  if (server.hasArg("tz"))           saveField("tz",           server.arg("tz"));
  if (server.hasArg("ntp1"))         saveField("ntp1",         server.arg("ntp1"));
  if (server.hasArg("ntp2"))         saveField("ntp2",         server.arg("ntp2"));
  if (server.hasArg("ntp3"))         saveField("ntp3",         server.arg("ntp3"));
  if (server.hasArg("deadman")) {    // applied live: no reboot needed to start/stop check-ins
    saveField("deadman", server.arg("deadman"));
    C.deadman = server.arg("deadman");
  }
  if (server.hasArg("ota_manifest")) saveField("ota_manifest", server.arg("ota_manifest"));
  if (server.hasArg("ota_enabled"))  cfg.putBool("ota_enabled",  server.arg("ota_enabled") == "1");
  // Clamp to a sane floor/ceiling: toInt() yields 0 for blank/non-numeric input,
  // which would make the loop scheduler run otaCheckManifest() every pass.
  if (server.hasArg("ota_interval")) cfg.putUInt("ota_interval", clampOtaInterval((uint32_t)server.arg("ota_interval").toInt()));
  if (server.hasArg("ring_mode")) {           // "single" (default) | "pattern"
    C.ringMode = server.arg("ring_mode") == "pattern" ? RD_MODE_PATTERN : RD_MODE_SINGLE;
    cfg.putUChar("ring_mode", C.ringMode);
  }
  if (server.hasArg("ring_min_ms")) {
    C.ringMinMs = clampRingMinMs((uint32_t)server.arg("ring_min_ms").toInt());
    cfg.putUInt("ring_min_ms", C.ringMinMs);
  }
  const bool hubChanged = hubProvisionFields();      // write-only, like ntfy_token
  cfg.putBool("provisioned", true);
  cfg.end();
  esp_task_wdt_reset();                              // NVS commit can take a few ms
  applyRingConfig();                                 // ring mode takes effect immediately
  if (hubChanged) hubApplyConfig();                  // hub on/off takes effect immediately
}

// GET / in SETUP MODE -- the SoftAP provisioning form. Password fields render
// EMPTY (write-only). No secrets are ever pre-filled.
static void handleSetupForm() {
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "text/html", "");
  server.sendContent(F(
    "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>Tapout Setup</title><style>"
    "body{font-family:system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}"
    ".wrap{max-width:520px;margin:0 auto;padding:16px}"
    "h1{font-size:1.2rem}label{display:block;margin:10px 0 3px;color:#9aa3af;font-size:.85rem}"
    "input{width:100%;box-sizing:border-box;padding:8px;border-radius:8px;border:1px solid #333;"
    "background:#1a1d24;color:#e6e6e6}button{margin-top:16px;padding:10px 16px;border-radius:8px;"
    "border:0;background:#2563eb;color:#fff;font-weight:600}.sub{color:#9aa3af;font-size:.8rem}"
    "</style></head><body><div class='wrap'><h1>Tapout setup</h1>"
    "<p class='sub'>This device is UNPROVISIONED. Enter your settings; they are stored in "
    "on-device NVS, never in the firmware image. Passwords are write-only.</p>"
    "<form method='POST' action='/save'>"
    "<label>WiFi SSID</label><input name='wifi_ssid' required>"
    "<label>WiFi password</label><input name='wifi_pass' type='password'>"
    "<label>ntfy CALL url (crew is paged)</label><input name='ntfy_call' placeholder='https://ntfy.sh/...'>"
    "<label>ntfy STATUS url (monitoring)</label><input name='ntfy_status' placeholder='https://ntfy.sh/...'>"
    "<label>ntfy HEARTBEAT url (optional; 1-min beats, mute it in the app)</label><input name='ntfy_hb' placeholder='https://ntfy.sh/...'>"
    "<label>ntfy access token (needed for reserved topics / paid quota)</label><input name='ntfy_token' type='password' placeholder='tk_...'>"
    "<label>Web admin user</label><input name='web_user' value='crew'>"
    "<label>Web admin password</label><input name='web_pass' type='password'>"
    "<label>OTA (ArduinoOTA) password</label><input name='ota_pass' type='password'>"
    "<label>Timezone (POSIX TZ)</label><input name='tz' value='EST5EDT,M3.2.0,M11.1.0'>"
    "<label>NTP server 1</label><input name='ntp1' value='192.168.10.1'>"
    "<label>Dead-man URL (optional)</label><input name='deadman'>"
    "<label>OTA manifest url (optional)</label><input name='ota_manifest' placeholder='https://raw.githubusercontent.com/...'>"
    "<label>Enable auto pull-OTA? (1=yes,0=no)</label><input name='ota_enabled' value='0'>"
    "<label>OTA check interval (minutes)</label><input name='ota_interval' value='360'>"
    "<label>Ring mode: single = page on the 1st ring (default), pattern = only on a 2-ring pattern</label>"
    "<input name='ring_mode' value='single'>"
    "<label>sizeup hub url (optional, https://)</label><input name='hub_url' placeholder='https://hub.example.org'>"
    "<label>sizeup hub key (optional)</label><input name='hub_key' type='password' placeholder='tp1...'>"
    "<label>Cloudflare Access client id (optional)</label><input name='hub_cf_id' type='password'>"
    "<label>Cloudflare Access client secret (optional)</label><input name='hub_cf_secret' type='password'>"
    "<button type='submit'>Save &amp; reboot</button></form>"
    "<p class='sub'>After saving, the device reboots and joins your WiFi.</p>"
    "</div></body></html>"));
  server.sendContent("");
  esp_task_wdt_reset();
}

// Per-device SoftAP WPA2 passphrase, derived from this chip's factory eFuse MAC.
// Stable across reboots, unique per unit, >= 8 chars (WPA2 minimum). Printed to
// the serial console at setup so the commissioning tech can join; it is NOT a
// secret on the level of the crew topics (provisioning is trust-on-first-use),
// but it stops anyone merely in RF range from silently hijacking config of a
// life-safety device (redirecting ntfy, locking out the owner, etc.).
static String setupApPassphrase() {
  uint64_t mac = ESP.getEfuseMac();
  char buf[16];
  snprintf(buf, sizeof(buf), "fh-%08X", (uint32_t)(mac & 0xFFFFFFFFULL));  // "fh-XXXXXXXX" (11 chars)
  return String(buf);
}

// SoftAP captive portal for fresh units. WPA2-protected AP "tapout-setup" at
// 192.168.4.1; DNS catch-all bounces every host to the form. handleRing() keeps
// running in the setup loop (life-safety path stays armed); ntfy delivery is
// simply suppressed because WiFi STA is not connected.
static void startSetupPortal() {
  inSetupMode = true;
  String pass = setupApPassphrase();
  Serial.println(F("[setup] UNPROVISIONED -> starting SoftAP 'tapout-setup' (192.168.4.1)"));
  Serial.printf("[setup] AP is WPA2-protected; passphrase for THIS unit: %s\n", pass.c_str());
  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(IPAddress(192,168,4,1), IPAddress(192,168,4,1), IPAddress(255,255,255,0));
  WiFi.softAP("tapout-setup", pass.c_str());      // WPA2-protected (per-device key)
  dns.start(53, "*", WiFi.softAPIP());               // captive catch-all (async; do NOT poll)

  server.on("/",     HTTP_GET,  handleSetupForm);
  server.on("/save", HTTP_POST, [](){
    provisionFromArgs();
    String out = hubProvisionError ? String(F("Saved, except: ")) + hubProvisionError + F(".")
                                   : String(F("Saved."));
    if (hubProvisionNote) { out += ' '; out += hubProvisionNote; out += '.'; }
    server.send(200, "text/plain", out + F(" Rebooting...\n"));
    noteReboot("setup portal: new settings saved");
    delay(300);
    ESP.restart();
  });
  server.onNotFound([](){                            // captive-portal redirect to the form
    server.sendHeader("Location", "http://192.168.4.1/", true);
    server.send(302, "text/plain", "");
  });
  server.begin();
}

// ==================== SIGNED PULL-OTA + AUTO-ROLLBACK ==================
// RAIL A (authenticity): the embedded RSA-2048 PUBLIC_KEY verifies every image's
// 512-byte RSA-PSS/SHA-256 trailer (in verifyImageSignature()) BEFORE it is ever
// made bootable. TLS stays setInsecure() (the only thing the IoT VLAN allows); the
// signature -- not the transport -- is the trust anchor. A MITM on 443 cannot
// push firmware without the private key (which lives only in the GH Actions
// secret OTA_SIGNING_KEY, never in the repo).
//
// RAIL B (availability): a freshly-flashed image boots PENDING_VERIFY and must
// prove it can reach WiFi + ntfy within ~60 s (otaServiceProbation) or the
// device AUTO-ROLLS BACK to the previous good slot. A crash/hang before that
// runs is caught by the bootloader/task WDT, which also reverts while still
// PENDING_VERIFY. The running slot is never invalidated, so a re-rollback is
// always possible.

// Signed images carry a fixed 512-byte trailer (RSA-2048 signature, zero-padded
// to 512) appended after the firmware -- matches the esp32 core's bin_signing.py.
static const size_t SIG_TRAILER_SIZE = 512;

// RAIL A signature check, done in-sketch with mbedtls instead of the core's
// -DUPDATE_SIGN path. That path is unusable on the Nano ESP32 (nano_nora): the
// variant's USB-DFU shim (dfu_callbacks.cpp) #includes Updater.cpp inside an
// anonymous namespace, so with UPDATE_SIGN defined globally it would need
// SHA2Builder's methods defined in that namespace and fails to link. Verifying
// here keeps the published .bin secret-free and the scheme byte-identical:
//   SHA-256(firmware bytes)  +  RSA-PSS(MGF1-SHA256, salt = keylen-hashlen-2).
// Fail-closed: any parse/verify error returns false and the image is rejected.
static bool verifyImageSignature(const uint8_t hash32[32], const uint8_t* sig, size_t sigLen) {
  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  // PUBLIC_KEY is a NUL-terminated PEM; PUBLIC_KEY_LEN includes the terminator.
  if (mbedtls_pk_parse_public_key(&pk, (const uint8_t*)PUBLIC_KEY, PUBLIC_KEY_LEN) != 0) { mbedtls_pk_free(&pk); return false; }
  if (mbedtls_pk_get_type(&pk) != MBEDTLS_PK_RSA)                                        { mbedtls_pk_free(&pk); return false; }
  size_t key_len = (mbedtls_pk_get_bitlen(&pk) + 7) / 8;   // 256 bytes for RSA-2048
  if (key_len == 0 || key_len > sigLen)                                                  { mbedtls_pk_free(&pk); return false; }
  int salt = (int)key_len - 32 - 2;                        // PSS.MAX_LENGTH salt
  if (salt < 0)                                                                          { mbedtls_pk_free(&pk); return false; }
  mbedtls_pk_rsassa_pss_options opt;
  opt.mgf1_hash_id      = MBEDTLS_MD_SHA256;
  opt.expected_salt_len = salt;
  int ret = mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, &opt, &pk,
                                  MBEDTLS_MD_SHA256, hash32, 32, sig, key_len);
  mbedtls_pk_free(&pk);
  return ret == 0;
}

// "a.b.c" -> sortable integer; 0 on parse failure (treated as "older").
static uint32_t semver(const String& v) {
  int a = 0, b = 0, c = 0;
  if (sscanf(v.c_str(), "%d.%d.%d", &a, &b, &c) != 3) return 0;
  return (uint32_t)a * 1000000UL + (uint32_t)b * 1000UL + (uint32_t)c;
}

// Minimal JSON field extractors for the small fixed manifest (no allocator churn).
static String manifestStr(const String& body, const char* key) {
  String pat = String("\"") + key + "\"";
  int k = body.indexOf(pat); if (k < 0) return String();
  int colon = body.indexOf(':', k + pat.length()); if (colon < 0) return String();
  int q1 = body.indexOf('"', colon + 1); if (q1 < 0) return String();
  int q2 = body.indexOf('"', q1 + 1);    if (q2 < 0) return String();
  return body.substring(q1 + 1, q2);
}
static uint32_t manifestNum(const String& body, const char* key) {
  String pat = String("\"") + key + "\"";
  int k = body.indexOf(pat); if (k < 0) return 0;
  int colon = body.indexOf(':', k + pat.length()); if (colon < 0) return 0;
  int i = colon + 1;
  while (i < (int)body.length() && (body[i] == ' ' || body[i] == '\t')) i++;
  uint32_t n = 0; bool any = false;
  while (i < (int)body.length() && body[i] >= '0' && body[i] <= '9') { n = n*10 + (body[i]-'0'); i++; any = true; }
  return any ? n : 0;
}

// RAIL A precondition + provisioning gate: pull-OTA only runs when enabled, the
// device is provisioned, a manifest URL is set, AND a REAL signing key is
// embedded (the shipped placeholder public_key.h keeps OTA disabled).
static bool otaEnabledAndSafe() {
  return C.otaEnabled
      && isProvisioned()
      && !C.otaManifest.isEmpty()
      && !looksLikePlaceholder((const char*)PUBLIC_KEY)   // dummy key => OTA stays off
      && PUBLIC_KEY_LEN > 64;
}

// NEVER update during a call / unhealthy state. Also requires that the RUNNING
// image is itself a committed-VALID rollback anchor: it is the slot we fall back
// TO after the new image is flashed, so requiring a *pre-existing second* valid
// slot (esp_ota_check_rollback_is_possible) is backwards -- on a freshly
// serial-flashed unit the other slot is empty and the first pull-OTA would be
// permanently blocked. setup() commits the running image VALID at boot, so this
// passes from the first boot onward while still refusing to update from an
// UNDEFINED/PENDING image that could not serve as a fallback.
static bool otaSafeToStart() {
  if (otaState != PULL_OTA_IDLE) return false;                         // already staged, waiting to reboot
  if (otaSwitchDue) return false;                                      // the other slot is the way back
  if (callPending) return false;                                       // a call is latched/in-flight
  if (digitalRead(RING_PIN) == LOW) return false;                      // line active right now
  { uint32_t act = lastRingActiveMs;   // read BEFORE millis(): the 5 ms sampler may update it concurrently
    if (millis() - act < RING_REARM_IDLE_MS) return false; }           // just rang
  if (WiFi.status() != WL_CONNECTED) return false;
  if (heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) < TLS_MIN_CONTIG_BLOCK) return false;
  const esp_partition_t* run = esp_ota_get_running_partition();
  esp_ota_img_states_t st;
  if (!run || esp_ota_get_state_partition(run, &st) != ESP_OK) return false;
  if (st != ESP_OTA_IMG_VALID) return false;       // running image must be a committed fallback
  return true;
}

// Stream the signed image, verify the signature (RAIL A), stage it, and reboot.
// Feeds the WDT and pumps handleRing() every chunk so the life-safety path is
// never starved during a multi-MB flash over slow TLS.
static bool otaDownloadAndFlash(const String& url, size_t totalSize /* firmware + 512B sig */) {
  if (!otaSafeToStart()) return false;
  Serial.printf("[ota] downloading %u B from %s\n", (unsigned)totalSize, url.c_str());
  otaState = PULL_OTA_DOWNLOADING;
  statusOta();                                       // magenta while flashing

  WiFiClientSecure net; net.setInsecure();           // signature is the trust anchor
  net.setHandshakeTimeout(TLS_HANDSHAKE_TIMEOUT_S);  // cap TLS handshake (< WDT)
  HTTPClient http;
  http.setConnectTimeout(8000);
  http.setTimeout(15000);
  http.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);   // raw->CDN + release-asset 302s
  if (!http.begin(net, url)) { otaState = PULL_OTA_IDLE; return false; }
  int code = http.GET();
  if (code != HTTP_CODE_OK) { Serial.printf("[ota] GET failed HTTP %d\n", code); http.end(); otaState = PULL_OTA_IDLE; return false; }
  if ((size_t)http.getSize() != totalSize) {
    Serial.printf("[ota] size mismatch: server %d vs manifest %u\n", http.getSize(), (unsigned)totalSize);
    http.end(); otaState = PULL_OTA_IDLE; return false;
  }

  // RAIL A layout: the image is firmware bytes followed by a fixed 512-byte
  // signature trailer. We hash ONLY the firmware bytes, stage ONLY the firmware
  // to flash, capture the trailer, then verify it BEFORE the slot is committed.
  if (totalSize <= SIG_TRAILER_SIZE) { Serial.println(F("[ota] image too small for sig trailer")); http.end(); otaState = PULL_OTA_IDLE; return false; }
  const size_t firmwareSize = totalSize - SIG_TRAILER_SIZE;

  if (!Update.begin(firmwareSize)) { Serial.printf("[ota] Update.begin failed: %s\n", Update.errorString()); http.end(); otaState = PULL_OTA_IDLE; return false; }

  mbedtls_sha256_context sha; mbedtls_sha256_init(&sha);
  if (mbedtls_sha256_starts(&sha, 0 /* 0 => SHA-256 */) != 0) { mbedtls_sha256_free(&sha); Update.abort(); http.end(); otaState = PULL_OTA_IDLE; return false; }
  uint8_t sigBuf[SIG_TRAILER_SIZE];
  size_t  sigGot = 0;

  WiFiClient* s = http.getStreamPtr();
  uint8_t buf[1024];
  size_t written = 0;
  uint32_t lastData = millis();
  while (http.connected() && written < totalSize) {
    size_t avail = s->available();
    if (avail) {
      int n = s->readBytes(buf, min(avail, sizeof(buf)));
      if (n <= 0) {
        Serial.println(F("[ota] read error -- aborting"));
        mbedtls_sha256_free(&sha); Update.abort(); http.end(); otaState = PULL_OTA_IDLE; return false;
      }
      size_t off = written, endo = written + (size_t)n;
      // firmware portion -> hash it AND stage it to flash
      if (off < firmwareSize) {
        size_t fwLen = (endo < firmwareSize ? endo : firmwareSize) - off;
        if (mbedtls_sha256_update(&sha, buf, fwLen) != 0 || Update.write(buf, fwLen) != fwLen) {
          Serial.println(F("[ota] write error -- aborting"));
          mbedtls_sha256_free(&sha); Update.abort(); http.end(); otaState = PULL_OTA_IDLE; return false;
        }
      }
      // signature-trailer portion -> capture only, NEVER written to flash
      if (endo > firmwareSize) {
        size_t sigStart = (off > firmwareSize ? off : firmwareSize);
        size_t bufOff   = sigStart - off;
        size_t segLen   = endo - sigStart;
        size_t dst      = sigStart - firmwareSize;
        if (dst + segLen <= SIG_TRAILER_SIZE) { memcpy(sigBuf + dst, buf + bufOff, segLen); sigGot += segLen; }
      }
      written += n;
      lastData = millis();
    } else if (millis() - lastData > 15000) {
      Serial.println(F("[ota] stream stalled -- aborting"));
      mbedtls_sha256_free(&sha); Update.abort(); http.end(); otaState = PULL_OTA_IDLE; return false;
    }
    esp_task_wdt_reset();        // a multi-MB TLS download can exceed the 30 s WDT
    handleRing();                // NEVER starve the life-safety path during a flash
    // A GENUINE ring just latched mid-download: abort the OTA and yield to the
    // life-safety path. The pending CALL is RAM-only; if we instead finished the
    // flash and ESP.restart()'d, an unsent/failed dispatch would be destroyed by
    // the reboot ("never lose a call" / "never update while a call is in-flight").
    // We keep the running image intact so serviceCallQueue() can deliver/retry.
    if (callPending && !callSimulated) {
      Serial.println(F("[ota] real CALL latched mid-download -- aborting OTA, yielding to alert"));
      mbedtls_sha256_free(&sha); Update.abort(); http.end(); otaState = PULL_OTA_IDLE;
      return false;
    }
    delay(1);
  }
  http.end();

  uint8_t imgHash[32];
  bool hashOk = (mbedtls_sha256_finish(&sha, imgHash) == 0);
  mbedtls_sha256_free(&sha);

  if (!hashOk || written != totalSize || sigGot != SIG_TRAILER_SIZE) {
    Serial.printf("[ota] incomplete download %u/%u (sig %u/%u) -- aborting\n",
                  (unsigned)written, (unsigned)totalSize, (unsigned)sigGot, (unsigned)SIG_TRAILER_SIZE);
    Update.abort(); otaState = PULL_OTA_IDLE; return false;
  }

  // RAIL A: reject unless the RSA-PSS/SHA-256 signature verifies. Fail-closed --
  // a bad/forged image is never made bootable; the running slot is untouched.
  if (!verifyImageSignature(imgHash, sigBuf, SIG_TRAILER_SIZE)) {
    Serial.println(F("[ota] signature verification FAILED -- rejecting image"));
    Update.abort();
    logStatus("OTA REJECTED",
             "Bad signature on pulled image -- ignored, running image untouched.",
             "high", "warning");
    otaState = PULL_OTA_IDLE;
    return false;                // bad slot NEVER made bootable
  }

  // RAIL A anti-downgrade/replay: the RSA-PSS signature only authenticates the
  // firmware BYTES, not the manifest's claimed version/url (both ride the
  // setInsecure() 443 path). A MITM can advertise version 99.0.0 but point url at
  // any genuinely-signed OLDER release; the signature would verify and we'd flash
  // a downgrade. Defend by reading the STAGED image's own embedded esp_app_desc
  // and requiring it to be strictly newer than what we run AND to match the
  // manifest's claimed version -- so the version is taken from the signed binary,
  // not the attacker-controllable manifest. Reject (no commit) on any mismatch.
  // Anti-downgrade gate. NOTE: arduino-esp32 sets esp_app_desc.version to a
  // constant build hash (e.g. "43a8f6d"), NOT our FW_VERSION semver, so the
  // staged image's descriptor cannot carry the app version. We therefore gate on
  // the MANIFEST version (otaPendingVer) being strictly newer than what we run
  // (already enforced in otaCheckManifest; re-asserted here). The image BYTES are
  // authenticated by the RSA-PSS signature, so no unsigned code can be injected;
  // the residual risk is a MITM on the setInsecure() 443 path serving an OLDER
  // genuinely-signed release under an inflated manifest version.
  // TODO(security): persist a monotonic NVS version floor to also block that.
  if (semver(otaPendingVer) <= semver(FW_VERSION)) {
    otaNote("rejected: manifest version not newer than running");
    Update.abort();
    logStatus("OTA REJECTED",
             (String("Manifest ") + otaPendingVer + " not newer than running "
              + FW_VERSION + " -- ignored.").c_str(), "high", "warning");
    otaState = PULL_OTA_IDLE;
    return false;
  }

  if (!Update.end(true)) {       // commit: mark the verified slot bootable
    Serial.printf("[ota] Update.end failed: %s\n", Update.errorString());
    otaState = PULL_OTA_IDLE;
    return false;
  }

  // Staged + verified. Record what we expect to be running after reboot, then WE
  // reboot (not a library). Next boot detects PENDING_VERIFY and starts probation.
  cfg.begin("fhacfg", false);
  cfg.putBool("ota_pending", true);
  cfg.putString("ota_pend_ver", otaPendingVer);
  cfg.putString("ota_prev_ver", FW_VERSION);          // what the new image would go back to
  cfg.end();
  otaState = PULL_OTA_PENDING_REBOOT;
  logStatusDirect("OTA staged",
           (String("v") + otaPendingVer + " downloaded + signature verified + written to the "
            "standby slot. Rebooting into a 60s health trial...").c_str(),
           "default", "arrows_counterclockwise");
  Serial.println(F("[ota] staged + verified -- rebooting into trial"));
  // Reboot via loop()'s deferred-reboot handler, which holds while a real call is
  // confirmed/in flight (a direct ESP.restart() here would wipe it).
  snprintf(pendingRebootWhy, sizeof(pendingRebootWhy), "OTA update to v%s", otaPendingVer);
  pendingRebootMs = millis() + 500;
  return true;
}

// Fetch the manifest, gate on semver + min_supported, then download+flash.
// Record an OTA poll outcome for /status.json (LAN-visible even when the egress
// IP is ntfy-throttled). Serial mirror is for local debugging.
static void otaNote(const char* msg) {
  strncpy(otaLastResult, msg, sizeof(otaLastResult) - 1);
  otaLastResult[sizeof(otaLastResult) - 1] = 0;
  otaLastResultMs = millis();
  Serial.printf("[ota] %s\n", msg);
}

static void otaCheckManifest() {
  if (!otaEnabledAndSafe() || !otaSafeToStart()) return;
  Serial.println(F("[ota] checking manifest"));
  WiFiClientSecure net; net.setInsecure();
  net.setHandshakeTimeout(TLS_HANDSHAKE_TIMEOUT_S);  // cap TLS handshake (< WDT)
  HTTPClient http;
  http.setConnectTimeout(8000);
  http.setTimeout(8000);
  http.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);
  if (!http.begin(net, C.otaManifest)) return;
  esp_task_wdt_reset();
  int code = http.GET();
  if (code != HTTP_CODE_OK) {
    char m[72]; snprintf(m, sizeof(m), "poll: manifest fetch failed HTTP %d", code);
    otaNote(m); http.end();   // LAN-visible in /status.json only -- no ntfy ping on routine poll errors
    return;
  }
  String body = http.getString();
  http.end();
  esp_task_wdt_reset();

  String ver  = manifestStr(body, "version");
  String url  = manifestStr(body, "url");
  uint32_t sz = manifestNum(body, "size");
  String minv = manifestStr(body, "min_supported");
  if (ver.isEmpty() || url.isEmpty() || sz == 0) { otaNote("poll: manifest parse failed"); return; }

  // Monotonic anti-downgrade gate (ANTI_ROLLBACK fuse is off, so enforce here).
  if (semver(ver) <= semver(FW_VERSION)) {
    char m[88]; snprintf(m, sizeof(m), "polled: no new version (running %s, latest %s)", FW_VERSION, ver.c_str());
    otaNote(m);   // LAN-visible in /status.json only -- NO ntfy ping on routine no-update polls
    return;
  }

  // Failed-version memory: if this EXACT version already flunked its 60s health
  // probation and rolled back, refuse to re-stage it. Otherwise the old image
  // re-fetches the same manifest each interval, re-flashes the same bad image,
  // fails again, and rolls back forever -- an unbounded reflash/reboot cycle
  // (flash wear + repeated degraded probation windows). The marker is cleared
  // automatically once a successful commit or a strictly-newer version appears.
  if (C.otaFailedVer.length() && ver == C.otaFailedVer) {
    Serial.printf("[ota] version %s previously failed probation -- not re-staging\n", ver.c_str());
    return;
  }
  if (minv.length() && semver(FW_VERSION) < semver(minv)) {
    Serial.printf("[ota] manifest requires >= %s, refusing skip from %s\n", minv.c_str(), FW_VERSION);
    logStatus("OTA skipped",
             (String("Update ") + ver + " needs min_supported " + minv + " > running " + FW_VERSION).c_str(),
             "default", "warning");
    return;
  }

  strncpy(otaPendingVer, ver.c_str(), sizeof(otaPendingVer) - 1);
  otaPendingVer[sizeof(otaPendingVer) - 1] = 0;
  char m[110]; snprintf(m, sizeof(m), "v%s found (running v%s) -- downloading the signed image...", ver.c_str(), FW_VERSION);
  otaNote(m);
  logStatusDirect("OTA update found", m, "default", "arrow_down");
  if (!otaDownloadAndFlash(url, sz)) {     // returns ONLY on failure (success reboots into the new image)
    char f[100]; snprintf(f, sizeof(f), "download/flash of %s FAILED (rejected/timeout/size) -- staying on %s", ver.c_str(), FW_VERSION);
    otaNote(f);
    logStatus("OTA FAILED", f, "high", "warning");
  }
}

// POST /check-ota (auth). Manual trigger + full diagnosis: reports every OTA gate
// and a read-only manifest fetch result, and -- if everything is GO and a newer
// signed version exists -- forces an immediate real check (download) next loop.
static void handleCheckOta() {
  if (!requireAuth()) return;
  esp_task_wdt_reset();

  bool enabled     = C.otaEnabled;
  bool prov        = isProvisioned();
  bool manifestSet = !C.otaManifest.isEmpty();
  bool keyReal     = !looksLikePlaceholder((const char*)PUBLIC_KEY) && PUBLIC_KEY_LEN > 64;
  bool callP       = callPending;
  bool ringActive  = (digitalRead(RING_PIN) == LOW);
  uint32_t lastAct = lastRingActiveMs;  // read before millis() (sampler writes it concurrently)
  bool justRang    = (millis() - lastAct < RING_REARM_IDLE_MS);
  bool wifi        = (WiFi.status() == WL_CONNECTED);
  bool heapOk      = (heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) >= TLS_MIN_CONTIG_BLOCK);
  const esp_partition_t* run = esp_ota_get_running_partition();
  esp_ota_img_states_t st = (esp_ota_img_states_t)0xFFFFFFFFu;
  bool stOk    = run && esp_ota_get_state_partition(run, &st) == ESP_OK;
  bool imgValid = stOk && st == ESP_OTA_IMG_VALID;

  int mhttp = -1; String mver, murl; uint32_t msz = 0;
  if (wifi && manifestSet) {
    WiFiClientSecure net; net.setInsecure();
    net.setHandshakeTimeout(TLS_HANDSHAKE_TIMEOUT_S);
    HTTPClient http;
    http.setConnectTimeout(8000); http.setTimeout(8000);
    http.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);
    if (http.begin(net, C.otaManifest)) {
      esp_task_wdt_reset();
      mhttp = http.GET();
      if (mhttp == HTTP_CODE_OK) {
        String body = http.getString();
        mver = manifestStr(body, "version");
        murl = manifestStr(body, "url");
        msz  = manifestNum(body, "size");
      }
      http.end();
    }
    esp_task_wdt_reset();
  }

  bool gates = enabled && prov && manifestSet && keyReal && !callP && !ringActive
            && !justRang && wifi && heapOk && imgValid;
  bool newer = mver.length() && semver(mver) > semver(FW_VERSION);
  bool wouldUpdate = gates && newer && murl.length() && msz;
  if (wouldUpdate) lastOtaCheckMs = 0;    // scheduler fires otaCheckManifest -> download next loop

  // Confirm the MANUAL check on the STATUS thread (user-initiated, so not spammy).
  // Ping ONLY when the manual check actually finds a new version (no spam on
  // no-update / gate-blocked manual checks -- the JSON response already says so).
  if (wouldUpdate) {
    char p[128]; snprintf(p, sizeof(p), "Manual check: v%s available -> starting update from v%s", mver.c_str(), FW_VERSION);
    logStatusDirect("OTA check (manual)", p, "default", "mag");
  }

  String j = String(F("{\"current\":\"")) + FW_VERSION + "\",\"gates\":{";
  j += String(F("\"enabled\":"))      + (enabled?"true":"false");
  j += String(F(",\"provisioned\":")) + (prov?"true":"false");
  j += String(F(",\"manifest_set\":"))+ (manifestSet?"true":"false");
  j += String(F(",\"key_real\":"))    + (keyReal?"true":"false");
  j += String(F(",\"call_pending\":"))+ (callP?"true":"false");
  j += String(F(",\"ring_active\":")) + (ringActive?"true":"false");
  j += String(F(",\"just_rang\":"))   + (justRang?"true":"false");
  j += String(F(",\"wifi\":"))        + (wifi?"true":"false");
  j += String(F(",\"heap_ok\":"))     + (heapOk?"true":"false");
  j += String(F(",\"img_state\":"))   + (uint32_t)st;
  j += String(F(",\"img_valid\":"))   + (imgValid?"true":"false");
  j += String(F("},\"manifest_http\":")) + mhttp;
  j += String(F(",\"manifest_version\":\"")) + mver + "\"";
  j += String(F(",\"manifest_size\":")) + msz;
  j += String(F(",\"newer\":"))        + (newer?"true":"false");
  j += String(F(",\"would_update\":")) + (wouldUpdate?"true":"false") + "}";
  server.send(200, "application/json", j + "\n");
}

// WHY PROBATION NEVER RAN BEFORE v2.0.13: the Arduino core's initArduino()
// (esp32-hal-misc.c) runs BEFORE setup(). When it finds the running image in
// PENDING_VERIFY it calls its weak verifyOta() hook -- whose default returns
// true -- and immediately commits the image with esp_ota_mark_app_valid_cancel_
// rollback(). So by the time otaCheckProbationOnBoot() looked, every pulled
// image was already VALID: the 60 s trial and auto-rollback were pre-empted on
// every release from v2.0.0 to v2.0.12 (no "Update successful" was ever posted).
// The core provides the opt-out: this hook makes initArduino() leave the image
// PENDING_VERIFY so the sketch's own health trial (below) decides. It is a C
// symbol declared only inside the core's .c file, hence extern "C".
extern "C" bool verifyRollbackLater() { return true; }

// RAIL B part 1: detect that we just booted a freshly-flashed (PENDING_VERIFY)
// image. Called very early in setup() so the 60 s trial clock starts at boot.
static void otaCheckProbationOnBoot() {
  const esp_partition_t* run = esp_ota_get_running_partition();
  esp_ota_img_states_t st;
  bool stOk = run && esp_ota_get_state_partition(run, &st) == ESP_OK;
  if (stOk && st == ESP_OTA_IMG_PENDING_VERIFY) {
    g_onProbation   = true;
    trialDeadlineMs = millis() + 60000;     // 60 s to prove health
    // Before anything new can crash: this version counts as failed until the
    // trial passes (the commit removes it). If the boot loader puts the old
    // image back, that image will not fetch this version again.
    Preferences pf;
    pf.begin("fhacfg", false);
    pf.putString("ota_failed_ver", FW_VERSION);
    pf.end();
    Serial.println(F("[ota] booted PENDING_VERIFY -- on 60s health probation"));
    return;
  }
  // (v2.0.12 also accepted UNDEFINED + the NVS ota_pending flag on a wrong theory
  //  that pulled images boot UNDEFINED; they boot PENDING_VERIFY as designed. A
  //  stale ota_pending flag is simply cleared here.)
  {
    Preferences pp;
    pp.begin("fhacfg", false);
    if (pp.getBool("ota_pending", false)) pp.putBool("ota_pending", false);
    if (pp.isKey("ota_prev_ver")) pp.remove("ota_prev_ver");   // left by a trial the boot loader undid
    pp.end();
  }
  // NOT on probation: commit the running image as a VALID rollback anchor. This is
  // idempotent (a no-op once already VALID) and is what BOOTSTRAPS RAIL B -- a
  // serial-flashed image boots UNDEFINED and would otherwise never be a usable
  // fallback, blocking the first pull-OTA (otaSafeToStart) AND leaving any future
  // failed update with no committed slot to revert to. Marking it VALID here makes
  // the running image both the start-gate anchor and the guaranteed rollback target.
  esp_ota_mark_app_valid_cancel_rollback();
}

// RAIL B part 2: while on probation, COMMIT once healthy (ring sampler ticking,
// detector armed, internal memory for TLS, WiFi + reach ntfy), or
// ROLL BACK to the previous good image once the 60 s deadline passes. Health
// deliberately excludes NTP/web/mDNS so a perfectly good image can never
// false-revert just because an optional subsystem is degraded.
static void otaServiceProbation() {
  if (!g_onProbation) return;

  // THROTTLE the health probe. httpGetBounded() is a BLOCKING TLS GET that can
  // sit ~4s on a failed connect, during which handleRing() does not run. Firing
  // it every loop pass -- exactly when a freshly-flashed image is least healthy --
  // would punch repeated multi-second blind spots into the life-safety path across
  // the 60s trial. Probe at most once every PROBE_INTERVAL_MS, and never issue the
  // blocking GET until WiFi is actually up. handleRing() runs immediately before
  // and after the probe so a ring is sampled around the one blocking call.
  static const uint32_t PROBE_INTERVAL_MS = 5000;
  static uint32_t lastProbeMs = 0;
  static uint32_t lastTicks = 0;
  static uint8_t  fault = OTA_TRIAL_NTFY;        // why it is not healthy (yet)

  if (WiFi.status() != WL_CONNECTED) {
    // Not even WiFi yet -- cheap, non-blocking. Fall through to the deadline check.
  } else if (lastProbeMs == 0 || (millis() - lastProbeMs) >= PROBE_INTERVAL_MS) {
    lastProbeMs = millis();
    handleRing();                                   // sample the line right before the blocking GET
    const uint32_t ticks = ringTicks;
    fault = otaTrialLocal(ringTimerOk, ticks - lastTicks, ringDet.armed,
                          heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                          heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    lastTicks = ticks;
    bool healthy = fault == OTA_TRIAL_OK;
    if (healthy && !httpGetBounded(C.ntfyCall.c_str())) { healthy = false; fault = OTA_TRIAL_NTFY; }
    handleRing();                                   // and right after it returns
    if (healthy) {
      otaWatchBegin();                              // recorded BEFORE the commit (crash watch)
      esp_ota_mark_app_valid_cancel_rollback();     // COMMIT -> VALID
      g_onProbation = false;
      cfg.begin("fhacfg", false);
      cfg.putBool("ota_pending", false);
      cfg.remove("ota_prev_ver");
      cfg.remove("ota_failed_ver");                 // this version proved healthy -> clear any stale marker
      cfg.end();
      C.otaFailedVer = "";
      // The verdict goes out DIRECTLY and, if that fails, via the log queue: it
      // must never be silently lost (v2.0.10's was, see 2026-10-28 23:56).
      {
        String m = String("Successfully updated and trialed firmware v") + FW_VERSION +
                   " -- passed the 60s health trial and committed (no rollback). Now running v"
                   + FW_VERSION + ".";
        if (!sendNtfy(C.ntfyStatus.c_str(), "Update successful", m.c_str(), "default", "white_check_mark,tada"))
          logStatusDirect("Update successful", m.c_str(), "default", "white_check_mark,tada");
      }
      Serial.println(F("[ota] probation PASSED -- image committed"));
      return;
    }
  }

  const int32_t past = (int32_t)(millis() - trialDeadlineMs);
  if (past >= 0) {
    // A real call confirmed/in flight: hold the rollback so the restart doesn't wipe
    // it -- but only briefly. A failed image may never deliver it, so after 2 min
    // roll back regardless (the saved call is paged by the old image).
    if (otaTrialStep(false, past, past < OTA_TRIAL_CALL_HOLD_MS && realCallInFlight()) != OTA_TRIAL_ROLLBACK) return;
    Serial.println(F("[ota] probation FAILED -- rolling back"));
    // Remember THIS version (the trial image's own FW_VERSION) as failed BEFORE we
    // revert, so the rolled-back old image refuses to re-stage it next interval and
    // the auto-update can't churn-loop on a bad-but-signed build.
    cfg.begin("fhacfg", false);
    cfg.putString("ota_failed_ver", FW_VERSION);
    cfg.remove("ota_prev_ver");
    cfg.end();
    logStatusDirect("OTA rolled back",
             (String("Firmware v") + FW_VERSION + " FAILED its 60s health trial ("
              + otaTrialFaultText(fault) + ") -- auto-reverted to the previous good image.").c_str(),
             "high", "warning");
    {
      char why[72];
      snprintf(why, sizeof(why), "OTA rollback: v%s failed its 60 s health trial", FW_VERSION);
      noteReboot(why);
    }
    delay(200);
    esp_err_t rb = esp_ota_mark_app_invalid_rollback_and_reboot();   // REVERT to previous good slot (no return on success)
    // Only reached if the rollback was refused (no other bootable app). Don't leave
    // a "failed" image half-committed and silent: keep running it as VALID (better a
    // reachable image than a wedged one), clear the pending flag, and say so.
    esp_ota_mark_app_valid_cancel_rollback();
    g_onProbation = false;
    cfg.begin("fhacfg", false);
    cfg.putBool("ota_pending", false);
    cfg.end();
    char m[160];
    snprintf(m, sizeof(m), "Rollback from v%s was refused (esp_err 0x%x: no other bootable app); kept running "
             "this image and committed it. Reflash over serial if it stays unhealthy.", FW_VERSION, (unsigned)rb);
    logStatusDirect("OTA rollback FAILED", m, "high", "warning");
  }
}

// ---- RAIL C: crash watch over a committed pulled update (ota_guard.h) ---
static void otaWatchSave() {
  Preferences p;
  p.begin("fhabox", false);
  if (otaWatchOn) p.putBytes("watch", &otaWatch, sizeof(otaWatch));
  else if (p.isKey("watch")) p.remove("watch");
  p.end();
}

// The trial passed.
static void otaWatchBegin() {
  char prev[16] = "";
  Preferences p;
  p.begin("fhacfg", true);
  if (p.isKey("ota_prev_ver")) p.getString("ota_prev_ver", prev, sizeof(prev));
  p.end();
  otaWatchStart(otaWatch, FW_VERSION, prev);
  otaWatchOn = true;
  otaWatchRanMs = millis();
  otaWatchSave();
}

// Is there a committed, intact, different image in the other slot?
static bool otaOtherSlotUsable() {
  const esp_partition_t* run   = esp_ota_get_running_partition();
  const esp_partition_t* other = esp_ota_get_next_update_partition(nullptr);
  esp_ota_img_states_t st;
  esp_app_desc_t mine, theirs;
  char failed[16] = "";
  Preferences p;
  p.begin("fhacfg", true);
  if (p.isKey("ota_failed_ver")) p.getString("ota_failed_ver", failed, sizeof(failed));
  p.end();
  const bool bootable = run && other && run != other
      && esp_ota_get_state_partition(other, &st) == ESP_OK && st == ESP_OTA_IMG_VALID
      && esp_ota_get_partition_description(run, &mine) == ESP_OK
      && esp_ota_get_partition_description(other, &theirs) == ESP_OK
      && esp_ota_check_rollback_is_possible();
  return otaCanSwitch(otaWatch, FW_VERSION, failed, bootable,
                      bootable && memcmp(mine.app_elf_sha256, theirs.app_elf_sha256, sizeof(mine.app_elf_sha256)) == 0);
}

// Boot the other slot and mark this image invalid. Does not return on success.
// A saved call stays in NVS, as over any restart. The reason is left for the
// image that comes up: its restart report says it (v2.0.18 does that too).
static void otaSwitchBack(bool boxReady) {
  Preferences p;
  p.begin("fhacfg", false);
  p.putString("ota_failed_ver", FW_VERSION);          // first: never fetched again
  p.remove("ota_prev_ver");
  p.end();
  char why[96];
  snprintf(why, sizeof(why), "Tapout " OTA_FELL_BACK " %s%s: v%s crashed %u times",
           otaWatch.prev[0] ? "v" : "the previous version", otaWatch.prev, FW_VERSION, (unsigned)otaWatch.count);
  if (boxReady) noteReboot(why);
  else {
    p.begin("fhabox", false);
    p.putString("why", why);
    p.putUInt("why_boot", bootCount);
    p.end();
  }
  delay(100);
  const esp_err_t rb = esp_ota_mark_app_invalid_rollback_and_reboot();
  p.begin("fhabox", false);                           // refused: still running
  p.remove("why");
  p.remove("why_boot");
  p.end();
  otaWatch.switched = 1;          // do not ask again (marking the slot invalid is what makes it once)
  otaWatchSeal(otaWatch);
  otaWatchSave();
  char m[120];
  snprintf(m, sizeof(m), "v%s crashed repeatedly, but going back was refused (esp_err 0x%x). Still running it.",
           FW_VERSION, (unsigned)rb);
  logStatusDirect("OTA rollback FAILED", m, "high", "warning");
}

// Top of setup(), before anything that could crash: count, and go back if due.
static void otaWatchAtBoot() {
  Preferences p;
  p.begin("fhabox", true);
  const bool have = p.isKey("watch");
  const bool read = have && p.getBytes("watch", &otaWatch, sizeof(otaWatch)) == sizeof(otaWatch);
  const bool savedCall = p.getUInt("pcall", 0) != 0;
  p.end();
  if (!have) return;
  const bool unexpected = bootReason == ESP_RST_PANIC || bootReason == ESP_RST_TASK_WDT
                       || bootReason == ESP_RST_INT_WDT || bootReason == ESP_RST_WDT
                       || bootReason == ESP_RST_CPU_LOCKUP;    // never power, brownout or an asked-for restart
  otaWatchOn = read && otaWatchBoot(otaWatch, FW_VERSION, g_onProbation, unexpected);
  otaWatchSave();
  if (!otaWatchOn || g_onProbation || !otaWatchDue(otaWatch)) return;
  switch (otaSwitchAtBoot(otaWatch, otaOtherSlotUsable(), savedCall)) {
    case OTA_SWITCH_NOW:        otaSwitchBack(false); break;
    case OTA_SWITCH_AFTER_CALL: otaSwitchDue = true;  break;
    default: break;
  }
}

static void otaWatchService() {
  static uint32_t lastMs = 0;
  if (!otaWatchOn || millis() - lastMs < 10000) return;
  lastMs = millis();
  // Never while a call is saved and not yet dealt with, confirmed or in flight,
  // nor while the line is active or has just been (a ring may only have begun).
  if (otaSwitchDue && !(savedCallEpoch && !savedCallChecked) && !realCallInFlight() && !callPending) {
    const uint32_t act = lastRingActiveMs;            // read BEFORE millis()
    if (digitalRead(RING_PIN) == HIGH && millis() - act >= RING_REARM_IDLE_MS
        && !hubFlushForRestart()) {                   // one send first; all of it is checked again after
      otaSwitchDue = false;
      otaSwitchBack(true);
    }
  }
  uint32_t add = 0;
  if (millis() - otaWatchRanMs >= 10UL * 60UL * 1000UL) {
    add = (millis() - otaWatchRanMs) / 1000;
    otaWatchRanMs = millis();
  }
  if (!otaWatchRun(otaWatch, millis() / 1000, add)) return;
  if (otaWatchOver(otaWatch)) otaWatchOn = false;     // 24 h of running: proven
  otaWatchSave();
}

// ==================== BLACK BOX + SELF-HEAL (v2.0.10) ==================
// Why: the unit has needed manual reboots a few times and nothing recorded what
// happened. Now:
//   * A small flight recorder (checkpoint + last BOX_EVENTS events) is kept in
//     RTC memory (survives crash / watchdog / software resets; refreshed every
//     minute) AND in NVS (survives power loss; written every 5 min and before
//     every intentional restart).
//   * Every intentional restart records WHY first. After any restart, the first
//     thing sent once WiFi is back is a "Tapout restarted" report on STATUS:
//     cause (requested / power cut / brownout / crash / watchdog hang), how long
//     it was down, what it looked like just before (heap, WiFi, signal, last
//     successful send, failure streak) and the recent events. Unexpected causes
//     go out at HIGH priority. A saved crash dump is summarised in a second
//     "crash report" message, then erased.
//   * Self-heal: "WiFi connected but nothing gets through" was invisible to the
//     old code (it only reconnected when WiFi reported DISconnected) and the
//     watchdog stays happy, so the unit just went dark. Now a cheap probe runs
//     whenever nothing has succeeded for 5 min: 3 failed probes -> force a WiFi
//     reconnect; 5 -> reboot. WiFi down 15 min -> reboot (backing off to 30, 60,
//     120 min while the outage continues). Each heal is logged and reported.
//   * A real call that was detected but not yet delivered is saved, so a restart
//     can't silently eat it: it is re-sent after boot (marked delayed) if under
//     10 min old, else reported on STATUS.


static uint32_t boxCrc(const BoxRec& r) {   // FNV-1a over everything but the crc
  const uint8_t* p = (const uint8_t*)&r;
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < offsetof(BoxRec, crc); i++) { h ^= p[i]; h *= 16777619u; }
  return h;
}
static bool boxValid(const BoxRec& r) {
  return r.magic == BOX_MAGIC && r.version == BOX_VERSION && r.count <= BOX_EVENTS
      && r.head < BOX_EVENTS && r.crc == boxCrc(r);
}

static void boxFillCp() {
  BoxCp& c = box.cp;
  time_t now = time(nullptr);
  c.epoch      = now > TIME_VALID_EPOCH ? (uint32_t)now : 0;
  c.upS        = millis() / 1000;
  c.bootCount  = bootCount;
  c.freeHeap   = ESP.getFreeHeap();
  c.largest    = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
  c.minFree    = esp_get_minimum_free_heap_size();
  c.sinceOkS   = netEverOk ? (millis() - lastNetOkMs) / 1000 : 0xFFFFFFFFu;
  c.ringCount  = ringCount;
  c.wifiDrops  = wifiDrops;
  c.lastDisc   = lastDiscReason;
  c.wifiUp     = WiFi.status() == WL_CONNECTED;
  c.rssi       = c.wifiUp ? (int8_t)WiFi.RSSI() : 0;
  c.failStreak = netFailStreak;
}
static void boxSyncRtc() {                  // cheap: RAM copy, no flash wear
  box.crc = boxCrc(box);
  memcpy(&boxRtc, &box, sizeof(box));
}
static void boxPersist() {
  boxFillCp();
  boxSyncRtc();
  Preferences p;
  p.begin("fhabox", false);
  p.putBytes("rec", &box, sizeof(box));
  p.end();
  lastBoxNvsMs = millis();
  esp_task_wdt_reset();
}
static void boxEvent(uint8_t code, uint16_t arg) {
  time_t now = time(nullptr);
  BoxEvt& e = box.ev[box.head];
  e.epoch = now > TIME_VALID_EPOCH ? (uint32_t)now : 0;
  e.upS   = millis() / 1000;
  e.code  = code;
  e.pad   = 0;
  e.arg   = arg;
  box.head = (box.head + 1) % BOX_EVENTS;
  if (box.count < BOX_EVENTS) box.count++;
  boxFillCp();
  boxSyncRtc();
}

// Record why we are about to restart (read back by the next boot), then flush.
static void noteReboot(const char* why) {
  Preferences p;
  p.begin("fhabox", false);
  p.putString("why", why);
  p.putUInt("why_boot", bootCount);         // only trusted by the very next boot
  p.end();
  boxEvent(EV_REBOOT_REQ, 0);
  boxPersist();
  Serial.printf("[box] restarting: %s\n", why);
}

// Network health bookkeeping, called by sendNtfy()/httpGetBounded().
static void netOk() {
  lastNetOkMs = millis();
  netEverOk = true;
  netFailStreak = 0;
  netFailProbes = 0;                        // any real success ends a "connected but dead" episode
  healStreak = 0;                           // healthy again: next outage starts the backoff fresh
}
static void netFail(int code) {
  if (WiFi.status() != WL_CONNECTED) return;          // offline failures are WiFi's story
  // arg: HTTP status, or 0x8000|-code for HTTPClient's negative transport errors
  if (netFailStreak == 0) boxEvent(EV_SEND_FAIL, code < 0 ? (uint16_t)(0x8000 | ((-code) & 0x7FFF)) : (uint16_t)code);
  if (netFailStreak < 255) netFailStreak++;
}

// A real call latched: persist so a restart can't silently drop it (paged after
// boot only if still within CALL_STALE_MS of the ring).
static void boxSaveCall() {
  if (inSetupMode) return;                  // portal: nothing can be delivered; don't carry test rings over
  time_t now = time(nullptr);
  Preferences p;
  p.begin("fhabox", false);
  p.putUInt("pcall", now > TIME_VALID_EPOCH ? (uint32_t)now : 1);   // 1 = time unknown
  p.remove("pcall_force");
  p.end();
  boxEvent(EV_CALL, 0);
}
// Clear the saved call -- only if it is still the one we think it is (a newer
// call may have replaced it in the meantime).
static void boxClearCallIf(uint32_t expect) {
  Preferences p;
  p.begin("fhabox", false);
  if (expect == 0 || p.getUInt("pcall", 0) == expect) { p.remove("pcall"); p.remove("pcall_force"); }
  p.end();
}
static void boxClearCall() { boxClearCallIf(0); }

static void onWifiEvent(WiFiEvent_t event, WiFiEventInfo_t info) {
  if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) lastDiscReason = info.wifi_sta_disconnected.reason;
}

// Called early in setup(): load what the previous boot left, start this boot's record.
static void boxBoot() {
  Preferences p;
  p.begin("fhabox", true);
  BoxRec nv = {};
  bool nvOk = p.getBytes("rec", &nv, sizeof(nv)) == sizeof(nv) && boxValid(nv);
  String why = p.getString("why", "");
  uint32_t whyBoot = p.getUInt("why_boot", 0);
  savedCallEpoch = p.getUInt("pcall", 0);
  savedCallForce = p.getBool("pcall_force", false);
  p.end();

  bool rtcOk = boxValid(boxRtc);
  // RTC is fresher (updated every minute) but only survives non-power-on resets.
  if (rtcOk && (!nvOk || boxRtc.cp.bootCount > nv.cp.bootCount
                || (boxRtc.cp.bootCount == nv.cp.bootCount && boxRtc.cp.upS >= nv.cp.upS))) {
    boxPrev = boxRtc; boxPrevFromRtc = true; boxPrevValid = true;
  } else if (nvOk) {
    boxPrev = nv; boxPrevValid = true;
  }
  // A recorded reason explains THIS restart only if the previous boot wrote it AND
  // the chip actually did a software restart (a crash/hang/power cut after a
  // reason was written -- e.g. a failed OTA that didn't reboot -- must still
  // read as unexpected).
  if (why.length() && whyBoot + 1 == bootCount && bootReason == ESP_RST_SW) {
    size_t o = 0;
    for (size_t i = 0; i < why.length() && o + 1 < sizeof(rebootWhy); i++) {
      char ch = why[i];
      rebootWhy[o++] = (ch >= 0x20 && ch < 0x7f && ch != '"' && ch != '\\') ? ch : '\'';   // JSON/ntfy-safe
    }
    rebootWhy[o] = 0;
  }
  if (why.length()) { p.begin("fhabox", false); p.remove("why"); p.remove("why_boot"); p.end(); }

  if (healMagic != BOX_MAGIC) { healMagic = BOX_MAGIC; healStreak = 0; }

  // Keep the event history across boots: this boot appends to the same ring.
  memset(&box, 0, sizeof(box));
  if (boxPrevValid) { memcpy(box.ev, boxPrev.ev, sizeof(box.ev)); box.head = boxPrev.head; box.count = boxPrev.count; }
  box.magic = BOX_MAGIC;
  box.version = BOX_VERSION;
  bootEvHead  = box.head;                   // events before this index are the previous boots'
  bootEvPrior = box.count;
  boxEvent(EV_BOOT, (uint16_t)bootReason);

  // Crash dump from a panic / watchdog (saved to the coredump partition by the core).
  if (esp_core_dump_image_check() == ESP_OK && esp_core_dump_get_summary(&crashSum) == ESP_OK) {
    crashPending = true;
    if (esp_core_dump_get_panic_reason(crashReason, sizeof(crashReason)) != ESP_OK) crashReason[0] = 0;
  }
  WiFi.onEvent(onWifiEvent);
}

// GET /blackbox.json -- what the previous boot left behind (checkpoint + events),
// this boot's events, and the saved crash summary if any. Exists because the
// ntfy copy of this can be refused (quota) exactly when it matters.
static void handleBlackBoxJson() {
  server.sendHeader("Cache-Control", "no-store");
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "application/json", "");
  server.sendContent(String(F("{\"boot_count\":")) + String((unsigned long)bootCount));
  server.sendContent(String(F(",\"reset_reason\":\"")) + gResetReason + "\"");
  server.sendContent(String(F(",\"restart_why\":\"")) + rebootWhy + "\"");
  server.sendContent(String(F(",\"restart_reported\":")) + (restartReported ? "true" : "false"));
  server.sendContent(String(F(",\"prev_valid\":")) + (boxPrevValid ? "true" : "false"));
  server.sendContent(String(F(",\"prev_from_rtc\":")) + (boxPrevFromRtc ? "true" : "false"));
  if (boxPrevValid) {
    const BoxCp& c = boxPrev.cp;
    server.sendContent(String(F(",\"prev\":{\"epoch\":")) + String((unsigned long)c.epoch)
      + F(",\"up_s\":") + String((unsigned long)c.upS) + F(",\"boot\":") + String((unsigned long)c.bootCount)
      + F(",\"free_heap\":") + String((unsigned long)c.freeHeap) + F(",\"largest\":") + String((unsigned long)c.largest)
      + F(",\"min_free\":") + String((unsigned long)c.minFree) + F(",\"since_ok_s\":") + String((unsigned long)c.sinceOkS)
      + F(",\"rings\":") + String((unsigned long)c.ringCount) + F(",\"wifi_drops\":") + String((unsigned)c.wifiDrops)
      + F(",\"last_disc\":") + String((unsigned)c.lastDisc) + F(",\"rssi\":") + String((int)c.rssi)
      + F(",\"wifi_up\":") + (c.wifiUp ? "true" : "false") + F(",\"fail_streak\":") + String((unsigned)c.failStreak) + F("}"));
  }
  server.sendContent(F(",\"events\":["));
  for (uint8_t i = 0; i < box.count; i++) {
    const BoxEvt& e = box.ev[(box.head + BOX_EVENTS - box.count + i) % BOX_EVENTS];
    if (i) server.sendContent(F(","));
    server.sendContent(String(F("{\"epoch\":")) + String((unsigned long)e.epoch) + F(",\"up_s\":") + String((unsigned long)e.upS)
      + F(",\"ev\":\"") + evName(e.code) + F("\",\"arg\":") + String((unsigned)e.arg)
      + F(",\"this_boot\":") + (i >= bootEvPrior ? "true" : "false") + F("}"));
  }
  server.sendContent(F("]"));
  server.sendContent(String(F(",\"crash_dump_pending\":")) + (crashPending ? "true" : "false"));
  if (crashPending) {
    server.sendContent(String(F(",\"crash\":{\"reason\":\"")) + crashReason + F("\",\"task\":\"") + crashSum.exc_task
      + F("\",\"pc\":\"0x") + String((unsigned long)crashSum.exc_pc, HEX) + F("\",\"cause\":") + String((unsigned long)crashSum.ex_info.exc_cause)
      + F(",\"vaddr\":\"0x") + String((unsigned long)crashSum.ex_info.exc_vaddr, HEX)
      + F("\",\"elf_sha\":\"") + (const char*)crashSum.app_elf_sha256 + F("\",\"corrupted\":") + (crashSum.exc_bt_info.corrupted ? "true" : "false")
      + F(",\"bt\":["));
    for (uint32_t i = 0; i < crashSum.exc_bt_info.depth && i < 16; i++) {
      if (i) server.sendContent(F(","));
      server.sendContent(String(F("\"0x")) + String((unsigned long)crashSum.exc_bt_info.bt[i], HEX) + F("\""));
    }
    server.sendContent(F("]}"));
  }
  server.sendContent(String(F(",\"ntfy_refused_for_ms\":")) + String(ntfyRefusedSinceMs ? (millis() - ntfyRefusedSinceMs) : 0));
  server.sendContent(F("}"));
  server.sendContent("");
  esp_task_wdt_reset();
}

static const char* evName(uint8_t c) {
  switch (c) {
    case EV_BOOT:           return "boot";
    case EV_WIFI_LOST:      return "WiFi lost";
    case EV_WIFI_UP:        return "WiFi up";
    case EV_NET_DOWN:       return "no internet (WiFi up)";
    case EV_NET_UP:         return "internet back";
    case EV_SEND_FAIL:      return "send failed";
    case EV_HEAL_RECONNECT: return "self-heal: WiFi reconnect";
    case EV_HEAL_REBOOT:    return "self-heal: reboot";
    case EV_LOW_HEAP:       return "low memory";
    case EV_CALL:           return "call detected";
    case EV_REBOOT_REQ:     return "restart requested";
    default:                return "?";
  }
}
static const char* discName(uint16_t r) {
  switch (r) {
    case 2:   return "auth expired";
    case 3:   return "deauth by AP";
    case 4:   return "assoc expired";
    case 8:   return "left";
    case 15:  return "4-way handshake timeout";
    case 200: return "beacon timeout (AP gone/out of range)";
    case 201: return "AP not found";
    case 202: return "auth failed";
    case 203: return "assoc failed";
    case 204: return "handshake timeout";
    case 205: return "connection failed";
    default:  return "";
  }
}

// "Oct 04 03:55" from an epoch, or "+3h12m up" when the clock wasn't set.
static void fmtWhen(uint32_t epoch, uint32_t upS, char* out, size_t n) {
  if (epoch) {
    time_t t = (time_t)epoch; struct tm lt; localtime_r(&t, &lt);
    strftime(out, n, "%b %d %H:%M", &lt);
  } else {
    snprintf(out, n, "+%luh%02lum up", (unsigned long)(upS / 3600), (unsigned long)((upS % 3600) / 60));
  }
}

// Bounds-safe append: never lets n run past the buffer (snprintf returns the
// would-be length, so naive "n += snprintf(...)" chains can underflow cap - n).
static int appendf(char* buf, size_t cap, int n, const char* fmt, ...) {
  if (n < 0 || (size_t)n >= cap - 1) return (int)cap - 1;
  va_list ap;
  va_start(ap, fmt);
  int w = vsnprintf(buf + n, cap - (size_t)n, fmt, ap);
  va_end(ap);
  if (w < 0) return n;
  return (size_t)(n + w) >= cap ? (int)cap - 1 : n + w;
}

// Attempt throttle shared by the one-shot reports (an ntfy that is reachable but
// failing must not turn them into a send-every-loop-pass storm).
static const uint32_t REPORT_RETRY_MS = 60UL * 1000UL;

// The restart report: sent once per boot, as soon as WiFi is up and the clock is
// set (or 90 s after WiFi, so a broken NTP can't hold it back forever).
static void serviceRestartReport() {
  static uint32_t wifiUpAtMs = 0;
  if (restartReported) return;
  // A call saved before the restart goes out FIRST: the report (one more TLS
  // POST) must never delay a crew page. (Also reached via announceOnlineOnce.)
  serviceSavedCall();
  if (savedCallEpoch && !savedCallChecked) return;
  if (hubRestartWaiting) return;
  if (WiFi.status() != WL_CONNECTED) { wifiUpAtMs = 0; return; }
  if (!wifiUpAtMs) wifiUpAtMs = millis();
  if (!timeSynced() && millis() - wifiUpAtMs < 90000) return;
  if (restartTryMs && millis() - restartTryMs < REPORT_RETRY_MS) return;
  restartTryMs = millis();

  bool unexpected = true;
  const char* cause;
  const OtaRestartWhy recorded = otaRestartWhy(rebootWhy);
  if (recorded == OTA_WHY_FELL_BACK)  { cause = "crash fall-back"; unexpected = true; }     // high priority
  else if (recorded == OTA_WHY_ASKED) { cause = "requested restart"; unexpected = false; }
  else switch (bootReason) {
    case ESP_RST_POWERON:    cause = "POWER LOSS: it was unplugged, power-cycled, the reset button was pressed, or the supply cut out"; break;
    case ESP_RST_BROWNOUT:   cause = "BROWNOUT: the power supply sagged too low (check the USB supply/cable)"; break;
    case ESP_RST_PWR_GLITCH: cause = "POWER GLITCH on the supply"; break;
    case ESP_RST_PANIC:      cause = "CRASH: the firmware crashed and restarted itself"; break;
    case ESP_RST_TASK_WDT:
    case ESP_RST_INT_WDT:
    case ESP_RST_WDT:        cause = "HANG: the firmware froze and the watchdog restarted it"; break;
    case ESP_RST_SW:         cause = "software restart with no recorded reason"; break;
    case ESP_RST_USB:        cause = "USB reset (e.g. reflashed over the cable)"; break;
    default:                 cause = gResetReason; break;
  }
  if (!boxPrevValid && !rebootWhy[0]) { cause = "first boot with the black-box recorder (no history yet)"; unexpected = false; }

  static char msg[1400];
  const size_t cap = sizeof(msg);
  int n = appendf(msg, cap, 0, "Boot #%lu. Cause: %s%s%s%s.",
                  (unsigned long)bootCount, cause, rebootWhy[0] ? " (" : "", rebootWhy, rebootWhy[0] ? ")" : "");
  if (boxPrevValid) {
    const BoxCp& c = boxPrev.cp;
    char when[24]; fmtWhen(c.epoch, c.upS, when, sizeof(when));
    char ofBoot[24] = "";
    if (c.bootCount + 1 != bootCount) snprintf(ofBoot, sizeof(ofBoot), " (from boot #%lu)", (unsigned long)c.bootCount);
    time_t now = time(nullptr);
    if (c.epoch && now > TIME_VALID_EPOCH && (uint32_t)now > c.epoch) {
      n = appendf(msg, cap, n, " Last sign of life %s%s (%s ago)%s.", when, ofBoot,
                  fmtDuration(min((uint32_t)now - c.epoch, (uint32_t)(40UL * 86400UL)) * 1000UL).c_str(),
                  boxPrevFromRtc ? "" : ", within ~5 min");
    } else {
      n = appendf(msg, cap, n, " Last checkpoint %s%s.", when, ofBoot);
    }
    char ok[32];
    if (c.sinceOkS == 0xFFFFFFFFu) snprintf(ok, sizeof(ok), "never");
    else snprintf(ok, sizeof(ok), "%s earlier", fmtDuration(c.sinceOkS * 1000UL).c_str());
    n = appendf(msg, cap, n, " Just before: up %s, WiFi %s", fmtDuration(c.upS * 1000UL).c_str(), c.wifiUp ? "up" : "DOWN");
    if (c.wifiUp) n = appendf(msg, cap, n, " %d dBm", (int)c.rssi);
    n = appendf(msg, cap, n, ", last successful send %s, %u failures in a row, %u WiFi drops that boot",
                ok, (unsigned)c.failStreak, (unsigned)c.wifiDrops);
    if (c.lastDisc) n = appendf(msg, cap, n, " (last: %u %s)", (unsigned)c.lastDisc, discName(c.lastDisc));
    n = appendf(msg, cap, n, ", heap %lu KB free (largest %lu KB, low-water %lu KB).",
                (unsigned long)(c.freeHeap / 1024), (unsigned long)(c.largest / 1024), (unsigned long)(c.minFree / 1024));
  }
  // Events from BEFORE this boot, oldest first (the last 8).
  uint8_t shown = bootEvPrior < 8 ? bootEvPrior : 8;
  if (shown) {
    n = appendf(msg, cap, n, " Recent events:");
    for (uint8_t i = shown; i >= 1; i--) {
      const BoxEvt& e = boxPrev.ev[(bootEvHead + BOX_EVENTS - i) % BOX_EVENTS];
      char when[24]; fmtWhen(e.epoch, e.upS, when, sizeof(when));
      n = appendf(msg, cap, n, " %s %s", when, evName(e.code));
      if (e.code == EV_WIFI_LOST && e.arg) n = appendf(msg, cap, n, " (%u %s)", (unsigned)e.arg, discName(e.arg));
      else if (e.code == EV_BOOT) n = appendf(msg, cap, n, " (%s)", resetReasonToStr((esp_reset_reason_t)e.arg));
      else if (e.code == EV_SEND_FAIL)
        n = appendf(msg, cap, n, " (HTTP %d)", (e.arg & 0x8000) ? -(int)(e.arg & 0x7FFF) : (int)e.arg);
      n = appendf(msg, cap, n, ";");
    }
  }
  if (savedCallEpoch) n = appendf(msg, cap, n, " A call was detected before the restart (see the next alert).");

  const char* rTitle = unexpected ? "Tapout restarted UNEXPECTEDLY" : "Tapout restarted";
  const char* rPrio  = unexpected ? "high" : "low";
  const char* rTags  = unexpected ? "warning,arrows_counterclockwise" : "arrows_counterclockwise";
  if (!hubRestartViaNtfy && hubRoutable()
      && hubPost(unexpected ? HUB_FAULT : HUB_NOTE, unexpected ? "restart_unexpected" : "other",
                 rTitle, msg, rPrio, rTags, HUB_K_RESTART)) {
    hubRestartWaiting = true;                 // serviceHub() reports what became of it
    return;
  }
  if (sendNtfy(C.ntfyStatus.c_str(), rTitle, msg, rPrio, rTags)) {
    restartReported = true;
    onlineAnnounced = true;
  }
}

// One-time crash summary (task, PC, backtrace). The dump may be from an EARLIER
// firmware (v2.0.9 never erased dumps), so identify the crashed build by its ELF
// SHA-256 prefix rather than assuming it is the running version.
static void serviceCrashReport() {
  if (!crashPending || !restartReported || WiFi.status() != WL_CONNECTED || hubCrashWaiting) return;
  if (crashTryMs && millis() - crashTryMs < REPORT_RETRY_MS) return;
  crashTryMs = millis();
  char runSha[APP_ELF_SHA256_SZ] = "";
  esp_app_get_elf_sha256(runSha, sizeof(runSha));
  const char* crashSha = (const char*)crashSum.app_elf_sha256;
  bool thisBuild = runSha[0] && strncmp(runSha, crashSha, sizeof(runSha) - 1) == 0;
  static char msg[640];
  const size_t cap = sizeof(msg);
  int n = appendf(msg, cap, 0, "A crash dump was saved%s%s. Task '%s', PC 0x%08lx, exception cause %lu, addr 0x%08lx. Backtrace%s:",
                  crashReason[0] ? ": " : "", crashReason, crashSum.exc_task, (unsigned long)crashSum.exc_pc,
                  (unsigned long)crashSum.ex_info.exc_cause, (unsigned long)crashSum.ex_info.exc_vaddr,
                  crashSum.exc_bt_info.corrupted ? " (partly corrupted)" : "");
  for (uint32_t i = 0; i < crashSum.exc_bt_info.depth && i < 16; i++)
    n = appendf(msg, cap, n, " 0x%08lx", (unsigned long)crashSum.exc_bt_info.bt[i]);
  if (thisBuild) n = appendf(msg, cap, n, ". Crashed build = this firmware (v%s, ELF %s): decode with its tapout.ino.elf (addr2line).", FW_VERSION, crashSha);
  else           n = appendf(msg, cap, n, ". Crashed build ELF %s is NOT the running v%s (an earlier firmware): decode with the release whose tapout.ino.elf matches.", crashSha, FW_VERSION);
  if (!hubCrashViaNtfy && hubRoutable()
      && hubPost(HUB_FAULT, "restart_unexpected", "Tapout crash report", msg, "high", "boom", HUB_K_CRASH)) {
    hubCrashWaiting = true;
    return;
  }
  if (sendNtfy(C.ntfyStatus.c_str(), "Tapout crash report", msg, "high", "boom")) {
    esp_core_dump_image_erase();             // report each crash once
    crashPending = false;
  }
}

// ---- STATUS log queue ---------------------------------------------------
// STATUS is the device's log channel. A LOG message (an event or warning) must
// not be lost to a WiFi/internet outage: logStatus() sends it now if it can,
// otherwise queues it and serviceStatusLog() resends it, in order, once the
// network is back -- stamped with when it was logged. HEALTH CHECKS are never
// queued (heartbeat, dead-man check-in, connectivity probes, ping replies): a
// stale "still alive" is meaningless. Crew alerts always go first.
static const uint8_t  SLOG_N = 10;
struct StatusLogMsg { uint32_t atMs, epoch; char title[48]; char body[480]; char prio[8]; char tags[32]; };
static StatusLogMsg slog[SLOG_N];
static uint8_t  slogHead = 0, slogCount = 0;
static uint16_t slogDropped = 0;            // overflowed while offline (reported on the next delivered log)
static uint32_t lastSlogTryMs = 0;
static bool     lastSlogOk = true;

static bool logStatus(const char* title, const char* body, const char* prio, const char* tags) {
  if (hubRoutable()) {                    // hub on: it gets first refusal; else ntfy as below
    uint8_t type; const char* code;
    hubMapTitle(title, &type, &code);
    if (hubPost(type, code, title, body, prio, tags, HUB_K_LOG)) return true;
  }
  return logStatusDirect(title, body, prio, tags);
}

// Straight to ntfy, never via the hub: for messages a restart follows (the hub
// queue is RAM only) and for the OTA trial's own verdict.
static bool logStatusDirect(const char* title, const char* body, const char* prio, const char* tags) {
  time_t t = time(nullptr);
  return logStatusNtfy(title, body, prio, tags, millis(), t > TIME_VALID_EPOCH ? (uint32_t)t : 0);
}

// The ntfy STATUS route. atMs/epoch = when the message was logged.
static bool logStatusNtfy(const char* title, const char* body, const char* prio, const char* tags,
                          uint32_t atMs, uint32_t epoch) {
  // Nothing queued ahead of it and we're online: send now (keeps order).
  if (slogCount == 0 && WiFi.status() == WL_CONNECTED && !callPending
      && sendNtfy(C.ntfyStatus.c_str(), title, body, prio, tags)) return true;
  if (slogCount == SLOG_N) { slogHead = (slogHead + 1) % SLOG_N; slogCount--; slogDropped++; }   // drop oldest
  StatusLogMsg& e = slog[(slogHead + slogCount) % SLOG_N];
  e.atMs  = atMs;
  e.epoch = epoch;
  strncpy(e.title, title, sizeof(e.title) - 1); e.title[sizeof(e.title) - 1] = 0;
  strncpy(e.body,  body,  sizeof(e.body)  - 1); e.body[sizeof(e.body) - 1]   = 0;
  strncpy(e.prio,  prio,  sizeof(e.prio)  - 1); e.prio[sizeof(e.prio) - 1]   = 0;
  strncpy(e.tags,  tags,  sizeof(e.tags)  - 1); e.tags[sizeof(e.tags) - 1]   = 0;
  slogCount++;
  Serial.printf("[log] queued for STATUS (%u waiting): %s\n", (unsigned)slogCount, title);
  return true;                              // accepted: it WILL be delivered (or counted as dropped)
}

static void serviceStatusLog() {
  if (!slogCount || WiFi.status() != WL_CONNECTED || callPending) return;
  if (ntfyRefusedSinceMs) return;             // quota hold: don't burn refilled tokens on logs
  uint32_t gap = lastSlogOk ? 3000 : 30000;   // drain steadily; back off while sends fail
  if (lastSlogTryMs && millis() - lastSlogTryMs < gap) return;
  lastSlogTryMs = millis();
  const StatusLogMsg& e = slog[slogHead];
  static char body[640];
  const size_t cap = sizeof(body);
  int n = 0;
  if (slogDropped) n = appendf(body, cap, n, "(%u older log message%s dropped while offline.) ",
                               (unsigned)slogDropped, slogDropped == 1 ? " was" : "s were");
  n = appendf(body, cap, n, "%s", e.body);
  uint32_t lateS = (millis() - e.atMs) / 1000;
  if (lateS >= 30) {
    char when[24];
    if (e.epoch) { time_t t = (time_t)e.epoch; struct tm lt; localtime_r(&t, &lt); strftime(when, sizeof(when), "%H:%M:%S", &lt); }
    else snprintf(when, sizeof(when), "uptime %lus", (unsigned long)(e.atMs / 1000));
    n = appendf(body, cap, n, " [logged %s, sent %s late]", when, fmtDuration(lateS * 1000UL).c_str());
  }
  lastSlogOk = sendNtfy(C.ntfyStatus.c_str(), e.title, body, e.prio, e.tags);
  if (lastSlogOk) {
    slogHead = (slogHead + 1) % SLOG_N;
    slogCount--;
    slogDropped = 0;
  }
}

// STATUS log for a pre-alert dropped as stale; held until it can be sent.
static void serviceExpiredNote() {
  if (!expiredNote[0] || WiFi.status() != WL_CONNECTED) return;
  if (lastExpiredNoteTryMs && millis() - lastExpiredNoteTryMs < REPORT_RETRY_MS) return;
  lastExpiredNoteTryMs = millis();
  if (logStatus("Pre-alert NOT sent (too late)", expiredNote, "high", "warning"))
    expiredNote[0] = 0;
}

// Re-send (or report) a real call that was detected before the restart.
static void serviceSavedCall() {
  static uint32_t lastTryMs = 0;
  static uint32_t wifiUpAtMs = 0;
  if (!savedCallEpoch || savedCallChecked) return;
  if (WiFi.status() != WL_CONNECTED) { wifiUpAtMs = 0; return; }
  if (!wifiUpAtMs) wifiUpAtMs = millis();
  // After a power cut the clock is invalid until SNTP syncs (usually seconds after
  // WiFi). The saved epoch is real, so WAIT for the clock (bounded) rather than
  // declaring a 25-second-old call "age unknown" and never paging it.
  if (savedCallEpoch > 1 && !timeSynced() && millis() - wifiUpAtMs < 90000) return;
  if (lastTryMs && millis() - lastTryMs < REPORT_RETRY_MS) return;
  lastTryMs = millis();
  time_t now = time(nullptr);
  bool known = savedCallEpoch > 1 && now > TIME_VALID_EPOCH && (uint32_t)now >= savedCallEpoch;
  uint32_t ageS = known ? (uint32_t)now - savedCallEpoch : 0;
  // Page it only if still fresh: within CALL_STALE_MS of the ring (the clock
  // survives a software/watchdog restart; after a power cut the age is unknown).
  if (known && ageS < RESTORED_CALL_MAX_S) {
    savedCallChecked = true;
    callRestoredEpoch = savedCallEpoch;        // STATUS gets the "delivered after a restart" note
    callRingEpoch  = savedCallEpoch > 1 ? savedCallEpoch : 0;
    callFirstFailCode = 0;
    callLastFailCode  = 0;
    callPending    = true;
    callSimulated  = false;
    callAttempts   = 0;
    callDetectedMs = millis();
    callExpireMs   = millis() + (RESTORED_CALL_MAX_S - ageS) * 1000UL;   // deadline is from the RING
    lastCallTryMs  = millis();
    fireCallAlert(false);
    return;                                    // key cleared on delivery / expiry
  }
  char when[24]; fmtWhen(known ? savedCallEpoch : 0, 0, when, sizeof(when));
  char msg[220];
  snprintf(msg, sizeof(msg), "A real call was detected %s but its pre-alert was not delivered before the "
           "device restarted. %s, so the crew was NOT paged now (dispatch will have paged).",
           known ? when : "(time unknown)", known ? "It is older than 2 min" : "Its age is unknown");
  if (logStatusDirect("Undelivered call before restart", msg, "high", "warning")) {
    savedCallChecked = true;
    boxClearCallIf(savedCallEpoch);            // only if no newer call replaced it
  }
}

// Self-restart for healing; never during OTA trial/download. Any just-confirmed
// ring is handed to the pipeline (and so saved) first; after boot it is paged only
// if still within CALL_STALE_MS of the ring, else logged on STATUS.
static void selfHealReboot(const char* why) {
  if (g_onProbation || otaState != PULL_OTA_IDLE || otaInProgress) return;
  (void)realCallInFlight();                    // hands over ringPagesPending -> boxSaveCall
  healStreak++;
  boxEvent(EV_HEAL_REBOOT, 0);
  noteReboot(why);
  delay(100);
  ESP.restart();
}

// Loop hook: black-box checkpoints, WiFi edge events, connectivity probe, self-heal.
static void serviceBlackBox() {
  static bool wasUp = false;
  const bool up = (WiFi.status() == WL_CONNECTED);
  if (up != wasUp) {
    if (up) {
      boxEvent(EV_WIFI_UP, (uint16_t)(-WiFi.RSSI()));
      wifiDownSinceMs = 0;
    } else {
      wifiDrops++;
      boxEvent(EV_WIFI_LOST, lastDiscReason);
    }
    wasUp = up;
  }
  if (millis() - lastBoxRtcMs >= BOX_RTC_MS) { lastBoxRtcMs = millis(); boxFillCp(); boxSyncRtc(); }
  if (millis() - lastBoxNvsMs >= BOX_NVS_MS) boxPersist();

  if (up) {
    // Probe only when nothing has succeeded for a while (normal sends count).
    bool quiet = !netEverOk || millis() - lastNetOkMs >= NET_PROBE_MS;
    if (!quiet || (lastProbeMs && millis() - lastProbeMs < NET_PROBE_MS)) return;
    lastProbeMs = millis();
    const uint8_t failedBefore = netFailProbes;            // netOk() inside the GET clears it
    if (httpGetBounded((C.ntfyStatus + "/json?poll=1&since=1s").c_str())) {   // no message is created
      if (failedBefore) boxEvent(EV_NET_UP, failedBefore);
      netFailProbes = 0;                       // (netOk() also clears it)
      return;
    }
    netFailProbes++;
    if (netFailProbes == 1) boxEvent(EV_NET_DOWN, 0);
    if (netFailProbes == NET_HEAL_RECONNECT) {
      boxEvent(EV_HEAL_RECONNECT, 0);
      Serial.println(F("[heal] WiFi up but nothing gets through -- forcing a reconnect"));
      WiFi.disconnect();
      WiFi.begin(C.wifiSsid.c_str(), C.wifiPass.c_str());
      // Keep serviceWifi() from immediately tearing this reconnect down again.
      lastWifiAttempt = millis();
      wifiBackoffMs   = 15000;
    } else if (netFailProbes >= NET_HEAL_REBOOT) {
      selfHealReboot("self-heal: WiFi said connected but nothing got through for ~25 min");
    }
  } else {
    // NOTE: netFailProbes is deliberately NOT reset here -- the self-heal reconnect
    // itself drops WiFi briefly, and resetting would loop reconnects forever
    // without ever reaching the reboot. Only a real success (netOk) clears it.
    if (!wifiDownSinceMs) wifiDownSinceMs = millis();
    uint32_t limit = WIFI_DOWN_REBOOT_MS << (healStreak < 3 ? healStreak : 3);
    if (millis() - wifiDownSinceMs >= limit) {
      char why[80];
      snprintf(why, sizeof(why), "self-heal: WiFi down for %lu min", (unsigned long)(limit / 60000));
      selfHealReboot(why);
    }
  }
}

// ============================ SIZEUP HUB ================================
// A second, OPTIONAL destination. Off (no task, no sockets, no heap) until a hub
// url + key are stored. The crew page never goes through here: fireCallAlert()
// sends it as always and only afterwards hands a copy to hubAfterCrewAttempt().
//
// Threads: loop() builds events and copies them into the queue; the hub task
// (core 0, so it never takes CPU from loop() on core 1; priority 1, below WiFi,
// lwIP and the 5 ms ring sampler) does the network. They share only HubShared,
// under hubMux, by value -- no String and no client object crosses over.
// The hub task is NOT on the task watchdog on purpose: a watchdog reset takes the
// whole board with it, so a slow hub must never be able to cause one. It does no
// NVS writes and no Serial output.
static const uint32_t HUB_TASK_STACK  = 12288;   // TLS handshake + certificate verification
static const UBaseType_t HUB_TASK_PRIO = 1;
static const BaseType_t HUB_TASK_CORE = 0;
static const int32_t  HUB_CONNECT_MS  = 6000;
static const uint32_t HUB_ANSWER_MS   = 8000;
static const size_t   HUB_REQ_MAX     = 1536;   // headers: the longest url, key and Access values fit
static const size_t   HUB_RESP_MAX    = 8192;

struct HubConfig { HubUrl url; char key[160]; char cfId[128]; char cfSecret[160]; };
struct HubShared {                    // allocated only once a key is configured
  HubQ      q;
  HubConfig conf;                     // written by loop(), copied out by the task
  HubConfig txConf;                   // task only
  HubEvent  tx;                       // task only
  HubEvent  build;                    // loop only: event being queued
  HubEvent  back;                     // loop only: event being handed back
  char      json[HUB_JSON_MAX];       // task only
  char      req[HUB_REQ_MAX];         // task only
  char      resp[HUB_RESP_MAX];       // task only
  char      bye[3500];                // loop only: messages sent together before a restart
};
static HubShared*        hubS = nullptr;
static SemaphoreHandle_t hubMux = nullptr;
static TaskHandle_t      hubTask = nullptr;
static volatile bool     hubEnabled = false;      // configured, not tripped, task running
static bool              hubTripped = false;      // turned itself off (persisted)
static volatile uint32_t hubStackFree = 0;
static uint32_t          hubHeapFree = 0, hubHeapBlock = 0;   // INTERNAL RAM, refreshed by loop()
static uint32_t          hubHbSeq = 0, hubLastHbMs = 0;
static bool              hubBootSent = false;
RTC_NOINIT_ATTR static HubGuard hubGuardRtc;

static bool hubLock()    { return hubMux && xSemaphoreTake(hubMux, pdMS_TO_TICKS(50)) == pdTRUE; }
static void hubUnlock()  { xSemaphoreGive(hubMux); }

// A crew page is pending or in flight (status events wait).
static bool hubCrewBusy() {
  return *(volatile bool*)&callPending
      || *(volatile uint32_t*)&ringPagesPending != 0
      || (savedCallEpoch != 0 && !*(volatile bool*)&savedCallChecked);
}

// May a STATUS message be offered to the hub? Not around a restart or an OTA.
static bool hubRoutable() {
  return hubEnabled && !g_onProbation && !pendingRebootMs && !otaInProgress && otaState == PULL_OTA_IDLE;
}

static void hubHeapRefresh() {
  hubHeapFree  = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  hubHeapBlock = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

// loop() only. Reads cached heap figures: it runs right after a crew send.
static void hubFillEvent(HubEvent& e, uint8_t type, const char* code, const char* title,
                         const char* body, const char* prio, const char* tags) {
  memset(&e, 0, sizeof(e));
  e.type = type;
  hubCopy(e.code,  sizeof(e.code),  code);
  hubCopy(e.title, sizeof(e.title), title);
  hubCopy(e.text,  sizeof(e.text),  body);
  hubCopy(e.prio,  sizeof(e.prio),  prio);
  hubCopy(e.tags,  sizeof(e.tags),  tags);
  e.atMs = millis();
  time_t now = time(nullptr);
  e.epoch = now > TIME_VALID_EPOCH ? (uint32_t)now : 0;
  HubStatus& s = e.st;
  hubCopy(s.version, sizeof(s.version), FW_VERSION);
  s.upS   = millis() / 1000;
  s.boots = bootCount;
  s.seq   = hubHbSeq;
  s.armed = ringDet.armed;
  const bool low = digitalRead(RING_PIN) == LOW;
  s.line  = (low && lineLowSinceMs && millis() - lineLowSinceMs >= LINE_STUCK_MS) ? 2 : (low ? 1 : 0);
  s.rssi  = WiFi.status() == WL_CONNECTED ? (int16_t)WiFi.RSSI() : 0;
  s.wifiDrops   = wifiDrops;
  s.heap        = hubHeapFree;
  s.heapBlock   = hubHeapBlock;
  s.rings       = ringCount;
  s.ignored     = ignoredActivity;
  s.ringPattern = C.ringMode == RD_MODE_PATTERN;
  s.ringMinMs   = C.ringMinMs;
  s.ntfyOk      = !ntfyRefusedSinceMs;
}

// Queue a status event. false = the hub did not take it on; send it the old way.
static bool hubPost(uint8_t type, const char* code, const char* title, const char* body,
                    const char* prio, const char* tags, uint8_t kind) {
  if (!hubEnabled) return false;
  HubEvent& e = hubS->build;
  hubFillEvent(e, type, code, title, body, prio, tags);
  if (!hubLock()) return false;
  const bool ok = hubOffer(hubS->q, e, kind, millis());
  hubUnlock();
  return ok;
}

// Called by fireCallAlert() right after each crew send has ENDED (sent or
// failed). Queues the ring once per call. Copies only: no network, no NVS.
static void hubAfterCrewAttempt(bool simulated, const char* title, const char* body) {
  if (!hubEnabled) return;
  static bool     queued = false, queuedSim = false;
  static uint32_t queuedCall = 0;
  if (queued && queuedCall == callDetectedMs && queuedSim == simulated) return;   // a retry
  queued = true; queuedCall = callDetectedMs; queuedSim = simulated;
  HubEvent& e = hubS->build;
  hubFillEvent(e, HUB_RING, "", title, body, "", "");
  e.test  = simulated;
  e.epoch = callRingEpoch;                        // the second the crew message names
  e.atMs  = callDetectedMs;
  if (!simulated && callRestoredEpoch > 1) {      // rang before the restart
    time_t now = time(nullptr);
    if (now > TIME_VALID_EPOCH && (uint32_t)now >= callRestoredEpoch)
      e.atMs = millis() - ((uint32_t)now - callRestoredEpoch) * 1000UL;
  }
  if (!hubLock()) return;
  hubOffer(hubS->q, e, HUB_K_RING, millis());
  hubUnlock();
}

// May the ntfy heartbeat be skipped? Never while ntfy is refusing us: that
// heartbeat is one of the few sends that notices ntfy has started working again.
static bool hubHeartbeatCovers() {
  if (!hubEnabled || ntfyRefusedSinceMs || !hubLock()) return false;
  const bool fresh = hubHeartbeatFresh(hubS->q, millis());
  hubUnlock();
  return fresh;
}

// ------------------------------------------------------------ the hub task
// Give up a STATUS post between steps when a crew page or a ring needs the room.
static bool hubShouldYield() {
  if (hubCrewBusy()) return true;
  if (!hubLock()) return false;
  const bool ring = hubRingWaiting(hubS->q);
  hubUnlock();
  return ring;
}

// One POST of hubS->tx. Returns the HTTP status or a HUB_ERR_*.
static int hubSendOne(bool ring, uint32_t failedSoFar, bool* answerOk) {
  HubShared& h = *hubS;
  const HubConfig& c = h.txConf;
  *answerOk = false;

  // Resolve with lwIP's thread-safe call, not Network.hostByName(), which keeps
  // unlocked static state that the crew page's own lookup uses.
  struct addrinfo hints = {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo* found = nullptr;
  if (lwip_getaddrinfo(c.url.host, nullptr, &hints, &found) != 0 || !found) return HUB_ERR_CONNECT;
  const IPAddress ip((uint32_t)((struct sockaddr_in*)found->ai_addr)->sin_addr.s_addr);
  lwip_freeaddrinfo(found);

  WiFiClientSecure client;
  client.setHandshakeTimeout(TLS_HANDSHAKE_TIMEOUT_S);
  client.setConnectionTimeout(HUB_CONNECT_MS);
  // VERIFIED against the pinned roots and the host name. There is no insecure fallback.
  if (!client.connect(ip, c.url.port, c.url.host, HUB_ROOT_CAS, nullptr, nullptr)) {
    char err[8];
    return client.lastError(err, sizeof(err)) == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED ? HUB_ERR_CERT : HUB_ERR_CONNECT;
  }
  const time_t now = time(nullptr);
  if (now > TIME_VALID_EPOCH) {               // dates: mbedTLS on this core does not check them
    const mbedtls_x509_crt* crt = client.getPeerCertificate();
    if (!crt || !hubCertDatesOk((uint32_t)now,
          hubCivilSeconds(crt->valid_from.year, crt->valid_from.mon, crt->valid_from.day,
                          crt->valid_from.hour, crt->valid_from.min, crt->valid_from.sec),
          hubCivilSeconds(crt->valid_to.year, crt->valid_to.mon, crt->valid_to.day,
                          crt->valid_to.hour, crt->valid_to.min, crt->valid_to.sec))) {
      client.stop();
      return HUB_ERR_CERT;
    }
  }
  if (!ring && hubShouldYield()) { client.stop(); return HUB_ERR_YIELD; }

  const size_t len = hubBuildJson(h.json, sizeof(h.json), h.tx, millis(), failedSoFar);
  if (!len) { client.stop(); return 400; }    // cannot be built: drop it, as the hub would
  char host[sizeof(c.url.host) + 8];
  if (c.url.port == 443) snprintf(host, sizeof(host), "%s", c.url.host);
  else                   snprintf(host, sizeof(host), "%s:%u", c.url.host, (unsigned)c.url.port);
  const bool access = c.cfId[0] && c.cfSecret[0];
  const int n = snprintf(h.req, sizeof(h.req),
    "POST %s/api/station/tapout/events HTTP/1.1\r\n"
    "Host: %s\r\n"
    "User-Agent: tapout/%s\r\n"
    "Authorization: Bearer %s\r\n"
    "%s%s%s%s%s%s"
    "Content-Type: application/json\r\n"
    "Accept-Encoding: identity\r\n"
    "Content-Length: %u\r\n"
    "Connection: close\r\n\r\n",
    c.url.base, host, FW_VERSION, c.key,
    access ? "CF-Access-Client-Id: " : "", access ? c.cfId : "", access ? "\r\n" : "",
    access ? "CF-Access-Client-Secret: " : "", access ? c.cfSecret : "", access ? "\r\n" : "",
    (unsigned)len);
  if (n < 0 || (size_t)n >= sizeof(h.req)) { client.stop(); return HUB_ERR_IO; }
  if (client.write((const uint8_t*)h.req, (size_t)n) != (size_t)n
      || client.write((const uint8_t*)h.json, len) != len) { client.stop(); return HUB_ERR_IO; }

  char id[24];
  hubFormatId(id, sizeof(id), h.tx.boot, h.tx.num);
  size_t got = 0;
  int code = HUB_ERR_IO;
  const uint32_t start = millis();
  // One deadline for the whole answer. No redirect is ever followed: anything
  // that is not an acknowledged 200 is a failure.
  while (millis() - start < HUB_ANSWER_MS && got < sizeof(h.resp) - 1) {
    const int avail = client.available();
    if (avail > 0) {
      const size_t room = sizeof(h.resp) - 1 - got;
      const int r = client.read((uint8_t*)h.resp + got, (size_t)avail < room ? (size_t)avail : room);
      if (r <= 0) break;
      got = hubDropHeaders(h.resp, got + (size_t)r);
      h.resp[got] = 0;
      code = hubHttpStatus(h.resp, got);
      if (code > 0 && code != 200) break;
      if (code == 200 && hubAnswerOk(h.resp, got, id)) { *answerOk = true; break; }
    } else if (!client.connected()) {
      break;
    } else {
      vTaskDelay(pdMS_TO_TICKS(10));
    }
    if (!ring && hubShouldYield()) { code = HUB_ERR_YIELD; break; }
  }
  client.stop();
  return code;
}

static void hubTaskFn(void*) {
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(100));
    if (!hubEnabled) continue;
    HubCond cond;
    cond.linkUp   = WiFi.status() == WL_CONNECTED;
    cond.crewBusy = hubCrewBusy();
    cond.hold     = g_onProbation || otaState != PULL_OTA_IDLE || otaInProgress;   // the OTA trial never depends on us
    if (!hubLock()) continue;
    const int i = hubPick(hubS->q, cond, millis());
    bool ring = false;
    uint32_t num = 0, failed = 0;
    if (i >= 0) {
      hubS->tx = hubS->q.e[i].ev;
      hubS->txConf = hubS->conf;
      ring = hubS->q.e[i].kind == HUB_K_RING;
      num = hubS->tx.num;
      failed = hubS->q.failed;
      hubSending(hubS->q, i);
    }
    hubUnlock();
    if (i < 0) continue;

    bool answerOk = false;
    int result = HUB_ERR_HEAP;
    // Only connect if the crew page's own TLS handshake would still have room.
    if (hubHeapOk(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                  heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)))
      result = hubSendOne(ring, failed, &answerOk);

    while (!hubLock()) vTaskDelay(1);
    if (hubS->q.e[i].ev.num == num) hubResult(hubS->q, i, result, answerOk, millis());
    hubUnlock();
    hubStackFree = uxTaskGetStackHighWaterMark(nullptr);
  }
}

// ------------------------------------------------------------ settings
// Read the hub settings from NVS and turn the hub on or off. loop() task only.
static void hubApplyConfig() {
  if (inSetupMode) return;
  char url[240] = "", key[160] = "", cfId[128] = "", cfSecret[160] = "";
  cfg.begin("fhacfg", /*readOnly=*/true);
  if (cfg.isKey("hub_url"))       cfg.getString("hub_url", url, sizeof(url));
  if (cfg.isKey("hub_key"))       cfg.getString("hub_key", key, sizeof(key));
  if (cfg.isKey("hub_cf_id"))     cfg.getString("hub_cf_id", cfId, sizeof(cfId));
  if (cfg.isKey("hub_cf_secret")) cfg.getString("hub_cf_secret", cfSecret, sizeof(cfSecret));
  hubTripped = cfg.isKey("hub_tripped") && cfg.getBool("hub_tripped", false);
  cfg.end();

  HubConfig next;
  memset(&next, 0, sizeof(next));
  const bool want = !hubTripped && hubParseUrl(url, &next.url) && hubHeaderValueOk(key, sizeof(next.key) - 1);
  if (!want) {
    hubEnabled = false;                       // the task (if any) idles; queued status goes back to ntfy
    return;
  }
  hubCopy(next.key, sizeof(next.key), key);
  if (hubHeaderValueOk(cfId, sizeof(next.cfId) - 1))         hubCopy(next.cfId, sizeof(next.cfId), cfId);
  if (hubHeaderValueOk(cfSecret, sizeof(next.cfSecret) - 1)) hubCopy(next.cfSecret, sizeof(next.cfSecret), cfSecret);

  if (!hubS) {                                // first time: PSRAM, so internal RAM stays for TLS
    hubMux = xSemaphoreCreateMutex();
    void* mem = heap_caps_malloc(sizeof(HubShared), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!mem) mem = malloc(sizeof(HubShared));
    if (!hubMux || !mem) { free(mem); return; }
    memset(mem, 0, sizeof(HubShared));
    hubS = (HubShared*)mem;
    // Unique per boot even if esp_random() repeats before the radio is up: a
    // repeated id would make the hub drop a ring as a duplicate.
    hubInit(hubS->q, esp_random() ^ (bootCount * 0x9E3779B1u));
  }
  if (!hubLock()) return;
  hubS->conf = next;
  hubClearBackoff(hubS->q);
  hubUnlock();
  hubHeapRefresh();
  if (!hubTask && xTaskCreatePinnedToCore(hubTaskFn, "hub", HUB_TASK_STACK, nullptr, HUB_TASK_PRIO,
                                          &hubTask, HUB_TASK_CORE) != pdPASS) {
    hubTask = nullptr;
    hubEnabled = false;
    return;
  }
  hubEnabled = true;
  hubGuardRun(hubGuardRtc, true, 0);
}

static bool hubStoreField(const char* arg, size_t maxLen, bool isUrl) {
  if (!server.hasArg(arg)) return false;
  const String v = server.arg(arg);
  if (!v.length()) {                                     // blank = clear (turns the hub off)
    if (!cfg.isKey(arg)) return false;
    cfg.remove(arg);
    return true;
  }
  HubUrl u;
  if (isUrl ? (v.length() > maxLen || !hubParseUrl(v.c_str(), &u)) : !hubHeaderValueOk(v.c_str(), maxLen)) {
    hubProvisionError = isUrl ? "hub_url must be https://host[:port][/path]"
                              : "a hub key or Access value has a space or bad character; not stored";
    return false;
  }
  cfg.putString(arg, v);
  return true;
}

static bool hubSupplied(const char* arg, size_t maxLen) {
  return server.hasArg(arg) && hubHeaderValueOk(server.arg(arg).c_str(), maxLen);
}

// A new hub_url removes the stored key and Access values this request does not
// replace, BEFORE the url is written (a power cut between cannot pair them).
static bool hubDropCredsForNewUrl() {
  if (!server.hasArg("hub_url")) return false;
  const String v = server.arg("hub_url");
  HubUrl u;
  if (v.length() && (v.length() > 239 || !hubParseUrl(v.c_str(), &u))) return false;   // refused: nothing changes
  char old[240] = "";
  if (cfg.isKey("hub_url")) cfg.getString("hub_url", old, sizeof(old));
  const uint8_t drop = hubCredsToDrop(old, v.c_str(),
                                      hubSupplied("hub_key", sizeof(HubConfig::key) - 1),
                                      hubSupplied("hub_cf_id", sizeof(HubConfig::cfId) - 1),
                                      hubSupplied("hub_cf_secret", sizeof(HubConfig::cfSecret) - 1));
  bool removed = false;
  if ((drop & HUB_DROP_KEY)       && cfg.isKey("hub_key"))       { cfg.remove("hub_key");       removed = true; }
  if ((drop & HUB_DROP_CF_ID)     && cfg.isKey("hub_cf_id"))     { cfg.remove("hub_cf_id");     removed = true; }
  if ((drop & HUB_DROP_CF_SECRET) && cfg.isKey("hub_cf_secret")) { cfg.remove("hub_cf_secret"); removed = true; }
  if (removed) hubProvisionNote = "hub_url changed: the stored hub key and Access values not sent with it "
                                  "were removed; send them again";
  return removed;
}

// Part of provisionFromArgs(); cfg is open read-write. true = something changed.
static bool hubProvisionFields() {
  hubProvisionError = nullptr;
  hubProvisionNote  = nullptr;
  if (server.hasArg("hub_clear") && server.arg("hub_clear") == "1") {
    static const char* const keys[] = { "hub_url", "hub_key", "hub_cf_id", "hub_cf_secret", "hub_tripped" };
    for (const char* k : keys) if (cfg.isKey(k)) cfg.remove(k);
    return true;
  }
  bool changed = hubDropCredsForNewUrl();
  changed |= hubStoreField("hub_url", 239, true);
  const bool keyChanged = hubStoreField("hub_key", sizeof(HubConfig::key) - 1, false);
  changed |= keyChanged;
  changed |= hubStoreField("hub_cf_id", sizeof(HubConfig::cfId) - 1, false);
  changed |= hubStoreField("hub_cf_secret", sizeof(HubConfig::cfSecret) - 1, false);
  if (keyChanged && server.arg("hub_key").length()) {    // a key provisioned again re-arms a tripped hub
    if (cfg.isKey("hub_tripped")) cfg.remove("hub_tripped");
    hubGuardReset(hubGuardRtc);
  }
  return changed;
}

// ------------------------------------------------------------ restart guard
static void hubBootGuard() {
  const bool unexpected = bootReason == ESP_RST_PANIC || bootReason == ESP_RST_TASK_WDT
                       || bootReason == ESP_RST_INT_WDT || bootReason == ESP_RST_WDT
                       || bootReason == ESP_RST_CPU_LOCKUP;    // brownout / power are not the firmware's fault
  if (!hubGuardBoot(hubGuardRtc, unexpected)) return;
  cfg.begin("fhacfg", /*readOnly=*/false);
  cfg.putBool("hub_tripped", true);
  cfg.end();
  hubGuardReset(hubGuardRtc);
  logStatus("Hub sending turned OFF",                 // hubEnabled is still false: this goes to ntfy
            "The device restarted unexpectedly twice within 30 min with the sizeup hub on, so it turned "
            "the hub part off. Crew alerts are unaffected. Provision hub_key again to turn it back on.",
            "high", "warning");
}

static void hubServiceGuard() {
  static uint32_t lastMs = 0;
  if (!hubS || millis() - lastMs < 10000) return;
  lastMs = millis();
  hubGuardRun(hubGuardRtc, hubEnabled, 10);
}

// ------------------------------------------------------------ loop() side
static void serviceHub() {
  if (!hubS) return;
  static uint32_t heapAtMs = 0;
  if (millis() - heapAtMs >= 2000) { heapAtMs = millis(); hubHeapRefresh(); }

  if (hubRoutable() && WiFi.status() == WL_CONNECTED) {
    if (!hubBootSent) hubBootSent = hubPost(HUB_BOOT, "", "Tapout started", "", "", "", HUB_K_BOOT);
    if (!hubLastHbMs || millis() - hubLastHbMs >= HUB_HB_PERIOD_MS) {
      hubLastHbMs = millis() ? millis() : 1;
      hubHbSeq++;
      hubPost(HUB_HEARTBEAT, "", "Tapout heartbeat", "", "", "", HUB_K_HEARTBEAT);
    }
  }

  uint8_t kind = 0;
  if (!hubLock()) return;
  const HubHandBack what = hubTake(hubS->q, millis(), hubCrewBusy(), !hubEnabled, &hubS->back, &kind);
  hubUnlock();

  const HubEvent& e = hubS->back;
  if (what == HUB_ACCEPTED) {
    if (kind == HUB_K_RESTART) { hubRestartWaiting = false; restartReported = true; onlineAnnounced = true; }
    if (kind == HUB_K_CRASH)   { hubCrashWaiting = false; esp_core_dump_image_erase(); crashPending = false; }
  } else if (what == HUB_USE_NTFY) {
    if (kind == HUB_K_LOG)     logStatusNtfy(e.title, e.text, e.prio, e.tags, e.atMs, e.epoch);
    if (kind == HUB_K_RESTART) { hubRestartWaiting = false; hubRestartViaNtfy = true; restartTryMs = 0; }
    if (kind == HUB_K_CRASH)   { hubCrashWaiting = false; hubCrashViaNtfy = true; crashTryMs = 0; }
  }
}

// Before a requested restart: what still waits for the hub and owes ntfy goes
// there in ONE send (the queue is RAM only). true = a send was made, so the
// caller comes round again and re-checks for a call before restarting.
static bool hubFlushForRestart() {
  if (!hubS || WiFi.status() != WL_CONNECTED || hubCrewBusy() || !hubLock()) return false;
  bool high = false;
  const int n = hubDrainOwed(hubS->q, hubS->bye, sizeof(hubS->bye), &high);
  hubUnlock();
  if (!n) return false;
  esp_task_wdt_reset();
  sendNtfy(C.ntfyStatus.c_str(), "Messages before restart", hubS->bye,
           high ? "high" : "default", "arrows_counterclockwise");
  return true;
}

// ------------------------------------------------------------ status page
// No secrets: no url, no key, no Access values.
static HubView hubView() {
  HubView v = {};
  if (hubS && hubLock()) {
    const HubQ& q = hubS->q;
    v.everTaken = q.everTaken;
    v.takenAgoS = q.everTaken ? (millis() - q.takenMs) / 1000 : 0;
    v.failed = q.failed; v.dropped = q.dropped;
    v.lastError = q.lastError; v.waiting = hubWaitingCount(q);
    hubUnlock();
  }
  return v;
}

static String hubWebSummary() {
  if (hubTripped) return F("<span class='pill bad'>OFF</span> turned itself off after repeated restarts; "
                           "provision hub_key again");
  if (!hubEnabled) return F("off");
  const HubView v = hubView();
  char err[48];
  hubErrorText(v.lastError, err, sizeof(err));
  String s = F("on &mdash; last accepted ");
  if (v.everTaken) { s += v.takenAgoS; s += F(" s ago"); } else s += F("never");
  s += F(", failures "); s += v.failed;
  if (err[0]) { s += F(", last error: "); s += err; }
  return s;
}

static void hubStatusJson() {
  const HubView v = hubView();
  char err[48];
  hubErrorText(v.lastError, err, sizeof(err));
  server.sendContent(String(F(",\"hub\":{\"on\":")) + (hubEnabled ? "true" : "false")
                     + F(",\"tripped\":") + (hubTripped ? "true" : "false"));
  if (hubS) {
    server.sendContent(String(F(",\"last_accepted_ms_ago\":"))
                       + (v.everTaken ? String((unsigned long)v.takenAgoS * 1000UL) : String(F("null"))));
    server.sendContent(String(F(",\"last_error\":\"")) + err + F("\",\"failed\":") + String((unsigned long)v.failed)
                       + F(",\"dropped\":") + String((unsigned long)v.dropped) + F(",\"waiting\":") + String(v.waiting));
    server.sendContent(String(F(",\"task_stack_free\":")) + String((unsigned long)hubStackFree));
  }
  server.sendContent(F("}"));
}

// ============================ SETUP =====================================
void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println();
  Serial.println(F("[boot] Tapout starting..."));

  // ---- RAIL B: if we just booted a freshly-flashed image, start the 60 s
  //      health trial NOW and mark this version failed until it passes. FIRST,
  //      so that nothing newer than this can crash before it is recorded. ----
  otaCheckProbationOnBoot();

  // ---- Boot diagnostics: reset reason + persistent boot counter ----------
  bootReason   = esp_reset_reason();
  gResetReason = resetReasonToStr(bootReason);
  bootPrefs.begin("fha", false);
  bootCount = bootPrefs.getUInt("boots", 0) + 1;
  bootPrefs.putUInt("boots", bootCount);
  realCallsDelivered = bootPrefs.getUInt("realcalls", 0);   // lifetime real CALLs
  bootPrefs.end();
  Serial.printf("[boot] boot #%lu, last reset: %s\n",
                (unsigned long)bootCount, gResetReason);

  // ---- RAIL C: a committed update that keeps crashing goes back ----------
  otaWatchAtBoot();

  // ---- Persistent ring log (restore history across reboot/brownout) ------
  loadRingLog();

  // ---- Black box: load what the previous boot left, start this boot's record
  boxBoot();

  // ---- Runtime config from NVS (secrets live here, not in the image) -----
  loadConfig();
  applyRingConfig();            // ring mode / min length from NVS (before the sampler starts)

  // RGB LED
  pinMode(LED_RED, OUTPUT);
  pinMode(LED_GREEN, OUTPUT);
  pinMode(LED_BLUE, OUTPUT);
  ledOff();
  statusBoot();

  // Ring input: idle HIGH, ELK-930 pulls LOW during a ring.
  pinMode(RING_PIN, INPUT_PULLUP);
  delay(50);   // let the internal pull-up settle before any read (avoids a transient-LOW false alarm)
  startRingSampler();           // 5 ms D4 sampler (arms after 3 s idle; see ring_detect.h)
  // No boot-time D4 read here: serviceStuckLine() monitors continuously and only
  // warns if the line stays active past LINE_STUCK_MS, so a brief startup transient
  // never false-fires and a genuinely stuck line is caught at boot OR any time after.

  // ---- Hardware watchdog -------------------------------------------------
  // arduino-esp32 v3.x uses the struct-based API. The Arduino core may have
  // already initialized the TWDT, so reconfigure rather than assuming.
  esp_task_wdt_config_t wdtConfig = {
    .timeout_ms    = WDT_TIMEOUT_S * 1000,
    .idle_core_mask = 0,        // don't watch idle tasks
    .trigger_panic = true,      // reset the chip on timeout
  };
  if (esp_task_wdt_init(&wdtConfig) == ESP_ERR_INVALID_STATE) {
    esp_task_wdt_reconfigure(&wdtConfig);  // already running -> adjust timeout
  }
  esp_task_wdt_add(NULL);       // watch the loop task
  esp_task_wdt_reset();

  // ---- UNPROVISIONED? -> SoftAP setup portal (never brick) ---------------
  // No real WiFi config in NVS (fresh unit, or wifi_ssid still CHANGE-ME): bring
  // up the captive "tapout-setup" AP and serve the provisioning form. The ring
  // detector STAYS ARMED in this loop (handleRing runs); only ntfy delivery is
  // suppressed because there is no STA link. We never fall through to normal init;
  // a successful /save reboots into normal mode.
  if (!isProvisioned()) {
    startSetupPortal();
    Serial.println(F("[setup] portal up -- join WiFi 'tapout-setup', browse to 192.168.4.1"));
    uint32_t lastBlink = 0;
    bool blinkOn = false;
    for (;;) {
      esp_task_wdt_reset();              // keep the dog fed
      handleRing();                      // life-safety path stays live (delivery suppressed)
      server.handleClient();             // serve the form / handle /save (reboots on save)
      // DNS is async (AsyncUDP) -- do NOT poll dns.processNextRequest().
      // Distinct "NEEDS SETUP" signal: blinking WHITE -- unmistakable vs the
      // steady green (normal/idle) or yellow (error) used in running mode.
      if (millis() - lastBlink >= 400) {
        lastBlink = millis();
        blinkOn = !blinkOn;
        if (blinkOn) ledSet(true, true, true); else ledOff();
      }
      delay(5);
    }
  }

  // ---- sizeup hub: nothing happens here unless a hub key is stored --------
  hubBootGuard();
  hubApplyConfig();

  // ---- WiFi --------------------------------------------------------------
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);         // keep radio responsive; this is mains-powered
  WiFi.setHostname("tapout");  // identifiable in DHCP/firewall lists
  WiFi.begin(C.wifiSsid.c_str(), C.wifiPass.c_str());
  Serial.print(F("[wifi] connecting"));
  uint32_t start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 20000) {
    delay(250);
    Serial.print('.');
    esp_task_wdt_reset();
  }
  Serial.println();

  // ---- Time sync (non-blocking; SNTP runs in the background and self-retries
  //      forever, including across WiFi drops). Needs OUTBOUND UDP 123. If the
  //      port stays blocked the clock simply never syncs and timestamps fall
  //      back to uptime -- nothing blocks, ring alerting is unaffected. -------
  configTzTime(C.tz.c_str(), C.ntp1.c_str(), C.ntp2.c_str(), C.ntp3.c_str());
  Serial.println(F("[time] SNTP started (non-blocking)"));

  // ---- Web server (safe to begin regardless of WiFi state; no clients until
  //      the link is up AND inbound TCP 80 is allowed on the IoT VLAN) -------
  server.on("/",            HTTP_GET,  handleRoot);
  server.on("/status.json", HTTP_GET,  handleStatusJson);
  server.on("/send-test",   HTTP_POST, handleSendTest);
  server.on("/simulate-ring", HTTP_POST, handleSimulateRing);
  server.on("/reboot",      HTTP_POST, handleReboot);
  // MIGRATION endpoint: re-provision NVS secrets over the network (authed,
  // write-only). Lets the already-deployed unit move to NVS-backed secrets
  // WITHOUT a trip into SoftAP. Optional ?reboot=1 (or reboot=1 field) reboots
  // after replying so the new config takes effect.
  server.on("/provision",   HTTP_POST, [](){
    if (!requireAuth()) return;               // fail-closed on CHANGE-ME web_pass
    provisionFromArgs();
    String out = F("{\"ok\":true");
    if (hubProvisionError) { out += F(",\"hub_error\":\""); out += hubProvisionError; out += '"'; }
    if (hubProvisionNote)  { out += F(",\"hub_note\":\"");  out += hubProvisionNote;  out += '"'; }
    server.send(200, "application/json", out + "}");
    if (server.arg("reboot") == "1") {                 // reuse deferred reboot
      strncpy(pendingRebootWhy, "settings changed via /provision", sizeof(pendingRebootWhy) - 1);
      pendingRebootMs = millis() + 600;
    }
  });
  server.on("/check-ota",   HTTP_POST, handleCheckOta);   // manual OTA trigger + gate diagnosis
  server.on("/blackbox.json", HTTP_GET, handleBlackBoxJson); // recorder + crash summary (no ntfy needed)
  server.onNotFound(handleNotFound);
  server.begin();
  Serial.println(F("[web] status server on :80"));

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print(F("[wifi] connected, IP="));
    Serial.println(WiFi.localIP());
    statusConnected();
    armNetworkServices();       // arm OTA + advertise mDNS once WiFi is up
    announceOnlineOnce();       // boot test ping (boot count + reset reason)
  } else {
    Serial.println(F("[wifi] initial connect FAILED -- will retry in loop"));
    statusError();
  }

  lastHeartbeatMs = 0;          // first beat as soon as WiFi is up (then on the period)
  lastHeapCheckMs = millis();   // start the heap-check timer from boot
}

// ============================ LOOP ======================================
void loop() {
  esp_task_wdt_reset();         // feed the dog every pass (always first)

  // Sample the ring line FIRST -- before WiFi reconnects, TLS sends, or OTA --
  // so an active edge is never missed while a network subsystem briefly stalls.
  // (serviceWifi() is now non-blocking and ntfy sends are short, but ring still
  //  gets unconditional priority on every pass.)
  handleRing();                 // THE WHOLE POINT -- runs every pass, unconditional

  // Cheap UDP poll when idle; during an actual upload it blocks internally with
  // the WDT detached (see setupOTA), so the loop body below simply pauses for
  // the attended ~10-20 s flash -- the hard-wired bell remains primary.
  ArduinoOTA.handle();

  serviceWifi();                // non-blocking reconnect w/ backoff
  serviceCallQueue();           // retry an undelivered CALL alert (never lost) -- always runs

  // Each of the services below may do ONE blocking TLS send (up to ~18 s when the
  // network is bad). v2.0.13 ran them back-to-back with the watchdog fed only
  // at the top of the pass and inside each send: when several came due in the
  // same pass -- which sustained refusals (ntfy 429) guarantee -- one pass ran
  // past the 30 s task watchdog and the board reset (boots #53/#54/#55 on
  // 2026-10-29, each preceded by a 429 streak). Now: feed the watchdog BEFORE
  // each one, and once a pass has spent LOOP_SEND_BUDGET_MS in these optional
  // services, stop and let the next pass continue -- the ring sampler and the
  // crew-alert retry never wait behind a backlog of status chatter.
  {
    static const uint32_t LOOP_SEND_BUDGET_MS = 12000;
    const uint32_t passStart = millis();
    typedef void (*Svc)();
    static const Svc optional[] = {
      handleHeartbeat,            // 6-hourly "still alive" ping (or 10-min on a dedicated topic)
      serviceStuckLine,           // continuous detector "stuck active" monitor
      serviceCredWarn,            // one-shot default-password warning
      serviceHeapCheck,           // low-heap canary (throttled)
      serviceIgnoredActivity,     // STATUS note for non-ring line activity (throttled)
      serviceArmCheck,            // STATUS warning if ring detection never armed
      serviceSavedCall,           // re-send a real call saved before a restart (before STATUS reports)
      serviceExpiredNote,         // log a pre-alert dropped as stale (> 2 min)
      serviceStatusLog,           // resend queued STATUS logs once the network is back (not health checks)
      serviceHub,                 // hub heartbeat + hand back what the hub did not take (no-op without a key)
      serviceRestartReport,       // once per boot: why it restarted + what it looked like before
      serviceCrashReport,         // once: summary of a saved crash dump
      serviceBlackBox,            // checkpoints, WiFi events, connectivity probe, self-heal
      serviceDeadman,             // external check-in, withheld when degraded (opt-in)
    };
    static uint8_t next = 0;      // round-robin so a budget cut never starves the same tail every pass
    for (uint8_t n = 0; n < sizeof(optional) / sizeof(optional[0]); n++) {
      esp_task_wdt_reset();
      optional[next]();
      next = (next + 1) % (sizeof(optional) / sizeof(optional[0]));
      if (millis() - passStart >= LOOP_SEND_BUDGET_MS) break;   // resume from `next` on the next pass
    }
  }
  esp_task_wdt_reset();
  hubServiceGuard();            // restart guard bookkeeping (RAM only)
  server.handleClient();        // serve status page / json / actions (fast)

  // ---- RAIL B: commit or roll back a freshly-flashed image on probation ----
  otaServiceProbation();        // no-op unless we booted PENDING_VERIFY
  otaWatchService();            // crash watch after an update (no-op otherwise)

  // ---- Signed pull-OTA scheduler: check the GitHub manifest on a cadence ----
  // Gated by otaEnabledAndSafe() (enabled + provisioned + real signing key) AND
  // otaSafeToStart() (no call pending/active, WiFi solid, heap OK, rollback slot
  // available). A check that finds + verifies a newer signed image reboots into
  // a 60 s trial; anything unsafe/unsigned is a no-op. NEVER starves handleRing().
  if (millis() - lastOtaCheckMs >= C.otaIntervalMin * 60000UL) {
    lastOtaCheckMs = millis();
    if (otaEnabledAndSafe() && otaSafeToStart()) otaCheckManifest();
  }

  // Non-blocking red-LED hold release after a ring.
  if (ringLedUntil && (int32_t)(millis() - ringLedUntil) >= 0) {
    ringLedUntil = 0;
    if (WiFi.status() == WL_CONNECTED) statusConnected(); else statusError();
  }

  // Deferred reboot (/reboot, OTA staged) -- lets the HTTP reply flush first.
  if (pendingRebootMs && (int32_t)(millis() - pendingRebootMs) >= 0
      && !realCallInFlight()                   // hold while a real call is confirmed / being delivered
      && !g_onProbation                        // a restart during the trial would count as a failed update
      && !hubFlushForRestart()) {              // one send first; the call is checked again after it
    Serial.println(F("[web] reboot requested"));
    noteReboot(pendingRebootWhy);
    delay(50);
    ESP.restart();
  }

  delay(5);                     // gentle; ring bursts are ~2 s wide
}

// ---------------------- WiFi maintenance --------------------------------
static void serviceWifi() {
  static bool wasConnected = false;

  if (WiFi.status() == WL_CONNECTED) {
    if (!wasConnected) {                    // edge: the link just came up
      wasConnected = true;
      wifiBackoffMs = WIFI_BACKOFF_MIN_MS;  // healthy -> reset backoff
      Serial.print(F("[wifi] connected, IP="));
      Serial.println(WiFi.localIP());
      statusConnected();
    }
    armNetworkServices();                   // idempotent; arms OTA/mDNS if not yet
    announceOnlineOnce();                   // idempotent; sends the boot ping once
    return;
  }

  // Disconnected. Kick off a reconnect on the backoff schedule but DO NOT block
  // waiting for it -- the old 8 s busy-wait paused ring sampling for seconds on
  // every attempt, most damaging during a WiFi flap. WL_CONNECTED is detected on
  // a later loop pass instead, so handleRing() keeps running unimpeded.
  wasConnected = false;
  uint32_t now = millis();
  if (now - lastWifiAttempt < wifiBackoffMs) return;
  lastWifiAttempt = now;

  Serial.printf("[wifi] reconnecting (backoff=%lus)...\n", wifiBackoffMs / 1000);
  statusError();
  WiFi.disconnect();
  WiFi.begin(C.wifiSsid.c_str(), C.wifiPass.c_str());
  wifiBackoffMs = min(wifiBackoffMs * 2, WIFI_BACKOFF_MAX_MS);  // grow until it sticks
}

// ---------------------- Ring detection ----------------------------------
// D4 is sampled every 5 ms by an esp_timer (ringSample), NOT by loop(): loop()
// blocks for seconds at a time in TLS sends, and sampling there left holes that
// could hide or split real rings. ring_detect.h decides what is a ring (see the
// rules there). Detection arms only after the line has read idle 3 s since boot,
// so the D4 blip at boot / on a power replug can never page. Then:
//   ring_mode=single (default): page once ONE ring has lasted ring_min_ms -- the
//     station line may ring only once before the call rolls to dispatch.
//   ring_mode=pattern (opt-in): page only on a 2-ring pattern (single blips of
//     any length can't page; costs the 1st ring).
// Activity that doesn't page is reported on STATUS as ignored. The bell stays primary.
//
// Dedup (one call = one alert) is decided HERE, from continuous samples, so a slow
// CALL POST can't make the sampler miss the ringing and re-page the same call.
static void ringSample() {
  const bool low = (digitalRead(RING_PIN) == LOW);
  const uint32_t now = millis();
  portENTER_CRITICAL(&ringMux);
  const uint32_t burstsBefore = ringDet.burstsSeen;
  RdEvent ev = ringStep(&ringDet, low, now);

  // "Line active" for OTA gating + call dedup: >= 30 ms of activity (a lone 5 ms
  // glitch on a noisy line shouldn't hold off OTA or re-arming forever).
  if (low && ringDet.armed && ringDet.inBurst && now - ringDet.burstStart >= 30) lastRingActiveMs = now;
  if (!low && now - lastRingActiveMs >= RING_REARM_IDLE_MS) idleSinceAlert = true;

  if (ringDet.burstsSeen != burstsBefore && ringDet.lastBurstLen >= 30) {
    burstLog[burstLogHead] = { ringDet.lastBurstStart, ringDet.lastBurstLen };
    burstLogHead = (burstLogHead + 1) % BURSTLOG_N;
    if (burstLogCount < BURSTLOG_N) burstLogCount++;
  }

  if (ev == RD_RING) {
    // COOLDOWN_MS remains an absolute ceiling so a line that keeps ringing re-alerts.
    bool newCall = !everAlerted || idleSinceAlert || (now - lastAlertMs >= COOLDOWN_MS);
    if (newCall) {
      lastAlertMs    = now;
      everAlerted    = true;
      idleSinceAlert = false;
      ringPagesPending++;
      ringPageAtMs   = now;
    }
  } else if (ev == RD_IGNORED) {
    ignoredActivity++;
    ignoredPending++;
    lastIgnoredMs     = now;
    lastIgnoredLenMs  = ringDet.ignoredMs;
    lastIgnoredBursts = ringDet.ignoredBursts;
  } else if (ev == RD_GLITCH) {
    glitchCount++;
  }
  portEXIT_CRITICAL(&ringMux);
}

static void ringTimerCb(void*) { ringSample(); ringTicks = ringTicks + 1; }

// Push the configured ring mode / threshold into the detector (live; under the
// sampler's lock so a mode change can't land mid-step).
static void applyRingConfig() {
  portENTER_CRITICAL(&ringMux);
  ringDet.mode  = C.ringMode;
  ringDet.minMs = C.ringMinMs;
  portEXIT_CRITICAL(&ringMux);
}

// Start the 5 ms sampler. If the timer can't start, loop() samples inline
// (the pre-2.0.10 behaviour, still pattern-checked) and STATUS says so.
static void startRingSampler() {
  const esp_timer_create_args_t args = {
    .callback = ringTimerCb,
    .arg = nullptr,
    .dispatch_method = ESP_TIMER_TASK,
    .name = "ring",
    .skip_unhandled_events = true,
  };
  ringTimerOk = esp_timer_create(&args, &ringTimer) == ESP_OK
             && esp_timer_start_periodic(ringTimer, 5000) == ESP_OK;
  Serial.println(ringTimerOk ? F("[ring] 5 ms sampler running")
                             : F("[ring] sampler timer FAILED -- sampling from loop()"));
}

// loop()-side: hand confirmed calls to the alert pipeline. Cheap; call it often
// (loop, OTA download pump, setup portal).
static void handleRing() {
  if (!ringTimerOk) ringSample();
  uint32_t pages, at, ign;
  portENTER_CRITICAL(&ringMux);
  pages = ringPagesPending; ringPagesPending = 0;
  at    = ringPageAtMs;
  ign   = ignoredPending;   ignoredPending   = 0;
  portEXIT_CRITICAL(&ringMux);

  if (ign) {
    ignoredPingPending = true;
    Serial.println(F("[ring] ignored line activity (not a ring pattern)"));
  }
  if (pages) {
    ringDetectedAtMs = at;
    triggerRingPipeline(/*simulated=*/false);
  }
}

// True while a REAL call is confirmed but not yet handed to the pipeline, or still
// being delivered. Every intentional restart checks this first: a reboot wipes the
// RAM-only call latch AND the sampler's pending page, so the crew would never hear
// about that call (and the detector would have to re-arm and see 2 more rings).
static bool realCallInFlight() {
  handleRing();                         // hand any confirmed page to the pipeline first
  return callPending && !callSimulated;
}

// STATUS note (at most one ATTEMPT per IGNORED_PING_MS -- throttled on attempts,
// not successes, so an ntfy outage can't turn it into a send-every-loop storm)
// when line activity was ignored: a replug/brownout is visible without paging
// anyone, and a real call that somehow didn't match the pattern shows up too.
static void serviceIgnoredActivity() {
  if (!ignoredPingPending || WiFi.status() != WL_CONNECTED || callPending) return;
  if (lastIgnoredPingMs && millis() - lastIgnoredPingMs < IGNORED_PING_MS) return;
  lastIgnoredPingMs  = millis();
  ignoredPingPending = false;
  uint32_t lenMs, bursts, count, agoS;
  portENTER_CRITICAL(&ringMux);
  lenMs = lastIgnoredLenMs; bursts = lastIgnoredBursts; count = ignoredActivity;
  agoS = (millis() - lastIgnoredMs) / 1000;
  portEXIT_CRITICAL(&ringMux);
  char msg[360];
  snprintf(msg, sizeof(msg),
    "%lus ago the detector line was active (%lu burst%s, longest %lu.%lu s) without a ring "
    "pattern, so the crew was NOT paged. Usually a power/phone-cord replug or a brownout. "
    "If the station phone really rang then, report it: the detector may need tuning. "
    "Ignored since boot: %lu.",
    (unsigned long)agoS, (unsigned long)bursts, bursts == 1 ? "" : "s",
    (unsigned long)(lenMs / 1000), (unsigned long)((lenMs % 1000) / 100), (unsigned long)count);
  logStatus("Line activity ignored (not a ring)", msg, "default", "shield");
}

// Loud STATUS warning if detection hasn't armed a minute after boot (the line
// never read idle for 3 s straight): until it arms, a real call would NOT page.
// Attempt-throttled; re-arms the warning if it ever disarms again (it doesn't today).
static void serviceArmCheck() {
  static bool samplerWarned = false;
  if (!ringTimerOk && !samplerWarned && WiFi.status() == WL_CONNECTED) {
    samplerWarned = logStatus("Ring sampler degraded",
      "The 5 ms ring-sampling timer failed to start, so D4 is sampled from the main loop. "
      "Network sends can now hide or split rings. Reboot the device; report it if this repeats.",
      "high", "warning");
  }
  static uint32_t lastTryMs = 0;
  static bool     warned    = false;
  if (ringDet.armed) { warned = false; return; }
  if (warned || millis() < 60000 || WiFi.status() != WL_CONNECTED) return;
  if (lastTryMs && millis() - lastTryMs < 30UL * 60UL * 1000UL) return;
  lastTryMs = millis();
  if (logStatus("Ring detector NOT armed",
        "The detector line has not read idle for 3 s straight since boot, so ring detection "
        "is not armed and a call would NOT page. Check the ELK-930 and the phone cord. "
        "(The bell is unaffected.)", "high", "warning")) {
    warned = true;
  }
}

// Shared post-debounce pipeline for BOTH a real ring (handleRing) and the
// auth-gated /simulate-ring endpoint. Reusing the SAME code is the whole point:
// it proves the genuine record->latch->alert chain, not a parallel copy.
//
// CRITICAL dedup safety: the simulated path must NOT touch lastAlertMs,
// everAlerted, or lastRingActiveMs (those stay in ringSample's real branch),
// so a test can never suppress a subsequent REAL ring via cooldown/re-arm.
static void triggerRingPipeline(bool simulated) {
  uint32_t now = millis();

  Serial.println(simulated ? F("[sim] SIMULATED ring -> running real pipeline")
                           : F("[ring] RING DETECTED -> alerting"));
  statusRing();
  ringLedUntil = now + RING_LED_HOLD_MS;   // non-blocking red hold (loop releases)

  recordRing(simulated);                   // persist to NVS log (also resets WDT)
  if (!simulated) {
    boxSaveCall();                         // survives a restart until delivered
    if (savedCallEpoch && !savedCallChecked) {   // a call saved before the restart is superseded:
      savedCallChecked = true;                   // this ring already pages, don't page twice
      savedCallEpoch = 0;
    }
  }
  callRestoredEpoch = 0;                   // a fresh ring supersedes any restored one

  // Latch the call and fire immediately; serviceCallQueue() retries on failure
  // so a WiFi/ntfy blip can never silently drop a real call.
  callPending    = true;
  callSimulated  = simulated;
  callDetectedMs = simulated ? now : ringDetectedAtMs;   // real: when the pattern was confirmed
  callFirstFailCode = 0;
  callLastFailCode  = 0;
  callExpireMs   = callDetectedMs + CALL_STALE_MS;
  {
    time_t wall = time(nullptr);
    uint32_t backS = (now - callDetectedMs) / 1000;      // pattern confirmed slightly before this pass
    callRingEpoch = wall > TIME_VALID_EPOCH ? (uint32_t)(wall - backS) : 0;
  }
  callAttempts   = 0;
  esp_task_wdt_reset();                  // fresh 30 s window for the first send
  fireCallAlert(simulated);
  lastCallTryMs  = millis();             // retry gap counts from the END of this attempt
}

// ---------------------- Hourly heartbeat --------------------------------
static void handleHeartbeat() {
  if (lastHeartbeatMs && millis() - lastHeartbeatMs < HEARTBEAT_MS) return;
  if (WiFi.status() != WL_CONNECTED || callPending) return;   // never ahead of a crew alert
  // While the hub takes heartbeats this one goes once a day. A skip keeps the due
  // time, so the normal schedule resumes at once if the hub stops taking them.
  const bool covered = hubHeartbeatCovers();
  if (hubNtfyHeartbeatSkip(covered, lastHeartbeatMs, millis())) return;
  lastHeartbeatMs = millis();
  heartbeatSeq++;               // monotonic -> a gap reveals a missed beat
  const bool dedicated = hbDedicated();
  uint32_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
  char msg[512];
  if (dedicated) {
    // Compact 1-min beat: enough to see health trends when you do look.
    snprintf(msg, sizeof(msg),
             "seq %lu, up %s, %s, WiFi %d dBm (%u drops), heap %u KB (largest %u KB), rings %lu, "
             "ring mode %s%s, OTA: %s",
             (unsigned long)heartbeatSeq, fmtDuration(millis()).c_str(),
             ringDet.armed ? "armed" : "NOT ARMED", (int)WiFi.RSSI(), (unsigned)wifiDrops,
             (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)(largest / 1024), (unsigned long)ringCount,
             C.ringMode == RD_MODE_PATTERN ? "pattern" : "single", g_onProbation ? ", ON OTA TRIAL" : "",
             otaLastResult);
  } else {
    char ts[48];
    formatTimestamp(ts, sizeof(ts));
    snprintf(msg, sizeof(msg),
             "Ring detector still online (6-hourly check-in, seq %lu). %s. Rings since "
             "boot: %lu (ignored non-ring line activity: %lu). Free heap %u B, largest block %u B "
             "(low-water %u B). WiFi %d dBm, %u drops since boot.",
             (unsigned long)heartbeatSeq, ts, (unsigned long)ringCount, (unsigned long)ignoredActivity,
             (unsigned)ESP.getFreeHeap(), (unsigned)largest, (unsigned)esp_get_minimum_free_heap_size(),
             (int)WiFi.RSSI(), (unsigned)wifiDrops);
  }
  // Added at the END only (the hub parses the text above). INTERNAL RAM is what
  // TLS can use; the figures above include PSRAM.
  const size_t used = strlen(msg);
  snprintf(msg + used, sizeof(msg) - used, " Internal RAM free %u B, largest internal block %u B.%s",
           (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
           (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
           covered ? " Daily while the sizeup hub takes heartbeats." : "");
  // Health check, not a log: sent live or not at all (never queued/resent late).
  sendNtfy(dedicated ? C.ntfyHb.c_str() : C.ntfyStatus.c_str(), "Tapout heartbeat",
           msg, "min", "green_heart");
}

// ---------------------- ntfy notification -------------------------------
static bool sendNtfy(const char* url, const char* title, const char* message,
                     const char* priority, const char* tags) {
  if (!crewSendOpen && quotaHold()) {
    lastNtfyCode = 429;                    // treated as refused without spending a request
    return false;
  }
  if (!crewSendOpen && C.ntfyCall.length() && strcasecmp(url, C.ntfyCall.c_str()) == 0) {
    Serial.printf("[ntfy] REFUSED a non-alert message to the crew CALL topic: %s\n", title);
    return false;                        // crew channel = the standard ring alert only (see crewSendOpen)
  }
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println(F("[ntfy] skipped -- WiFi down"));
    return false;
  }

  WiFiClientSecure client;
  // TLS is INTENTIONALLY not certificate-validated here. Trade-off, deliberate:
  // the firewall already pins outbound 443 to ntfy.sh's single IP, and on this
  // unattended, safety-adjacent device a hard cert/CA pin that breaks on a
  // Let's Encrypt rotation would FAIL the CALL alert path CLOSED -- worse than
  // the residual MITM risk. Consequence: topic confidentiality depends on the
  // network path, so if you ever suspect the 443 path was tampered with, ROTATE
  // the ntfy topics (NTFY_*_URL). To opt into pinning instead, replace the
  // setInsecure() call below with client.setCACert(<ISRG Root X1 PEM>) and accept
  // that you must reflash whenever the upstream chain changes.
  client.setInsecure();
  client.setHandshakeTimeout(TLS_HANDSHAKE_TIMEOUT_S);  // cap TLS handshake (< WDT)

  HTTPClient http;
  if (!http.begin(client, url)) {
    Serial.println(F("[ntfy] http.begin failed"));
    lastNtfyCode = -1;
    netFail(-1);
    return false;
  }
  // Bound the TLS POST so a dead/slow ntfy socket can't stall ring detection
  // or trip the 30 s watchdog (handshake + connect + read each < WDT_TIMEOUT_S).
  http.setConnectTimeout(HTTP_CONNECT_TIMEOUT_MS);
  http.setTimeout(HTTP_READ_TIMEOUT_MS);
  if (C.ntfyToken.length()) http.addHeader("Authorization", "Bearer " + C.ntfyToken);   // reserved topics / paid quota
  http.addHeader("Title", title);
  http.addHeader("Priority", priority);
  http.addHeader("Tags", tags);

  esp_task_wdt_reset();                 // fresh 30 s window before the blocking POST
  int code = http.POST((uint8_t*)message, strlen(message));
  esp_task_wdt_reset();
  http.end();
  lastNtfyCode = code;

  if (code > 0 && code < 300) {
    Serial.printf("[ntfy] sent OK (HTTP %d)\n", code);
    netOk();
    // A refused page that has now gone out was late, not lost (fireCallAlert says so).
    if (crewSendOpen && !callSimulated && ntfyRefusedCallEpoch == callRingEpoch) ntfyRefusedCallEpoch = 0;
    if (ntfyRefusedSinceMs) {                // publishing is back: say what was missed
      uint32_t mutedS = (millis() - ntfyRefusedSinceMs) / 1000;
      char m[300];
      snprintf(m, sizeof(m), "ntfy.sh refused %u publish%s with HTTP 429 (rate limit / daily quota) over the "
               "last %s. What was refused and not sent again is lost%s. Free-tier cap is 250 messages/day per IP.",
               (unsigned)ntfyRefusedCount, ntfyRefusedCount == 1 ? "" : "es", fmtDuration(mutedS * 1000UL).c_str(),
               ntfyRefusedCallEpoch ? " -- INCLUDING A REAL CREW PAGE" : "");
      ntfyRefusedSinceMs = 0; ntfyRefusedCount = 0; ntfyAuthFailed = false;
      bool hadCall = ntfyRefusedCallEpoch != 0; ntfyRefusedCallEpoch = 0;
      logStatus(hadCall ? "ntfy quota exceeded -- CREW PAGE LOST" : "ntfy quota exceeded (now recovered)",
                m, "high", "warning");
    }
    return true;
  }
  Serial.printf("[ntfy] send failed (HTTP %d)\n", code);
  if (code == 403 || code == 401) {
    // Reserved topic refusing this sender: the token is missing, wrong, or revoked.
    // Treated like a refusal (hold + fault) so it is never silent.
    ntfyAuthFailed = true;
  }
  if (code == 429 || code == 403 || code == 401) {
    if (!ntfyRefusedSinceMs) ntfyRefusedSinceMs = millis() ? millis() : 1;
    if (ntfyRefusedCount < 65535) ntfyRefusedCount++;
    if (crewSendOpen && callRingEpoch && !callSimulated) ntfyRefusedCallEpoch = callRingEpoch;   // a real page was refused
  }
  netFail(code);
  return false;
}

// ---------------------- Dead-man's-switch -------------------------------
// Bounded HTTPS GET, mirroring sendNtfy()'s client setup exactly (setInsecure,
// 4 s connect/read timeouts). Used only for the external check-in URL; a DNS or
// 443 failure to that host fails silently like NTP and never touches alerting.
static bool httpGetBounded(const char* url) {
  if (WiFi.status() != WL_CONNECTED) return false;
  WiFiClientSecure client;
  client.setInsecure();
  client.setHandshakeTimeout(TLS_HANDSHAKE_TIMEOUT_S);  // cap TLS handshake (< WDT)
  HTTPClient http;
  if (!http.begin(client, url)) return false;
  // Same account for GETs on OUR topics (a reserved topic may be read-restricted
  // later); never send the token to a foreign host (the dead-man URL).
  if (C.ntfyToken.length() && (String(url).startsWith(C.ntfyStatus) || String(url).startsWith(C.ntfyCall)))
    http.addHeader("Authorization", "Bearer " + C.ntfyToken);
  http.setConnectTimeout(HTTP_CONNECT_TIMEOUT_MS);
  http.setTimeout(HTTP_READ_TIMEOUT_MS);
  esp_task_wdt_reset();
  int code = http.GET();
  http.end();
  bool ok = (code > 0 && code < 400);
  if (ok) netOk(); else netFail(code);
  return ok;
}

// Periodic external check-in. Inverts the failure mode: the device cannot
// announce its own death, so an external monitor pages when this check-in goes
// SILENT. Crucially the ping is WITHHELD when the device is degraded (WiFi down,
// detector stuck LOW, or heap too fragmented for a TLS handshake), so the
// monitor fires even when the device is "degraded but not dead". Runs only on
// the optional-subsystem side of loop(), never before handleRing().
static void serviceDeadman() {
  if (C.deadman.isEmpty()) return;                  // disabled -> v1.1.0 behavior
  if (WiFi.status() != WL_CONNECTED) return;
  if (millis() - lastDeadmanMs < DEADMAN_PING_MS) return;
  lastDeadmanMs = millis();

  // Gate on real HEALTH, not merely "the loop is running".
  bool healthy = (WiFi.status() == WL_CONNECTED)
              && (digitalRead(RING_PIN) == HIGH)     // detector not stuck active
              && (heap_caps_get_largest_free_block(MALLOC_CAP_8BIT) >= TLS_MIN_CONTIG_BLOCK)
              && ringDet.armed                       // unarmed => a call would not page
              && !ntfyRefusedSinceMs;                // ntfy refusing => a call would not page either
  if (!healthy) return;   // withhold the check-in -> external monitor pages on silence

  bool ok = httpGetBounded(C.deadman.c_str());
  if (ok) {
    deadmanOk = true;
    lastDeadmanOkEpoch = timeSynced() ? (uint32_t)time(nullptr) : 0;
  }
  esp_task_wdt_reset();   // a bounded GET can take up to the read timeout
}

/* ----------------------------------------------------------------------
 * Pushover alternative (priority 2 = emergency, re-alerts until acked).
 * Replace sendNtfy() calls with sendPushover() and fill in the keys.
 *
 * static const char* PO_TOKEN = "YOUR_APP_TOKEN";
 * static const char* PO_USER  = "YOUR_USER_KEY";
 *
 * static bool sendPushover(const char* title, const char* message, int priority) {
 *   if (WiFi.status() != WL_CONNECTED) return false;
 *   WiFiClientSecure client; client.setInsecure();
 *   HTTPClient http;
 *   http.begin(client, "https://api.pushover.net/1/messages.json");
 *   http.addHeader("Content-Type", "application/x-www-form-urlencoded");
 *   String body = String("token=") + PO_TOKEN + "&user=" + PO_USER +
 *                 "&title=" + title + "&message=" + message +
 *                 "&priority=" + priority;
 *   // priority 2 also requires &retry=30&expire=3600
 *   if (priority == 2) body += "&retry=30&expire=3600";
 *   int code = http.POST(body);
 *   http.end();
 *   return (code > 0 && code < 300);
 * }
 * -------------------------------------------------------------------- */
