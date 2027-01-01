/*
 * hub_core.h -- every DECISION of the sizeup hub sender, with no Arduino calls,
 * so tools/test_hub_core.cpp can run it on a dev host (as ring_detect.h is).
 * -------------------------------------------------------------------------
 * The hub is a second, optional destination. Nothing here may ever matter to the
 * crew page: tapout.ino sends that exactly as before, and hands this code a ring
 * only after the first crew attempt has ended.
 *
 * What lives here: URL / key checks, JSON building and escaping, the fixed-size
 * queue, "may I send now", retry / drop / back-off, the hand-back of status
 * messages to ntfy, the heap gate, the restart guard, the answer check and the
 * certificate date check. The network, the task and NVS live in tapout.ino.
 *
 * No locking here: the caller holds its own mutex around every HubQ call.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// ---------------------------------------------------------------- tunables
static const uint32_t HUB_EVENT_TTL_MS     = 2UL * 60UL * 1000UL;  // retry one id this long, then drop
static const uint32_t HUB_RING_RETRY_MS    = 3000;
static const uint32_t HUB_STATUS_RETRY_MS  = 10000;
static const uint32_t HUB_FALLBACK_MS      = 20000;   // status not taken by now -> ntfy too
static const uint32_t HUB_FALLBACK_HARD_MS = 45000;   // ...even if an attempt is still running
static const uint32_t HUB_HB_PERIOD_MS     = 5UL * 60UL * 1000UL;
static const uint32_t HUB_HB_FRESH_MS      = 11UL * 60UL * 1000UL; // ntfy heartbeat stays quiet this long after one was accepted
static const uint32_t HUB_NTFY_HB_COVERED_MS = 24UL * 60UL * 60UL * 1000UL; // ntfy heartbeat while the hub takes ours
static const uint32_t HUB_AUTH_PAUSE_MS    = 60UL * 1000UL;        // 401/403: x2 each time...
static const uint32_t HUB_AUTH_PAUSE_MAX_MS = 30UL * 60UL * 1000UL; // ...up to this
static const size_t   HUB_JSON_MAX         = 4096;    // contract: an event is 4 KB at most
static const size_t   HUB_TEXT_MAX         = 1400;    // the longest status message (restart report)

// Heap gate (INTERNAL RAM only: mbedTLS on this core never uses PSRAM).
// One TLS connection: 2 x ~16.7 KB record buffers + handshake, peer chain,
// socket buffers = ~55 KB. The hub adds ~25 KB while the pinned roots are parsed.
// Free: hub 80 KB + the crew page's own 55 KB + 15 KB margin.
// Largest block: four 16.7 KB record buffers (hub 2 + crew 2) fit in one block.
static const uint32_t HUB_MIN_FREE_HEAP  = 150UL * 1024UL;
static const uint32_t HUB_MIN_HEAP_BLOCK = 68UL * 1024UL;
static inline bool hubHeapOk(uint32_t freeBytes, uint32_t largestBlock) {
  return freeBytes >= HUB_MIN_FREE_HEAP && largestBlock >= HUB_MIN_HEAP_BLOCK;
}

// Outcome of one POST that is not an HTTP status.
static const int HUB_ERR_CONNECT = -1;   // DNS / TCP / TLS setup failed
static const int HUB_ERR_CERT    = -2;   // certificate not trusted: nothing was sent
static const int HUB_ERR_IO      = -3;   // connected, then no usable answer
static const int HUB_ERR_HEAP    = -4;   // not tried: not enough memory
static const int HUB_ERR_YIELD   = -5;   // given up on purpose for a crew page / ring

// ---------------------------------------------------------------- small helpers
static inline void hubCopy(char* dst, size_t cap, const char* src) {
  if (!cap) return;
  size_t n = 0;
  if (src) while (n + 1 < cap && src[n]) { dst[n] = src[n]; n++; }
  // never cut a UTF-8 character in half
  if (src && src[n] && ((unsigned char)src[n] & 0xC0) == 0x80) {
    while (n && ((unsigned char)dst[n - 1] & 0xC0) == 0x80) n--;
    if (n) n--;
  }
  dst[n] = 0;
}

// A header value (key, Access id/secret): printable ASCII, no spaces, so it can
// never add a header line.
static inline bool hubHeaderValueOk(const char* s, size_t maxLen) {
  if (!s || !s[0]) return false;
  size_t n = 0;
  for (; s[n]; n++) {
    unsigned char c = (unsigned char)s[n];
    if (c <= 0x20 || c >= 0x7f) return false;
  }
  return n <= maxLen;
}

struct HubUrl { char host[128]; uint16_t port; char base[96]; };

// https://host[:port][/base]  -- anything else is refused (never plain http).
static inline bool hubParseUrl(const char* url, HubUrl* out) {
  if (!url || strncmp(url, "https://", 8) != 0) return false;
  const char* p = url + 8;
  size_t h = 0;
  while (*p && *p != '/' && *p != ':') {
    char c = *p++;
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
    if (!ok || h + 1 >= sizeof(out->host)) return false;
    out->host[h++] = c;
  }
  if (!h) return false;
  out->host[h] = 0;
  out->port = 443;
  if (*p == ':') {
    p++;
    uint32_t v = 0; int digits = 0;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (uint32_t)(*p++ - '0'); if (++digits > 5) return false; }
    if (!digits || !v || v > 65535 || (*p && *p != '/')) return false;
    out->port = (uint16_t)v;
  }
  size_t b = 0;
  while (*p) {
    unsigned char c = (unsigned char)*p++;
    if (c <= 0x20 || c >= 0x7f || c == '?' || c == '#' || b + 1 >= sizeof(out->base)) return false;
    out->base[b++] = (char)c;
  }
  while (b && out->base[b - 1] == '/') b--;
  out->base[b] = 0;
  return true;
}

// Same host, port and path (a trailing slash or the host's case do not count).
static inline bool hubSameUrl(const char* a, const char* b) {
  HubUrl x, y;
  if (!hubParseUrl(a, &x) || !hubParseUrl(b, &y) || x.port != y.port || strcmp(x.base, y.base)) return false;
  size_t i = 0;
  for (; x.host[i] && y.host[i]; i++) {
    char p = x.host[i], q = y.host[i];
    if (p >= 'A' && p <= 'Z') p = (char)(p + 32);
    if (q >= 'A' && q <= 'Z') q = (char)(q + 32);
    if (p != q) return false;
  }
  return !x.host[i] && !y.host[i];
}

// A stored key or Access value must never reach a host it was not given for:
// when hub_url changes, every stored one that the same request does not replace
// is removed. storedUrl / newUrl: "" = none.
static const uint8_t HUB_DROP_KEY = 1, HUB_DROP_CF_ID = 2, HUB_DROP_CF_SECRET = 4;
static inline uint8_t hubCredsToDrop(const char* storedUrl, const char* newUrl,
                                     bool newKey, bool newId, bool newSecret) {
  if ((!storedUrl[0] && !newUrl[0]) || hubSameUrl(storedUrl, newUrl)) return 0;
  return (uint8_t)((newKey ? 0 : HUB_DROP_KEY) | (newId ? 0 : HUB_DROP_CF_ID) | (newSecret ? 0 : HUB_DROP_CF_SECRET));
}

// ---------------------------------------------------------------- JSON
// Length of the valid UTF-8 sequence at s, or 0.
static inline int hubUtf8Len(const unsigned char* s) {
  unsigned char c = s[0];
  if (c < 0x80) return 1;
  int n; uint32_t cp, min;
  if      ((c & 0xE0) == 0xC0) { n = 2; cp = c & 0x1F; min = 0x80; }
  else if ((c & 0xF0) == 0xE0) { n = 3; cp = c & 0x0F; min = 0x800; }
  else if ((c & 0xF8) == 0xF0) { n = 4; cp = c & 0x07; min = 0x10000; }
  else return 0;
  for (int i = 1; i < n; i++) {
    if ((s[i] & 0xC0) != 0x80) return 0;      // also stops at the NUL
    cp = (cp << 6) | (s[i] & 0x3F);
  }
  if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
  return n;
}

// Escape src into dst (no quotes added). Stops at a whole character before
// writing more than cap-1 bytes. Returns the length written.
static inline size_t hubJsonEscape(char* dst, size_t cap, const char* src) {
  size_t n = 0;
  if (!cap) return 0;
  const unsigned char* s = (const unsigned char*)(src ? src : "");
  while (*s) {
    char tmp[8];
    const char* add = tmp;
    size_t len;
    int used = 1;
    unsigned char c = *s;
    if (c == '"' || c == '\\') { tmp[0] = '\\'; tmp[1] = (char)c; len = 2; }
    else if (c == '\n') { add = "\\n"; len = 2; }
    else if (c < 0x20)  { snprintf(tmp, sizeof(tmp), "\\u%04x", c); len = 6; }
    else if (c < 0x80)  { tmp[0] = (char)c; len = 1; }
    else {
      used = hubUtf8Len(s);
      if (!used) { tmp[0] = '?'; len = 1; used = 1; }
      else { add = (const char*)s; len = (size_t)used; }
    }
    if (n + len >= cap) break;
    memcpy(dst + n, add, len);
    n += len;
    s += used;
  }
  dst[n] = 0;
  return n;
}

// ---------------------------------------------------------------- event
enum HubType : uint8_t { HUB_RING = 0, HUB_HEARTBEAT, HUB_BOOT, HUB_FAULT, HUB_RECOVERED, HUB_NOTE };
static inline const char* hubTypeName(uint8_t t) {
  switch (t) {
    case HUB_RING:      return "ring";
    case HUB_HEARTBEAT: return "heartbeat";
    case HUB_BOOT:      return "boot";
    case HUB_FAULT:     return "fault";
    case HUB_RECOVERED: return "recovered";
    default:            return "note";
  }
}

// What a STATUS log message is to the hub, by its title. tools/test_hub_core.cpp
// fails if a logStatus() title in tapout.ino is missing here.
struct HubMap { const char* title; uint8_t type; const char* code; };
static const HubMap HUB_TITLES[] = {
  { "Detector line recovered",                    HUB_RECOVERED, "line_stuck" },
  { "Detector line STUCK active",                 HUB_FAULT,     "line_stuck" },
  { "Ring detector NOT armed",                    HUB_FAULT,     "not_armed" },
  { "Ring sampler degraded",                      HUB_FAULT,     "other" },
  { "Low memory",                                 HUB_FAULT,     "low_memory" },
  { "Default passwords in use",                   HUB_NOTE,      "other" },
  { "Simulated ring expired",                     HUB_NOTE,      "other" },
  { "Crew alert: first send failed",              HUB_FAULT,     "page_late" },
  { "Crew alert delivered late",                  HUB_FAULT,     "page_late" },
  { "ALERT DELIVERY FAILED",                      HUB_FAULT,     "page_failed" },
  { "Pre-alert NOT sent (too late)",              HUB_FAULT,     "page_failed" },
  { "Undelivered call before restart",            HUB_FAULT,     "page_failed" },
  { "ntfy quota exceeded -- CREW PAGE LOST",      HUB_FAULT,     "ntfy_refused" },
  { "ntfy quota exceeded (now recovered)",        HUB_RECOVERED, "ntfy_refused" },
  { "Line activity ignored (not a ring)",         HUB_NOTE,      "other" },
  { "OTA REJECTED",                               HUB_NOTE,      "update" },
  { "OTA staged",                                 HUB_NOTE,      "update" },
  { "OTA skipped",                                HUB_NOTE,      "update" },
  { "OTA update found",                           HUB_NOTE,      "update" },
  { "OTA FAILED",                                 HUB_NOTE,      "update" },
  { "OTA check (manual)",                         HUB_NOTE,      "update" },
  { "Update successful",                          HUB_NOTE,      "update" },
  { "OTA rolled back",                            HUB_NOTE,      "update" },
  { "OTA rollback FAILED",                        HUB_NOTE,      "update" },
  { "Hub sending turned OFF",                     HUB_FAULT,     "other" },
};
static inline bool hubMapTitle(const char* title, uint8_t* type, const char** code) {
  for (size_t i = 0; i < sizeof(HUB_TITLES) / sizeof(HUB_TITLES[0]); i++) {
    if (strcmp(title, HUB_TITLES[i].title) == 0) {
      *type = HUB_TITLES[i].type; *code = HUB_TITLES[i].code; return true;
    }
  }
  *type = HUB_NOTE; *code = "other";
  return false;
}

struct HubStatus {
  char     version[12];
  uint32_t upS, boots, seq;
  bool     armed;
  uint8_t  line;              // 0 idle, 1 active, 2 stuck
  int16_t  rssi;
  uint32_t wifiDrops, heap, heapBlock, rings, ignored;
  uint8_t  ringPattern;       // 0 single, 1 pattern
  uint32_t ringMinMs;
  bool     ntfyOk;
};

struct HubEvent {
  uint8_t   type;
  bool      test;
  char      code[20];
  char      title[64];
  char      text[HUB_TEXT_MAX];
  char      prio[8];          // only for handing a status message back to ntfy
  char      tags[40];
  uint32_t  atMs;             // millis() when it happened
  uint32_t  epoch;            // wall clock when it happened, 0 = clock not set
  uint32_t  boot, num;        // id = <boot random>-<counter>
  HubStatus st;
};

static inline void hubFormatId(char* out, size_t n, uint32_t boot, uint32_t num) {
  snprintf(out, n, "%08lx-%lu", (unsigned long)boot, (unsigned long)num);
}

// Build the event into out[cap] (cap >= HUB_JSON_MAX). Never exceeds
// HUB_JSON_MAX - 1 bytes: the text is cut to what is left. Returns the length,
// 0 on failure.
static inline size_t hubBuildJson(char* out, size_t cap, const HubEvent& e, uint32_t nowMs, uint32_t hubFailed) {
  if (cap < HUB_JSON_MAX) return 0;
  cap = HUB_JSON_MAX;
  char id[24], code[48], title[140], version[32], at[24] = "", tail[520];
  hubFormatId(id, sizeof(id), e.boot, e.num);
  hubJsonEscape(code, sizeof(code), e.code);
  hubJsonEscape(title, sizeof(title), e.title);
  hubJsonEscape(version, sizeof(version), e.st.version);
  if (e.epoch && e.type == HUB_RING)          // the second the crew message names
    snprintf(at, sizeof(at), ",\"at\":%lu", (unsigned long)e.epoch);
  const uint32_t ago = nowMs - e.atMs;
  const HubStatus& s = e.st;
  int t = snprintf(tail, sizeof(tail),
    "\",\"status\":{\"version\":\"%s\",\"up_s\":%lu,\"boots\":%lu,\"seq\":%lu,\"armed\":%s,"
    "\"line\":\"%s\",\"rssi\":%d,\"wifi_drops\":%lu,\"heap\":%lu,\"heap_block\":%lu,"
    "\"rings\":%lu,\"ignored\":%lu,\"ring_mode\":\"%s\",\"ring_min_ms\":%lu,"
    "\"ntfy\":\"%s\",\"hub_failed\":%lu}}",
    version, (unsigned long)s.upS, (unsigned long)s.boots, (unsigned long)s.seq, s.armed ? "true" : "false",
    s.line == 2 ? "stuck" : s.line == 1 ? "active" : "idle", (int)s.rssi, (unsigned long)s.wifiDrops,
    (unsigned long)s.heap, (unsigned long)s.heapBlock, (unsigned long)s.rings, (unsigned long)s.ignored,
    s.ringPattern ? "pattern" : "single", (unsigned long)s.ringMinMs,
    s.ntfyOk ? "ok" : "refused", (unsigned long)hubFailed);
  if (t < 0 || (size_t)t >= sizeof(tail)) return 0;
  int n = snprintf(out, cap,
    "{\"v\":1,\"id\":\"%s\",\"type\":\"%s\",\"ago_s\":%lu.%lu%s,\"test\":%s,\"code\":\"%s\",\"title\":\"%s\",\"text\":\"",
    id, hubTypeName(e.type), (unsigned long)(ago / 1000), (unsigned long)((ago % 1000) / 100), at,
    e.test ? "true" : "false", code, title);
  if (n < 0 || (size_t)n + (size_t)t + 1 >= cap) return 0;
  size_t used = (size_t)n;
  used += hubJsonEscape(out + used, cap - used - (size_t)t, e.text);
  memcpy(out + used, tail, (size_t)t + 1);
  return used + (size_t)t;
}

// ---------------------------------------------------------------- answer
// HTTP status of a raw response, or HUB_ERR_IO.
static inline int hubHttpStatus(const char* resp, size_t len) {
  if (len < 12 || strncmp(resp, "HTTP/1.", 7) != 0) return HUB_ERR_IO;
  const char* sp = (const char*)memchr(resp, ' ', len);
  if (!sp || (size_t)(sp - resp) + 4 > len) return HUB_ERR_IO;
  int code = 0;
  for (int i = 1; i <= 3; i++) {
    if (sp[i] < '0' || sp[i] > '9') return HUB_ERR_IO;
    code = code * 10 + (sp[i] - '0');
  }
  return code;
}

// Once a 200's headers are complete, keep only its status line and what follows
// them, so long headers (an Access cookie) never leave the body without room.
// Returns the new length.
static inline size_t hubDropHeaders(char* resp, size_t len) {
  if (hubHttpStatus(resp, len) != 200) return len;
  size_t eol = 0;
  while (eol + 1 < len && !(resp[eol] == '\r' && resp[eol + 1] == '\n')) eol++;
  for (size_t end = eol; end + 3 < len; end++) {
    if (memcmp(resp + end, "\r\n\r\n", 4) != 0) continue;
    if (end == eol) return len;
    memmove(resp + eol, resp + end, len - end);
    return eol + (len - end);
  }
  return len;
}

// Is this 200 really the hub taking THIS event? It must say "ok": true and name
// the id. (A wrong hub_url that answers 200 to everything must not silence ntfy.)
static inline bool hubAnswerOk(const char* resp, size_t len, const char* id) {
  const char* body = NULL;
  for (size_t i = 0; i + 3 < len; i++)
    if (memcmp(resp + i, "\r\n\r\n", 4) == 0) { body = resp + i + 4; break; }
  if (!body) return false;
  const char* end = resp + len;
  bool ok = false, named = false;
  const size_t idLen = strlen(id);
  for (const char* p = body; p < end; p++) {
    if (!ok && (size_t)(end - p) > 4 && memcmp(p, "\"ok\"", 4) == 0) {
      const char* q = p + 4;
      while (q < end && (*q == ' ' || *q == ':')) q++;
      ok = (end - q) >= 4 && memcmp(q, "true", 4) == 0;
    }
    if (!named && (size_t)(end - p) >= idLen + 2 && *p == '"' && memcmp(p + 1, id, idLen) == 0 && p[1 + idLen] == '"')
      named = true;
  }
  return ok && named;
}

// ---------------------------------------------------------------- certificate dates
// This core's mbedTLS verifies the chain and the host name but NOT the dates
// (MBEDTLS_HAVE_TIME_DATE is off), so the server certificate's dates are checked
// here when the clock is set. One day of slack. Clock not set: nothing to compare
// with, the chain and name checks stand alone.
static inline int64_t hubCivilSeconds(int y, int mo, int d, int h, int mi, int s) {
  y -= mo <= 2;
  const int era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy = (153 * (unsigned)(mo + (mo > 2 ? -3 : 9)) + 2) / 5 + (unsigned)d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  const int64_t days = (int64_t)era * 146097 + (int64_t)doe - 719468;
  return days * 86400 + h * 3600 + mi * 60 + s;
}
static inline bool hubCertDatesOk(uint32_t nowEpoch, int64_t notBefore, int64_t notAfter) {
  if (!nowEpoch) return true;
  return (int64_t)nowEpoch >= notBefore - 86400 && (int64_t)nowEpoch <= notAfter + 86400;
}

// ---------------------------------------------------------------- queue
enum HubKind : uint8_t {
  HUB_K_RING = 0,    // never goes to ntfy from here (the crew page is its own path)
  HUB_K_LOG,         // a STATUS log message: ntfy if the hub does not take it
  HUB_K_RESTART,     // the restart report: same
  HUB_K_CRASH,       // the crash report: same
  HUB_K_HEARTBEAT,   // hub only (the ntfy heartbeat has its own schedule)
  HUB_K_BOOT         // hub only
};
enum HubState : uint8_t { HUB_FREE = 0, HUB_QUEUED, HUB_SENDING, HUB_TAKEN, HUB_GIVEN_UP };

struct HubEntry {
  HubEvent ev;
  uint8_t  state, kind;
  bool     owesNtfy;         // nobody has decided yet whether ntfy must carry it
  bool     triedOnce;
  bool     heapCounted;
  uint32_t queuedMs, nextTryMs, order;
};

static const int HUB_RING_SLOTS   = 4;    // rings only: a status event can never push one out
static const int HUB_STATUS_SLOTS = 8;
static const int HUB_SLOTS        = HUB_RING_SLOTS + HUB_STATUS_SLOTS;

struct HubQ {
  HubEntry e[HUB_SLOTS];
  uint32_t boot, num, order;
  uint32_t failed;              // failed attempts since boot (status.hub_failed)
  uint32_t dropped;             // events given up on
  uint32_t authFails;           // consecutive 401/403
  uint32_t pauseUntilMs;        // status events wait after 401/403
  bool     paused;
  bool     everTaken, everHb;
  uint32_t takenMs, hbTakenMs;
  int      lastError;           // HTTP status or HUB_ERR_*; 0 = none since the last success
};

struct HubCond {
  bool linkUp;       // WiFi connected
  bool crewBusy;     // a crew page is pending or in flight
  bool hold;         // OTA trial or download: nothing at all
};

static inline void hubInit(HubQ& q, uint32_t bootRandom) {
  memset(&q, 0, sizeof(q));
  q.boot = bootRandom;
}

static inline bool hubIsPaused(HubQ& q, uint32_t now) {
  if (q.paused && (int32_t)(now - q.pauseUntilMs) >= 0) q.paused = false;
  return q.paused;
}

static inline void hubClearBackoff(HubQ& q) { q.paused = false; q.authFails = 0; q.lastError = 0; }

static inline bool hubOccupied(const HubEntry& s) { return s.state != HUB_FREE; }

// Put an event in the queue. false = no room (or backing off): the caller keeps
// the message and sends it the old way. A ring is never refused: with all ring
// slots busy the oldest ring not being sent right now makes room.
static inline bool hubOffer(HubQ& q, const HubEvent& ev, uint8_t kind, uint32_t now) {
  int slot = -1;
  if (kind == HUB_K_RING) {
    int oldest = -1;
    for (int i = 0; i < HUB_RING_SLOTS; i++) {
      if (!hubOccupied(q.e[i])) { slot = i; break; }
      if (q.e[i].state != HUB_SENDING && (oldest < 0 || (int32_t)(q.e[i].order - q.e[oldest].order) < 0)) oldest = i;
    }
    if (slot < 0) { slot = oldest; if (slot >= 0) q.dropped++; }
  } else {
    if (hubIsPaused(q, now)) return false;
    for (int i = HUB_RING_SLOTS; i < HUB_SLOTS; i++) {
      HubEntry& s = q.e[i];
      if (kind == HUB_K_HEARTBEAT && s.kind == HUB_K_HEARTBEAT && s.state == HUB_QUEUED) { slot = i; break; }  // newer replaces older
      if (!hubOccupied(s) && slot < 0) slot = i;
    }
  }
  if (slot < 0) return false;
  HubEntry& s = q.e[slot];
  s.ev = ev;
  s.ev.boot = q.boot;
  s.ev.num = ++q.num;
  s.state = HUB_QUEUED;
  s.kind = kind;
  s.owesNtfy = kind == HUB_K_LOG || kind == HUB_K_RESTART || kind == HUB_K_CRASH;
  s.triedOnce = false;
  s.heapCounted = false;
  s.queuedMs = now;
  s.nextTryMs = now;
  s.order = ++q.order;
  return true;
}

static inline void hubGiveUp(HubQ& q, HubEntry& s) {
  q.dropped++;
  s.state = s.owesNtfy ? HUB_GIVEN_UP : HUB_FREE;
}

// Drop what is older than 2 min.
static inline void hubSweep(HubQ& q, uint32_t now) {
  for (int i = 0; i < HUB_SLOTS; i++) {
    HubEntry& s = q.e[i];
    if (s.state == HUB_QUEUED && now - s.queuedMs >= HUB_EVENT_TTL_MS) hubGiveUp(q, s);
  }
}

static inline bool hubRingWaiting(const HubQ& q) {
  for (int i = 0; i < HUB_RING_SLOTS; i++) if (q.e[i].state == HUB_QUEUED && !q.e[i].triedOnce) return true;
  return false;
}

// "May I send now, and what?" Returns the slot, or -1. Rings first; status
// events wait while a crew page is pending or in flight, or after a 401.
static inline int hubPick(HubQ& q, const HubCond& c, uint32_t now) {
  hubSweep(q, now);
  if (!c.linkUp || c.hold) return -1;
  const bool paused = hubIsPaused(q, now);
  for (int pass = 0; pass < 2; pass++) {
    const int from = pass ? HUB_RING_SLOTS : 0, to = pass ? HUB_SLOTS : HUB_RING_SLOTS;
    if (pass && (c.crewBusy || paused)) break;
    int best = -1;
    for (int i = from; i < to; i++) {
      HubEntry& s = q.e[i];
      if (s.state != HUB_QUEUED || (int32_t)(now - s.nextTryMs) < 0) continue;
      if (best < 0 || (int32_t)(s.order - q.e[best].order) < 0) best = i;
    }
    if (best >= 0) return best;
  }
  return -1;
}

static inline void hubSending(HubQ& q, int i) { q.e[i].state = HUB_SENDING; }

// The attempt on slot i ended with `result` (HTTP status or HUB_ERR_*). For 200,
// `answerOk` says whether the body really acknowledged the event.
static inline void hubResult(HubQ& q, int i, int result, bool answerOk, uint32_t now) {
  HubEntry& s = q.e[i];
  if (s.state != HUB_SENDING) return;
  const bool ring = s.kind == HUB_K_RING;

  if (result == HUB_ERR_YIELD) {               // our own choice, not a failure
    s.state = HUB_QUEUED;
    s.nextTryMs = now + HUB_RING_RETRY_MS;
    hubSweep(q, now);
    return;
  }
  if (result == HUB_ERR_HEAP) {                // wait and retry; count it once
    if (!s.heapCounted) { q.failed++; s.heapCounted = true; }
    q.lastError = HUB_ERR_HEAP;
    s.state = HUB_QUEUED;
    s.nextTryMs = now + (ring ? HUB_RING_RETRY_MS : HUB_STATUS_RETRY_MS);
    hubSweep(q, now);
    return;
  }

  s.triedOnce = true;
  if (result == 200 && answerOk) {
    q.lastError = 0; q.authFails = 0; q.paused = false;
    q.everTaken = true; q.takenMs = now;
    if (s.kind == HUB_K_HEARTBEAT) { q.everHb = true; q.hbTakenMs = now; }
    s.state = s.owesNtfy ? HUB_TAKEN : HUB_FREE;
    return;
  }

  q.failed++;
  q.lastError = result;
  if (result == 401 || result == 403) {        // revoked / wrong key: do not hammer
    if (q.authFails < 32) q.authFails++;
    uint32_t wait = HUB_AUTH_PAUSE_MS;
    for (uint32_t k = 1; k < q.authFails && wait < HUB_AUTH_PAUSE_MAX_MS; k++) wait *= 2;
    if (wait > HUB_AUTH_PAUSE_MAX_MS) wait = HUB_AUTH_PAUSE_MAX_MS;
    q.paused = true; q.pauseUntilMs = now + wait;
    hubGiveUp(q, s);
    // everything else that is waiting on the hub goes to ntfy at once
    for (int k = HUB_RING_SLOTS; k < HUB_SLOTS; k++)
      if (q.e[k].state == HUB_QUEUED) hubGiveUp(q, q.e[k]);
    return;
  }
  if (result == 400 || result == 413) { hubGiveUp(q, s); return; }   // this event will never be taken
  s.state = HUB_QUEUED;                        // 429, 503, network, certificate, anything else
  s.nextTryMs = now + (ring ? HUB_RING_RETRY_MS : HUB_STATUS_RETRY_MS);
  hubSweep(q, now);
}

enum HubHandBack : uint8_t { HUB_NOTHING = 0, HUB_ACCEPTED, HUB_USE_NTFY };

// loop() side: at most one message per call whose fate is now decided.
// ACCEPTED: the hub has it, ntfy gets nothing. USE_NTFY: send it the old way
// (the hub keeps retrying its copy until 2 min are up). `hubOff` hands
// everything back at once. While a crew page is busy nothing is handed back.
static inline HubHandBack hubTake(HubQ& q, uint32_t now, bool crewBusy, bool hubOff, HubEvent* out, uint8_t* kind) {
  hubSweep(q, now);
  int best = -1; HubHandBack what = HUB_NOTHING;
  for (int i = HUB_RING_SLOTS; i < HUB_SLOTS; i++) {
    HubEntry& s = q.e[i];
    if (!hubOccupied(s) || !s.owesNtfy) continue;
    HubHandBack w = HUB_NOTHING;
    const uint32_t age = now - s.queuedMs;
    if (s.state == HUB_TAKEN) w = HUB_ACCEPTED;
    else if (!crewBusy && (s.state == HUB_GIVEN_UP || hubOff
             || (s.state == HUB_QUEUED && age >= HUB_FALLBACK_MS) || age >= HUB_FALLBACK_HARD_MS)) w = HUB_USE_NTFY;
    if (w != HUB_NOTHING && (best < 0 || (int32_t)(s.order - q.e[best].order) < 0)) { best = i; what = w; }
  }
  if (best < 0) return HUB_NOTHING;
  HubEntry& s = q.e[best];
  *out = s.ev;
  *kind = s.kind;
  s.owesNtfy = false;
  if (s.state == HUB_TAKEN || s.state == HUB_GIVEN_UP || hubOff) s.state = HUB_FREE;
  return what;
}

// A restart is about to happen: every message that still owes ntfy, oldest
// first, as one "title: text" list for ONE send. Returns how many. Not the crash
// report: its dump stays in flash and is reported again after the boot.
static inline int hubDrainOwed(HubQ& q, char* out, size_t cap, bool* high) {
  size_t used = 0;
  int n = 0;
  *high = false;
  if (!cap) return 0;
  out[0] = 0;
  for (;;) {
    HubEntry* best = NULL;
    for (int i = HUB_RING_SLOTS; i < HUB_SLOTS; i++) {
      HubEntry& s = q.e[i];
      if (!hubOccupied(s) || !s.owesNtfy || s.state == HUB_TAKEN || s.kind == HUB_K_CRASH) continue;
      if (!best || (int32_t)(s.order - best->order) < 0) best = &s;
    }
    if (!best) return n;
    const int w = snprintf(out + used, cap - used, "%s%s: %s", n ? "\n" : "", best->ev.title, best->ev.text);
    if (w > 0) used = used + (size_t)w < cap ? used + (size_t)w : cap - 1;
    if (strcmp(best->ev.prio, "high") == 0) *high = true;
    best->owesNtfy = false;
    if (best->state == HUB_GIVEN_UP) best->state = HUB_FREE;
    n++;
  }
}

static inline bool hubHeartbeatFresh(const HubQ& q, uint32_t now) {
  return q.everHb && now - q.hbTakenMs < HUB_HB_FRESH_MS;
}

// While the hub takes heartbeats the ntfy one still goes once a day: it is what
// notices a revoked ntfy token or a used-up quota before a real ring does.
// lastMs = millis() of the last ntfy heartbeat, 0 = none yet.
static inline bool hubNtfyHeartbeatSkip(bool covered, uint32_t lastMs, uint32_t now) {
  return covered && lastMs && now - lastMs < HUB_NTFY_HB_COVERED_MS;
}

static inline int hubWaitingCount(const HubQ& q) {
  int n = 0;
  for (int i = 0; i < HUB_SLOTS; i++) if (q.e[i].state == HUB_QUEUED || q.e[i].state == HUB_SENDING) n++;
  return n;
}

// What the status page shows (no secrets).
struct HubView { bool everTaken; uint32_t takenAgoS, failed, dropped; int lastError, waiting; };

static inline void hubErrorText(int err, char* out, size_t n) {
  if      (err == 0)               hubCopy(out, n, "");
  else if (err == HUB_ERR_CONNECT) hubCopy(out, n, "connect failed");
  else if (err == HUB_ERR_CERT)    hubCopy(out, n, "certificate not trusted");
  else if (err == HUB_ERR_IO)      hubCopy(out, n, "no answer");
  else if (err == HUB_ERR_HEAP)    hubCopy(out, n, "low memory, waiting");
  else if (err == 200)             hubCopy(out, n, "HTTP 200 without the hub's acknowledgement");
  else                             snprintf(out, n, "HTTP %d", err);
}

// ---------------------------------------------------------------- restart guard
// After 2 unexpected restarts within 30 min of running with the hub on, the hub
// part turns itself off. The record lives in RTC memory (survives crash and
// watchdog resets, not a power cut), so there is no flash wear.
static const uint32_t HUB_GUARD_MAGIC    = 0x48554247;   // "HUBG"
static const uint32_t HUB_GUARD_WINDOW_S = 30UL * 60UL;

struct HubGuard { uint32_t magic, count, ranS, hubWasOn, check; };

static inline uint32_t hubGuardSum(const HubGuard& g) {
  return ~(g.magic ^ (g.count * 31u) ^ (g.ranS * 131u) ^ (g.hubWasOn * 1031u));
}
static inline void hubGuardReset(HubGuard& g) {
  g.magic = HUB_GUARD_MAGIC; g.count = 0; g.ranS = 0; g.hubWasOn = 0; g.check = hubGuardSum(g);
}
// Call once per boot. unexpected = panic or watchdog (NOT brownout / power).
// true = turn the hub off now.
static inline bool hubGuardBoot(HubGuard& g, bool unexpected) {
  if (g.magic != HUB_GUARD_MAGIC || g.check != hubGuardSum(g)) { hubGuardReset(g); return false; }
  const bool wasOn = g.hubWasOn != 0;
  g.hubWasOn = 0;
  if (unexpected && wasOn) {
    if (g.count == 0) g.ranS = 0;
    g.count++;
  }
  g.check = hubGuardSum(g);
  return g.count >= 2;
}
// While running. hubOn = the hub part is active right now.
static inline void hubGuardRun(HubGuard& g, bool hubOn, uint32_t seconds) {
  if (g.magic != HUB_GUARD_MAGIC || g.check != hubGuardSum(g)) hubGuardReset(g);
  g.hubWasOn = hubOn ? 1 : 0;
  if (hubOn && g.count) {
    g.ranS += seconds;
    if (g.ranS >= HUB_GUARD_WINDOW_S) { g.count = 0; g.ranS = 0; }
  }
  g.check = hubGuardSum(g);
}
