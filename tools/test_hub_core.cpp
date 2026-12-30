// Host tests for tapout/hub_core.h (the sizeup hub sender's decisions), plus a
// model of loop() + the hub task, and checks on tapout.ino's source.
// Build + run from the repo root:
//   c++ -std=c++17 -Wall -o /tmp/thub tools/test_hub_core.cpp && /tmp/thub
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <algorithm>
#include "../tapout/hub_core.h"
#include "../tapout/hub_roots.h"

static int fails = 0, passes = 0;
static void check(const std::string& name, bool ok) {
  if (ok) passes++; else { fails++; printf("FAIL  %s\n", name.c_str()); }
}

// ------------------------------------------------------- a tiny JSON validator
struct J {
  const char* p;
  void ws() { while (*p == ' ') p++; }
  bool str() {
    if (*p++ != '"') return false;
    while (*p && *p != '"') {
      if ((unsigned char)*p < 0x20) return false;
      if (*p == '\\') {
        p++;
        if (*p == 'u') { for (int i = 0; i < 4; i++) if (!isxdigit((unsigned char)*++p)) return false; }
        else if (!strchr("\"\\/bfnrt", *p)) return false;
        p++;
      } else {
        int n = hubUtf8Len((const unsigned char*)p);
        if (!n) return false;
        p += n;
      }
    }
    return *p++ == '"';
  }
  bool val() {
    ws();
    if (*p == '"') return str();
    if (*p == '{') {
      p++; ws();
      if (*p == '}') { p++; return true; }
      for (;;) {
        ws(); if (!str()) return false;
        ws(); if (*p++ != ':') return false;
        if (!val()) return false;
        ws(); if (*p == ',') { p++; continue; }
        return *p++ == '}';
      }
    }
    if (!strncmp(p, "true", 4)) { p += 4; return true; }
    if (!strncmp(p, "false", 5)) { p += 5; return true; }
    const char* s = p;
    while (isdigit((unsigned char)*p) || *p == '-' || *p == '.') p++;
    return p != s;
  }
};
static bool validJson(const char* s) { J j{s}; if (!j.val()) return false; return *j.p == 0; }

static HubEvent mkEvent(uint8_t type, const char* title, const char* text, uint32_t atMs = 1000) {
  HubEvent e; memset(&e, 0, sizeof(e));
  e.type = type; e.atMs = atMs;
  hubCopy(e.title, sizeof(e.title), title);
  hubCopy(e.text, sizeof(e.text), text);
  hubCopy(e.st.version, sizeof(e.st.version), "2.0.18");
  return e;
}

// ------------------------------------------------------- settings
static void testSettings() {
  HubUrl u;
  check("url: https host", hubParseUrl("https://hub.example.org", &u) && !strcmp(u.host, "hub.example.org") && u.port == 443 && !u.base[0]);
  check("url: port and path", hubParseUrl("https://hub.example.org:8443/x/", &u) && u.port == 8443 && !strcmp(u.base, "/x"));
  check("url: http refused", !hubParseUrl("http://hub.example.org", &u));
  check("url: empty refused", !hubParseUrl("", &u) && !hubParseUrl("https://", &u));
  check("url: userinfo refused", !hubParseUrl("https://a@hub.example.org", &u));
  check("url: newline refused", !hubParseUrl("https://hub.example.org/a\r\nX: y", &u) && !hubParseUrl("https://hub.example.org\n", &u));
  check("url: query refused", !hubParseUrl("https://hub.example.org/?a=1", &u));
  check("url: bad port", !hubParseUrl("https://h:0", &u) && !hubParseUrl("https://h:70000", &u) && !hubParseUrl("https://h:44a", &u));
  check("url: long host refused", !hubParseUrl(("https://" + std::string(200, 'a')).c_str(), &u));
  check("header: key ok", hubHeaderValueOk("tp1.abc.DEF_-123", 159));
  check("header: CRLF refused", !hubHeaderValueOk("a\r\nHost: evil", 159));
  check("header: space / empty / long refused", !hubHeaderValueOk("a b", 159) && !hubHeaderValueOk("", 159) && !hubHeaderValueOk("abcd", 3));
}

static void testUrlChange() {
  const char* a = "https://hub.example.org";
  check("same url: slash, case, default port", hubSameUrl(a, "https://HUB.example.org/") && hubSameUrl(a, "https://hub.example.org:443"));
  check("same url: other host, port, path", !hubSameUrl(a, "https://other.example.org") && !hubSameUrl(a, "https://hub.example.org:8443")
        && !hubSameUrl(a, "https://hub.example.org/x") && !hubSameUrl(a, "https://hub.example.org.evil.example") && !hubSameUrl("", ""));
  const uint8_t all = HUB_DROP_KEY | HUB_DROP_CF_ID | HUB_DROP_CF_SECRET;
  check("creds: same url again keeps them", hubCredsToDrop(a, a, false, false, false) == 0);
  check("creds: another host drops all", hubCredsToDrop(a, "https://other.example.org", false, false, false) == all);
  check("creds: a new key does not carry the old Access values", hubCredsToDrop(a, "https://other.example.org", true, false, false)
        == (HUB_DROP_CF_ID | HUB_DROP_CF_SECRET));
  check("creds: all sent with the url", hubCredsToDrop(a, "https://other.example.org", true, true, true) == 0);
  check("creds: url cleared drops them", hubCredsToDrop(a, "", false, false, false) == all);
  check("creds: url set where none was stored drops them", hubCredsToDrop("", a, false, false, false) == all);
  check("creds: blank url over none (setup form) changes nothing", hubCredsToDrop("", "", false, false, false) == 0);
}

static void testNtfyHeartbeat() {
  const uint32_t day = HUB_NTFY_HB_COVERED_MS, six = 6UL * 3600UL * 1000UL;
  check("ntfy hb: not covered never skips", !hubNtfyHeartbeatSkip(false, 1, 1 + six));
  check("ntfy hb: first one always goes", !hubNtfyHeartbeatSkip(true, 0, 5000));
  check("ntfy hb: covered -> skipped for a day, then sent", hubNtfyHeartbeatSkip(true, 1, day) && !hubNtfyHeartbeatSkip(true, 1, day + 1));
  // the sketch's two lines, over three days; the hub stops taking them at 30 h
  uint32_t last = 0; std::vector<uint32_t> sent;
  for (uint32_t t = 1000; t < 72UL * 3600UL * 1000UL; t += 60000) {
    if (last && t - last < six) continue;
    if (hubNtfyHeartbeatSkip(t < 30UL * 3600UL * 1000UL, last, t)) continue;
    last = t; sent.push_back(t / 3600000);
  }
  check("ntfy hb: daily while covered, then 6-hourly at once",
        sent.size() > 5 && sent[0] == 0 && sent[1] == 24 && sent[2] == 30 && sent[3] == 36 && sent[4] == 42);
}

// ------------------------------------------------------- JSON
static void testJson() {
  char out[64];
  hubJsonEscape(out, sizeof(out), "a\"b\\c\nd\x01");
  check("escape: quote, backslash, newline, control", !strcmp(out, "a\\\"b\\\\c\\nd\\u0001"));
  hubJsonEscape(out, sizeof(out), "\xff ok \xc3\xa9 \xc3");
  check("escape: bad UTF-8 replaced, good kept", !strcmp(out, "? ok \xc3\xa9 ?"));
  hubJsonEscape(out, 4, "ab\xc3\xa9");
  check("escape: never half a character", !strcmp(out, "ab"));
  char c[5]; hubCopy(c, sizeof(c), "abc\xc3\xa9");
  check("copy: never half a character", !strcmp(c, "abc"));

  static char json[HUB_JSON_MAX];
  HubEvent e = mkEvent(HUB_RING, "STATION PHONE RINGING", "Incoming call on the station line at 2026-01-01 10:00:00 EST.");
  e.epoch = 1767279600; e.boot = 0x7f3a9c21; e.num = 184;
  e.st.armed = true; e.st.rssi = -61; e.st.line = 1; e.st.ntfyOk = true;
  size_t n = hubBuildJson(json, sizeof(json), e, 1800, 3);
  check("json: valid", n && n == strlen(json) && validJson(json));
  const char* must[] = { "\"v\":1,", "\"id\":\"7f3a9c21-184\"", "\"type\":\"ring\"", "\"ago_s\":0.8", "\"at\":1767279600",
    "\"test\":false", "\"code\":\"\"", "\"version\":\"2.0.18\"", "\"up_s\":0", "\"boots\":0", "\"seq\":0", "\"armed\":true",
    "\"line\":\"active\"", "\"rssi\":-61", "\"wifi_drops\":0", "\"heap\":0", "\"heap_block\":0", "\"rings\":0",
    "\"ignored\":0", "\"ring_mode\":\"single\"", "\"ring_min_ms\":0", "\"ntfy\":\"ok\"", "\"hub_failed\":3" };
  for (const char* m : must) check(std::string("json: has ") + m, strstr(json, m) != nullptr);
  e.epoch = 0;
  hubBuildJson(json, sizeof(json), e, 1800, 0);
  check("json: no 'at' while the clock is unset", !strstr(json, "\"at\":") && validJson(json));
  HubEvent nt = mkEvent(HUB_NOTE, "n", "t"); nt.epoch = 1767279600;
  hubBuildJson(json, sizeof(json), nt, 1800, 0);
  check("json: 'at' is for rings only", !strstr(json, "\"at\":"));

  // worst case: every byte of every field needs 6
  HubEvent w = mkEvent(HUB_RING, std::string(63, '\x01').c_str(), std::string(HUB_TEXT_MAX - 1, '\x02').c_str());
  hubCopy(w.code, sizeof(w.code), std::string(19, '\x03').c_str());
  hubCopy(w.st.version, sizeof(w.st.version), std::string(11, '\x04').c_str());
  w.epoch = 0xFFFFFFFF; w.boot = 0xFFFFFFFF; w.num = 0xFFFFFFFF;
  w.st.upS = w.st.boots = w.st.seq = w.st.wifiDrops = w.st.heap = w.st.heapBlock = w.st.rings = w.st.ignored = w.st.ringMinMs = 0xFFFFFFFF;
  w.st.rssi = -32768;
  n = hubBuildJson(json, sizeof(json), w, 0xFFFFFFFF, 0xFFFFFFFF);
  check("json: worst case stays under 4 KB and valid", n > 0 && n < HUB_JSON_MAX && validJson(json));
  // the longest real message (restart report) is kept whole
  std::string longText(HUB_TEXT_MAX - 1, 'x');
  HubEvent r = mkEvent(HUB_FAULT, "Tapout restarted UNEXPECTEDLY", longText.c_str());
  n = hubBuildJson(json, sizeof(json), r, 2000, 0);
  check("json: 1399-byte text kept whole", n && std::string(json).find(longText) != std::string::npos);
  check("json: small buffer refused", hubBuildJson(json, 100, r, 0, 0) == 0);
}

// ------------------------------------------------------- answer + dates
static void testAnswer() {
  const std::string ok = "HTTP/1.1 200 OK\r\nServer: x\r\n\r\n{\"ok\":true,\"id\":\"ab-1\",\"duplicate\":false}";
  check("answer: status", hubHttpStatus(ok.c_str(), ok.size()) == 200);
  check("answer: acknowledged", hubAnswerOk(ok.c_str(), ok.size(), "ab-1"));
  const std::string spaced = "HTTP/1.1 200 OK\r\n\r\n{\"id\": \"ab-1\", \"ok\": true}";
  check("answer: spaces, any order", hubAnswerOk(spaced.c_str(), spaced.size(), "ab-1"));
  const std::string chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\n{\"ok\":true,\"id\":\"ab-1\"}\r\n0\r\n\r\n";
  check("answer: chunked", hubAnswerOk(chunked.c_str(), chunked.size(), "ab-1"));
  const std::string other = "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true,\"id\":\"ab-12\"}";
  check("answer: another id is not ours", !hubAnswerOk(other.c_str(), other.size(), "ab-1"));
  const std::string html = "HTTP/1.1 200 OK\r\n\r\n<html>welcome</html>";
  check("answer: a web page is not an acknowledgement", !hubAnswerOk(html.c_str(), html.size(), "ab-1"));
  const std::string no = "HTTP/1.1 200 OK\r\n\r\n{\"ok\":false,\"id\":\"ab-1\"}";
  check("answer: ok false", !hubAnswerOk(no.c_str(), no.size(), "ab-1"));
  check("answer: headers only", !hubAnswerOk("HTTP/1.1 200 OK\r\n", 17, "ab-1"));
  check("answer: redirect is just its code", hubHttpStatus("HTTP/1.1 302 Found\r\n", 20) == 302);
  check("answer: junk", hubHttpStatus("SSH-2.0-xxxxxxxxx", 17) == HUB_ERR_IO && hubHttpStatus("HTTP/1.1", 8) == HUB_ERR_IO);

  const int64_t nb = hubCivilSeconds(2026, 1, 1, 0, 0, 0), na = hubCivilSeconds(2026, 4, 1, 0, 0, 0);
  check("dates: civil time", nb == 1767225600LL && hubCivilSeconds(2000, 3, 1, 0, 0, 0) == 951868800LL);
  check("dates: inside", hubCertDatesOk((uint32_t)nb + 1000, nb, na));
  check("dates: expired", !hubCertDatesOk((uint32_t)na + 2 * 86400, nb, na));
  check("dates: not yet valid", !hubCertDatesOk((uint32_t)nb - 2 * 86400, nb, na));
  check("dates: clock unset -> chain and name checks only", hubCertDatesOk(0, nb, na));

  // as the sketch reads it: in pieces, into 8 KB, headers dropped when complete
  auto feed = [](const std::string& resp, size_t piece, size_t* kept) {
    static char buf[8192];
    size_t got = 0;
    for (size_t at = 0; at < resp.size() && got < sizeof(buf) - 1; ) {
      const size_t take = std::min(std::min(piece, resp.size() - at), sizeof(buf) - 1 - got);
      memcpy(buf + got, resp.data() + at, take);
      at += take;
      got = hubDropHeaders(buf, got + take);
      if (hubHttpStatus(buf, got) == 200 && hubAnswerOk(buf, got, "ab-1")) { if (kept) *kept = got; return true; }
    }
    return false;
  };
  const std::string cookie = "Set-Cookie: x=" + std::string(5000, 'c') + "\r\n";
  const std::string body200 = "{\"ok\":true,\"id\":\"ab-1\"}";
  const std::string big = "HTTP/1.1 200 OK\r\n" + cookie + "Server: x\r\n\r\n" + body200;
  size_t kept = 0;
  check("answer: 5 KB of headers", feed(big, 512, &kept) && kept < 100);
  const std::string huge = "HTTP/1.1 200 OK\r\n" + cookie + "\r\n" + std::string(4000, ' ') + body200;
  check("answer: the dropped headers make room for the body", feed(huge, 512, nullptr));
  bool cut = true;
  for (size_t piece = 1; piece <= ok.size(); piece++) cut = cut && feed(ok, piece, nullptr);
  check("answer: ok and id cut across reads", cut);
  char red[] = "HTTP/1.1 302 Found\r\nA: b\r\n\r\nx";
  check("answer: only a 200 loses its headers", hubDropHeaders(red, strlen(red)) == strlen(red));

  int certs = 0;
  for (const char* p = HUB_ROOT_CAS; (p = strstr(p, "-----BEGIN CERTIFICATE-----")); p++) certs++;
  check("roots: 10 pinned", certs == 10);
  check("roots: newline-terminated PEM blocks", strstr(HUB_ROOT_CAS, "-----END CERTIFICATE-----\n-----BEGIN") != nullptr);
}

// ------------------------------------------------------- queue
static HubCond up() { HubCond c{true, false, false}; return c; }
static void attempt(HubQ& q, const HubCond& c, int result, uint32_t now, bool ackd = true, int* slotOut = nullptr) {
  int i = hubPick(q, c, now);
  if (slotOut) *slotOut = i;
  if (i < 0) return;
  hubSending(q, i);
  hubResult(q, i, result, ackd, now);
}
static HubQ Q;
static HubEvent OUT;

static void testQueue() {
  uint8_t kind;
  HubEvent ring = mkEvent(HUB_RING, "r", ""), note = mkEvent(HUB_NOTE, "n", "body"), hb = mkEvent(HUB_HEARTBEAT, "h", "");

  hubInit(Q, 1);
  check("queue: ring offered", hubOffer(Q, ring, HUB_K_RING, 0));
  for (int i = 0; i < HUB_STATUS_SLOTS; i++) check("queue: status fits", hubOffer(Q, note, HUB_K_LOG, 0));
  check("queue: status full -> caller keeps it", !hubOffer(Q, note, HUB_K_LOG, 0));
  for (int i = 0; i < 20; i++) hubOffer(Q, note, HUB_K_LOG, 0);
  int rings = 0; for (int i = 0; i < HUB_RING_SLOTS; i++) rings += Q.e[i].state == HUB_QUEUED;
  check("queue: status never pushes a ring out", rings == 1);
  int s = hubPick(Q, up(), 0);
  check("queue: ring goes first", s >= 0 && s < HUB_RING_SLOTS);

  hubInit(Q, 1);
  for (int i = 0; i < 9; i++) hubOffer(Q, ring, HUB_K_RING, 0);
  check("queue: ring slots full -> newest kept", Q.e[hubPick(Q, up(), 0)].ev.num == 6);

  hubInit(Q, 1);
  hubOffer(Q, hb, HUB_K_HEARTBEAT, 0); hubOffer(Q, hb, HUB_K_HEARTBEAT, 1);
  check("queue: newer heartbeat replaces the queued one", hubWaitingCount(Q) == 1);

  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0);
  HubCond busy = up(); busy.crewBusy = true;
  check("send: status held while a crew page is busy", hubPick(Q, busy, 100) < 0);
  hubOffer(Q, ring, HUB_K_RING, 0);
  s = hubPick(Q, busy, 100);
  check("send: ring goes even while the crew page retries", s >= 0 && s < HUB_RING_SLOTS);
  HubCond down = up(); down.linkUp = false;
  HubCond hold = up(); hold.hold = true;
  check("send: nothing without WiFi or during OTA", hubPick(Q, down, 100) < 0 && hubPick(Q, hold, 100) < 0);
  check("hand back: not while a crew page is busy", hubTake(Q, 60000, true, false, &OUT, &kind) == HUB_NOTHING);

  // ring retries every 3 s with the same id, dropped after 2 min
  hubInit(Q, 7);
  hubOffer(Q, ring, HUB_K_RING, 0);
  int tries = 0; uint32_t last = 0; bool spaced = true, sameId = true;
  for (uint32_t t = 0; t < 200000; t += 100) {
    int i = hubPick(Q, up(), t);
    if (i < 0) continue;
    if (tries && t - last != HUB_RING_RETRY_MS) spaced = false;
    if (Q.e[i].ev.num != 1 || Q.e[i].ev.boot != 7) sameId = false;
    last = t; tries++;
    hubSending(Q, i); hubResult(Q, i, 503, false, t);
  }
  check("ring: retried every 3 s, same id", spaced && sameId && tries == 40);
  check("ring: dropped after 2 min", last < HUB_EVENT_TTL_MS && hubWaitingCount(Q) == 0 && Q.dropped == 1 && Q.failed == 40);
  check("ring: never handed to ntfy", hubTake(Q, 200000, false, false, &OUT, &kind) == HUB_NOTHING);

  for (int code : {400, 413}) {
    hubInit(Q, 1);
    hubOffer(Q, note, HUB_K_LOG, 0); hubOffer(Q, note, HUB_K_LOG, 0);
    attempt(Q, up(), code, 0);
    check("400/413: that event is not retried", hubWaitingCount(Q) == 1);
    check("400/413: ...and goes to ntfy at once", hubTake(Q, 1, false, false, &OUT, &kind) == HUB_USE_NTFY && OUT.num == 1);
    check("400/413: no pause", !hubIsPaused(Q, 1));
  }

  // 401: back off, doubling, capped; status goes to ntfy meanwhile
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0); hubOffer(Q, note, HUB_K_LOG, 0);
  attempt(Q, up(), 401, 0);
  check("401: paused, others handed back", hubIsPaused(Q, 1) && hubWaitingCount(Q) == 0);
  check("401: both go to ntfy", hubTake(Q, 1, false, false, &OUT, &kind) == HUB_USE_NTFY
                             && hubTake(Q, 1, false, false, &OUT, &kind) == HUB_USE_NTFY);
  check("401: new status refused while paused", !hubOffer(Q, note, HUB_K_LOG, 30000));
  check("401: a ring still gets its one try", hubOffer(Q, ring, HUB_K_RING, 30000) && hubPick(Q, up(), 30000) >= 0);
  hubInit(Q, 1);
  uint32_t t = 0, posts = 0;
  for (; t < 6UL * 3600UL * 1000UL; t += 1000) {
    if (t % HUB_HB_PERIOD_MS == 0) hubOffer(Q, hb, HUB_K_HEARTBEAT, t);
    int i; attempt(Q, up(), 401, t, false, &i); if (i >= 0) posts++;
  }
  check("401: a revoked key does not hammer (6 h)", posts <= 18);
  check("401: pause capped at 30 min", Q.pauseUntilMs - t <= HUB_AUTH_PAUSE_MAX_MS);
  hubClearBackoff(Q);
  check("401: a new key resumes at once", hubOffer(Q, note, HUB_K_LOG, t));

  // accepted -> ntfy stays quiet
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0);
  check("status: nothing to hand back yet", hubTake(Q, 100, false, false, &OUT, &kind) == HUB_NOTHING);
  attempt(Q, up(), 200, 200);
  check("status: accepted", hubTake(Q, 300, false, false, &OUT, &kind) == HUB_ACCEPTED && kind == HUB_K_LOG);
  check("status: and only once", hubTake(Q, 60000, false, false, &OUT, &kind) == HUB_NOTHING);
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0);
  attempt(Q, up(), 200, 0, false);
  check("status: an unacknowledged 200 is a failure", Q.failed == 1 && !Q.everTaken);

  // short bound, then ntfy; the hub copy keeps retrying
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0);
  attempt(Q, up(), HUB_ERR_CONNECT, 0);
  check("status: kept before the bound", hubTake(Q, HUB_FALLBACK_MS - 1, false, false, &OUT, &kind) == HUB_NOTHING);
  check("status: ntfy at the bound", hubTake(Q, HUB_FALLBACK_MS, false, false, &OUT, &kind) == HUB_USE_NTFY && !strcmp(OUT.text, "body"));
  check("status: hub still retries, ntfy not asked twice", hubWaitingCount(Q) == 1
        && hubTake(Q, 50000, false, false, &OUT, &kind) == HUB_NOTHING);
  hubSweep(Q, HUB_EVENT_TTL_MS);
  check("status: gone after 2 min", hubWaitingCount(Q) == 0 && !hubOccupied(Q.e[HUB_RING_SLOTS]));

  // an attempt that never returns cannot hold a message
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0);
  hubSending(Q, hubPick(Q, up(), 0));
  check("status: running attempt gets to the hard bound", hubTake(Q, HUB_FALLBACK_MS, false, false, &OUT, &kind) == HUB_NOTHING
        && hubTake(Q, HUB_FALLBACK_HARD_MS, false, false, &OUT, &kind) == HUB_USE_NTFY);

  // hub switched off with things queued
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_RESTART, 0);
  check("off: handed back at once", hubTake(Q, 1, false, true, &OUT, &kind) == HUB_USE_NTFY && kind == HUB_K_RESTART);

  // heartbeat freshness drives the ntfy heartbeat
  hubInit(Q, 1);
  check("hb: not fresh before one is taken", !hubHeartbeatFresh(Q, 0));
  hubOffer(Q, hb, HUB_K_HEARTBEAT, 0); attempt(Q, up(), 200, 10);
  check("hb: fresh after", hubHeartbeatFresh(Q, 10 + HUB_HB_FRESH_MS - 1) && !hubHeartbeatFresh(Q, 10 + HUB_HB_FRESH_MS));
  check("hb: nothing to hand back", hubTake(Q, 100000, false, false, &OUT, &kind) == HUB_NOTHING);

  // a restart: what still owes ntfy goes out once, together
  { char bye[3500]; bool high = true;
    hubInit(Q, 1);
    check("restart: nothing owed, nothing sent", hubDrainOwed(Q, bye, sizeof(bye), &high) == 0 && !high && !bye[0]);
    HubEvent a = mkEvent(HUB_NOTE, "OTA skipped", "one"), b = mkEvent(HUB_FAULT, "Low memory", "two");
    hubCopy(b.prio, sizeof(b.prio), "high");
    hubOffer(Q, a, HUB_K_LOG, 0); attempt(Q, up(), 200, 0);            // the hub has this one
    hubOffer(Q, a, HUB_K_LOG, 0); hubOffer(Q, b, HUB_K_LOG, 0);
    hubOffer(Q, hb, HUB_K_HEARTBEAT, 0); hubOffer(Q, b, HUB_K_CRASH, 0); hubOffer(Q, ring, HUB_K_RING, 0);
    HubCond c = up(); c.hold = true;
    check("restart: held by the OTA, not handed back yet", hubPick(Q, c, 12000) < 0
          && hubDrainOwed(Q, bye, sizeof(bye), &high) == 2);
    check("restart: oldest first, high if any", high && !strcmp(bye, "OTA skipped: one\nLow memory: two"));
    check("restart: only once", hubDrainOwed(Q, bye, sizeof(bye), &high) == 0);
    hubInit(Q, 1);
    for (int i = 0; i < HUB_STATUS_SLOTS; i++) hubOffer(Q, mkEvent(HUB_NOTE, "t", std::string(1000, 'x').c_str()), HUB_K_LOG, 0);
    check("restart: a long list is cut to the buffer", hubDrainOwed(Q, bye, sizeof(bye), &high) == HUB_STATUS_SLOTS
          && strlen(bye) == sizeof(bye) - 1);
  }

  // heap
  check("heap: enough", hubHeapOk(HUB_MIN_FREE_HEAP, HUB_MIN_HEAP_BLOCK));
  check("heap: too little free or fragmented", !hubHeapOk(HUB_MIN_FREE_HEAP - 1, HUB_MIN_HEAP_BLOCK)
        && !hubHeapOk(400000, HUB_MIN_HEAP_BLOCK - 1));
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0);
  for (t = 0; t < 50000; t += 100) attempt(Q, up(), HUB_ERR_HEAP, t);
  check("heap: waits, counted once", Q.failed == 1 && hubWaitingCount(Q) == 1);
  attempt(Q, up(), 200, 60000);
  check("heap: retried once there is room", Q.everTaken);

  // yield is not a failure
  hubInit(Q, 1);
  hubOffer(Q, note, HUB_K_LOG, 0); attempt(Q, up(), HUB_ERR_YIELD, 0);
  check("yield: not counted, stays", Q.failed == 0 && hubWaitingCount(Q) == 1);

  // millis() wrap
  hubInit(Q, 1);
  const uint32_t near = 0xFFFFFFFFu - 1000;
  hubOffer(Q, note, HUB_K_LOG, near); attempt(Q, up(), 503, near);
  check("wrap: retry after wrap", hubPick(Q, up(), near + 500) < 0 && hubPick(Q, up(), near + HUB_STATUS_RETRY_MS) >= 0);

  char txt[48];
  hubErrorText(HUB_ERR_CERT, txt, sizeof(txt)); check("error text: certificate", !strcmp(txt, "certificate not trusted"));
  hubErrorText(401, txt, sizeof(txt)); check("error text: code", !strcmp(txt, "HTTP 401"));
}

// ------------------------------------------------------- restart guard
static void testGuard() {
  HubGuard g; memset(&g, 0xA5, sizeof(g));
  check("guard: garbage RTC memory (power-on) is reset", !hubGuardBoot(g, true) && g.count == 0);
  hubGuardRun(g, true, 0);
  check("guard: first crash does not trip", !hubGuardBoot(g, true));
  hubGuardRun(g, true, 0); hubGuardRun(g, true, 600);
  check("guard: second within 30 min trips", hubGuardBoot(g, true));

  hubGuardReset(g); hubGuardRun(g, true, 0); hubGuardBoot(g, true);
  hubGuardRun(g, true, 0);
  for (int i = 0; i < 180; i++) hubGuardRun(g, true, 10);
  check("guard: 30 min of good running forgets the first", !hubGuardBoot(g, true));

  hubGuardReset(g);
  for (int k = 0; k < 2; k++) { hubGuardRun(g, true, 0); for (int i = 0; i < 90; i++) hubGuardRun(g, true, 10); if (k == 0) hubGuardBoot(g, true); }
  check("guard: crashes 15 min of running apart trip", hubGuardBoot(g, true));

  hubGuardReset(g); hubGuardRun(g, true, 0); hubGuardBoot(g, true);
  hubGuardRun(g, true, 0); hubGuardBoot(g, false);            // brownout / requested restart
  check("guard: other restarts are not counted", g.count == 1);
  hubGuardRun(g, true, 0);
  check("guard: ...and do not clear the count", hubGuardBoot(g, true));

  hubGuardReset(g); hubGuardRun(g, false, 0); hubGuardBoot(g, true); hubGuardRun(g, false, 0);
  check("guard: crashes with the hub off never count", !hubGuardBoot(g, true) && g.count == 0);
}

// ------------------------------------------------------- model of the device
// loop() is one thread: every ntfy send blocks it. The hub task is a second
// thread on the other core, driven by the real HubQ functions.
struct Scn {
  const char* name;
  int      result = 200;          // what a hub POST ends with
  uint32_t postMs = 800;          // how long it takes
  uint32_t ntfyMs = 1200;         // one ntfy send
  bool     ntfyUp = true;
  uint32_t dropFrom = 0, dropTo = 0;   // WiFi down
  uint32_t lowFrom = 0, lowTo = 0;     // heap too low
  std::vector<uint32_t> rings;
  std::vector<uint32_t> logs;          // times a status message is logged
  uint32_t until = 400000;
};
struct Run {
  std::vector<uint32_t> crewStarts;    // every crew send attempt
  std::vector<uint32_t> ringPosts;     // start of each ring POST
  std::vector<uint32_t> statusPosts;
  uint32_t ntfyStatusSends = 0, hubTaken = 0, firstCrewEnd = 0;
};

static Run simulate(const Scn& s, bool hubOn) {
  static HubQ q; hubInit(q, 42);
  Run r;
  const uint32_t STEP = 5;
  uint32_t loopFreeAt = 0, hubFreeAt = 0;
  int hubSlot = -1; uint32_t hubNum = 0; int hubRes = 0;
  bool callPending = false, crewInFlight = false, ringQueued = false, statusInFlight = false;
  uint32_t lastTryEnd = 0, callAt = 0, lastHb = 0;
  size_t nextRing = 0, nextLog = 0;
  int slog = 0;
  auto link = [&](uint32_t t) { return !(t >= s.dropFrom && t < s.dropTo); };
  for (uint32_t t = 0; t < s.until; t += STEP) {
    // ---- hub task (its own core)
    if (hubOn && hubSlot >= 0 && t >= hubFreeAt) {
      if (q.e[hubSlot].ev.num == hubNum) hubResult(q, hubSlot, link(t) ? hubRes : HUB_ERR_IO, true, t);
      if (link(t) && hubRes == 200) r.hubTaken++;
      hubSlot = -1;
    }
    if (hubOn && hubSlot < 0 && t % 100 == 0) {
      HubCond c{link(t), callPending, false};
      int i = hubPick(q, c, t);
      if (i >= 0) {
        hubSlot = i; hubNum = q.e[i].ev.num;
        const bool low = t >= s.lowFrom && t < s.lowTo;
        hubRes = low ? HUB_ERR_HEAP : s.result;
        hubFreeAt = t + (low ? STEP : s.postMs);
        if (!low) (q.e[i].kind == HUB_K_RING ? r.ringPosts : r.statusPosts).push_back(t);
        hubSending(q, i);
      }
    }
    // ---- loop()
    if (t < loopFreeAt) continue;
    if (crewInFlight) {                    // the crew send that was blocking has ended
      crewInFlight = false;
      if (!r.firstCrewEnd) r.firstCrewEnd = t;
      if (hubOn && !ringQueued) {          // hubAfterCrewAttempt()
        HubEvent e = mkEvent(HUB_RING, "r", "", callAt);
        hubOffer(q, e, HUB_K_RING, t); ringQueued = true;
      }
      if (s.ntfyUp) callPending = false;
      lastTryEnd = t;
    }
    statusInFlight = false;
    auto startCrew = [&]() {
      r.crewStarts.push_back(t);
      crewInFlight = true;
      loopFreeAt = t + s.ntfyMs;
    };
    if (nextRing < s.rings.size() && t >= s.rings[nextRing]) {   // handleRing()
      nextRing++; callPending = true; callAt = t; ringQueued = false;
      if (link(t)) { startCrew(); continue; }
      lastTryEnd = t;
    }
    if (callPending && link(t) && t - lastTryEnd >= 5000) { startCrew(); continue; }  // serviceCallQueue()
    if (callPending && t - callAt >= 120000) callPending = false;
    auto ntfyStatus = [&]() { r.ntfyStatusSends++; loopFreeAt = t + s.ntfyMs; statusInFlight = true; };
    if (nextLog < s.logs.size() && t >= s.logs[nextLog]) {        // logStatus()
      nextLog++;
      bool taken = false;
      if (hubOn) taken = hubOffer(q, mkEvent(HUB_NOTE, "n", "x", t), HUB_K_LOG, t);
      if (!taken) slog++;
    }
    if (hubOn) {                                                   // serviceHub()
      if (!lastHb || t - lastHb >= HUB_HB_PERIOD_MS) { lastHb = t ? t : 1; hubOffer(q, mkEvent(HUB_HEARTBEAT, "h", "", t), HUB_K_HEARTBEAT, t); }
      uint8_t k; HubEvent out;
      if (hubTake(q, t, callPending, false, &out, &k) == HUB_USE_NTFY) slog++;
    }
    if (slog && link(t) && !callPending && !statusInFlight) { slog--; ntfyStatus(); }
  }
  return r;
}

static void testModel() {
  std::vector<Scn> scns;
  auto add = [&](const char* name) -> Scn& { scns.push_back(Scn{}); scns.back().name = name; scns.back().rings = {60000}; return scns.back(); };
  add("hub fine");
  { Scn& s = add("hub hangs");              s.result = HUB_ERR_IO;      s.postMs = 30000; }
  { Scn& s = add("hub refuses");            s.result = HUB_ERR_CONNECT; s.postMs = 100; }
  { Scn& s = add("bad certificate");        s.result = HUB_ERR_CERT;    s.postMs = 700; }
  { Scn& s = add("revoked key");            s.result = 401; }
  { Scn& s = add("hub busy 503");           s.result = 503; }
  { Scn& s = add("WiFi drops over a ring"); s.dropFrom = 50000; s.dropTo = 90000; }
  { Scn& s = add("WiFi drops mid-post");    s.dropFrom = 62000; s.dropTo = 70000; s.postMs = 5000; }
  { Scn& s = add("low heap");               s.lowFrom = 0; s.lowTo = 200000; }
  { Scn& s = add("ring during a hub post"); s.postMs = 20000; s.rings = {300500, 302000}; }
  { Scn& s = add("ring right at boot (restored call)"); s.rings = {0}; }
  { Scn& s = add("ntfy down");              s.ntfyUp = false; s.ntfyMs = 18000; }
  { Scn& s = add("two calls");              s.rings = {60000, 90000}; }

  for (const Scn& s : scns) {
    const Run off = simulate(s, false), on = simulate(s, true);
    check(std::string("model: crew send starts identical, ") + s.name, !off.crewStarts.empty() && off.crewStarts == on.crewStarts);
    for (uint32_t p : on.ringPosts)
      check(std::string("model: ring POST only after the first crew attempt ended, ") + s.name, p >= on.firstCrewEnd && on.firstCrewEnd);
    if (std::string(s.name) != "low heap" && std::string(s.name) != "ring right at boot (restored call)")
      check(std::string("model: the ring was actually posted, ") + s.name, !on.ringPosts.empty());
    check(std::string("model: hub off never posts, ") + s.name, off.ringPosts.empty() && off.statusPosts.empty());
  }
  // ring start moved across a whole heartbeat + retry cycle
  for (uint32_t at = 298000; at < 312000; at += 35) {
    Scn s; s.name = "sweep"; s.rings = {at}; s.result = HUB_ERR_IO; s.postMs = 9000;
    const Run off = simulate(s, false), on = simulate(s, true);
    if (off.crewStarts != on.crewStarts) { check("model: sweep identical", false); break; }
  }
  { Scn s; s.name = "ntfy down"; s.ntfyUp = false; s.ntfyMs = 18000; s.rings = {60000};
    const Run on = simulate(s, true);
    check("model: ntfy down -> ring still reaches the hub right after the first attempt",
          !on.ringPosts.empty() && on.ringPosts[0] <= 60000 + 18000 + 200); }
  { Scn s; s.name = "status ok"; s.rings = {}; s.logs = {100000, 101000};
    const Run on = simulate(s, true), off = simulate(s, false);
    check("model: status the hub took stays off ntfy", on.ntfyStatusSends == 0 && off.ntfyStatusSends == 2); }
  { Scn s; s.name = "status, hub down"; s.rings = {}; s.logs = {100000, 101000}; s.result = HUB_ERR_CONNECT;
    const Run on = simulate(s, true);
    check("model: status the hub did not take goes to ntfy once each", on.ntfyStatusSends == 2); }
  // With status traffic: a hand-back is a blocking ntfy send at a LATER moment
  // than today's, so a ring can meet it where it would not have before. The wait
  // it can cause is never longer than today's (one ntfy send).
  { uint32_t worstOn = 0, worstOff = 0;
    for (uint32_t at = 99000; at < 130000; at += 25) {
      Scn s; s.name = "status"; s.rings = {at}; s.logs = {100000}; s.result = HUB_ERR_CONNECT;
      for (int on = 0; on < 2; on++) {
        const Run r = simulate(s, on);
        const uint32_t late = r.crewStarts[0] - at;
        uint32_t& w = on ? worstOn : worstOff;
        w = std::max(w, late);
      }
    }
    check("model: worst wait behind a status send is no worse with the hub on", worstOn <= worstOff && worstOff <= 1200);
  }
}

// ------------------------------------------------------- tapout.ino itself
static std::string slurp(const char* path) {
  std::ifstream f(path); std::stringstream ss; ss << f.rdbuf(); return ss.str();
}
static std::string body(const std::string& src, const std::string& head) {
  size_t a = src.find("\n" + head);
  if (a == std::string::npos) return "";
  size_t b = src.find("\n}", a + 1);
  return src.substr(a, b - a);
}
static void testSketch() {
  const std::string src = slurp("tapout/tapout.ino");
  check("sketch: found (run from the repo root)", !src.empty());
  if (src.empty()) return;
  for (const char* fn : {"static bool sendNtfy(const char* url, const char* title, const char* message,\n                     const char* priority, const char* tags) {",
                         "static void serviceCallQueue() {", "static void triggerRingPipeline(bool simulated) {",
                         "static void handleRing() {", "static void ringSample() {"}) {
    const std::string b = body(src, fn);
    check(std::string("sketch: crew path has no hub code: ") + std::string(fn).substr(0, 40), !b.empty() && b.find("hub") == std::string::npos);
  }
  const std::string fire = body(src, "static void fireCallAlert(bool simulated) {");
  size_t send = fire.find("sendNtfy(url, title, msg, prio, tags)"), hook = fire.find("hubAfterCrewAttempt(");
  check("sketch: the one hub call in fireCallAlert is after the crew send",
        send != std::string::npos && hook != std::string::npos && hook > send && fire.find("hub", 0) == hook);

  // every status title has a hub type/code
  int titles = 0;
  for (const char* call : {"logStatus(", "logStatusDirect("}) {
    for (size_t p = src.find(call); p != std::string::npos; p = src.find(call, p + 1)) {
      size_t i = p + strlen(call);
      if (src[i] != '"' && src.compare(i, 7, "callAtt") && src.compare(i, 7, "hadCall")) continue;  // declarations / pass-throughs
      const size_t end = src.find(src[i] == '"' ? "\"," : ",\n", i + 1);
      std::string expr = src.substr(i, end - i + 1);
      for (size_t a = expr.find('"'); a != std::string::npos; a = expr.find('"', expr.find('"', a + 1) + 1)) {
        const std::string t = expr.substr(a + 1, expr.find('"', a + 1) - a - 1);
        uint8_t ty; const char* code;
        check("sketch: title mapped: " + t, hubMapTitle(t.c_str(), &ty, &code));
        titles++;
      }
    }
  }
  check("sketch: titles were found", titles >= 22);
  for (const char* t : {"OTA update found", "OTA check (manual)", "Undelivered call before restart"})
    check(std::string("sketch: goes straight to ntfy: ") + t,
          src.find(std::string("logStatusDirect(\"") + t + "\"") != std::string::npos);
}

int main() {
  testSettings();
  testUrlChange();
  testNtfyHeartbeat();
  testJson();
  testAnswer();
  testQueue();
  testGuard();
  testModel();
  testSketch();
  printf("%d passed, %d failed\n", passes, fails);
  return fails ? 1 : 0;
}
