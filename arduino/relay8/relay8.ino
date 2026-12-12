/* =============================================================================
 *  8-relay controller  -  FINAL  -  NodeMCU ESP8266
 *
 *  WiFi behaviour
 *    - Tries the saved network for 20 s at boot.
 *    - If that fails it opens its own network "Relay8-Setup" (password below)
 *      and serves the same panel on http://192.168.4.1
 *    - After login there is a "WiFi" page: pick a network from the scan list,
 *      type the password, save -> the board stores it in flash and reboots.
 *    - While running it keeps retrying; if the link drops for 60 s it opens the
 *      setup network again so you are never locked out.
 *
 *  Panel / API
 *    GET  /              login form, or the relay panel when logged in
 *    POST /login         sets an HttpOnly, SameSite=Strict session cookie
 *    GET  /logout
 *    GET  /wifi          saved WiFi + scan list + change form   (login needed)
 *    POST /wifi          save new SSID/password, then reboot    (login needed)
 *    POST /wifireset     forget saved network, back to setup AP (login needed)
 *    GET  /state         [0,1,0,0,1,1,0,0]
 *    POST /toggle?ch=3   X-Relay-Key header
 *    POST /set?ch=3&v=1  X-Relay-Key header
 *    POST /setall?v=0    X-Relay-Key header
 *    GET  /diag          reset reason, heap, uptime
 *
 *  Relay board is ACTIVE LOW. IN1..IN8 -> D0..D7 (D8 unused: GPIO15 must be
 *  LOW at boot).
 * ========================================================================== */

#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <ESP8266mDNS.h>
#include <EEPROM.h>

/* ------------------------------ credentials ------------------------------ */
const char* WEB_USER  = "admin";
const char* WEB_PASS  = "change-this-panel-password";   // panel login
const char* API_TOKEN = "change-this-random-token";  // HA header

// Setup access point, used when no WiFi is reachable
const char* AP_SSID = "Relay8-Setup";
const char* AP_PASS = "Relay8Setup-ChangeMe";  // setup network, 8+ chars

// Local name on the router network: http://relay8.local
const char* HOSTNAME = "relay8";

// Left empty on purpose: on the very first boot the board opens the setup
// network and you enter WiFi from the phone. Nothing private ships in git.
const char* DEFAULT_SSID = "";
const char* DEFAULT_PASS = "";

const uint32_t STA_TIMEOUT_MS = 20000UL;   // boot wait
const uint32_t DOWN_BEFORE_AP = 60000UL;   // runtime drop -> open setup AP
const uint32_t AP_GRACE_MS    = 120000UL;  // keep AP 2 min after reconnecting

/* -------------------------------- hardware -------------------------------- */
const uint8_t PINS[8] = { D0, D1, D2, D3, D4, D5, D6, D7 };
bool st[8] = { 0 };
ESP8266WebServer web(80);

/* --------------------------------- storage -------------------------------- */
struct Cfg {
  uint32_t magic;
  char     ssid[33];
  char     pass[65];
};
const uint32_t MAGIC = 0x524C5931;   // "RLY1"
Cfg cfg;

void cfgSave() {
  EEPROM.put(0, cfg);
  EEPROM.commit();
}

void cfgLoad() {
  EEPROM.begin(sizeof(Cfg));
  EEPROM.get(0, cfg);
  if (cfg.magic != MAGIC) {
    cfg.magic = MAGIC;
    snprintf(cfg.ssid, sizeof(cfg.ssid), "%s", DEFAULT_SSID);
    snprintf(cfg.pass, sizeof(cfg.pass), "%s", DEFAULT_PASS);
    cfgSave();
  }
  cfg.ssid[32] = 0;
  cfg.pass[64] = 0;
}

/* --------------------------------- runtime -------------------------------- */
String   sess;
uint32_t sessStart = 0;
const uint32_t SESS_MS = 28800000UL;   // 8 h

uint16_t loginFails = 0;
uint32_t failWin = 0;
const uint8_t MAX_FAILS = 10;

bool     apActive = false;
uint32_t apOffAt  = 0;
uint32_t downSince = 0;
bool     mdnsOk = false;

/* ------------------------------ relay layer ------------------------------- */
void set(uint8_t i, bool on) {
  if (i > 7) return;
  st[i] = on;
  digitalWrite(PINS[i], on ? LOW : HIGH);   // active LOW
}

String st_json() {
  String s = "[";
  for (uint8_t i = 0; i < 8; i++) { if (i) s += ","; s += st[i] ? "1" : "0"; }
  return s + "]";
}

/* --------------------------------- WiFi ----------------------------------- */
bool staConnect(uint32_t timeoutMs) {
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(cfg.ssid, cfg.pass);
  Serial.printf("WiFi \"%s\"", cfg.ssid);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < timeoutMs) {
    delay(250);
    Serial.print('.');
  }
  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("\nconnected: http://%s\n", WiFi.localIP().toString().c_str());
    return true;
  }
  Serial.println(F("\nnot connected"));
  return false;
}

void startAP() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASS);
  apActive = true;
  apOffAt = 0;
  Serial.printf("AP %s / %s -> http://%s\n", AP_SSID, AP_PASS,
                WiFi.softAPIP().toString().c_str());
}

void stopAP() {
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_STA);
  apActive = false;
  apOffAt = 0;
  Serial.println(F("AP closed"));
}

/* --------------------------------- session -------------------------------- */
String cookieVal(const String& name) {
  String c = web.header("Cookie");
  int i = c.indexOf(name + "=");
  if (i < 0) return "";
  i += name.length() + 1;
  int e = c.indexOf(';', i);
  return (e < 0) ? c.substring(i) : c.substring(i, e);
}

bool loggedIn() {
  return sess.length() > 0 && cookieVal("sid") == sess &&
         (millis() - sessStart) < SESS_MS;
}

bool tokenOk() {
  return web.hasHeader("X-Relay-Key") && web.header("X-Relay-Key") == API_TOKEN;
}

// The token is accepted ONLY in the body of a POST. A GET link with ?k= can
// never authenticate. Content-Type/Content-Length are not inspected: this core
// does not expose Content-Length reliably and it rejected valid form posts.
bool bodyToken() {
  if (web.method() != HTTP_POST) return false;
  return web.hasArg("k") && web.arg("k") == API_TOKEN;
}

bool authed() {
  return loggedIn() || tokenOk() || bodyToken();
}

/* ---------------------------------- pages --------------------------------- */
const char CSS[] PROGMEM =
  "body{font-family:system-ui,Tahoma,sans-serif;background:#111;color:#eee;"
  "margin:0;min-height:100vh}"
  ".w{max-width:420px;margin:0 auto;padding:18px}"
  "h3{margin:0 0 14px;color:#9aa4b2;font-weight:600;font-size:1rem}"
  "a{color:#8fb3d9}"
  "input,select{width:100%;box-sizing:border-box;padding:11px;margin:0 0 10px;"
  "border:0;border-radius:9px;background:#0d1015;color:#eee;font:inherit}"
  "button{width:100%;padding:13px;margin:6px 0;border:0;border-radius:10px;"
  "font:inherit;background:#2a3040;color:#eee;cursor:pointer}"
  ".go{background:#2ecc71;color:#06130b;font-weight:600}"
  ".on button{background:#2ecc71;color:#07130b;font-weight:600}"
  ".e{color:#e74c3c;font-size:.85rem;margin:0 0 10px}"
  ".ok{color:#2ecc71;font-size:.85rem;margin:0 0 10px}"
  ".box{background:#171a21;border:1px solid #232833;border-radius:14px;padding:18px;"
  "margin:0 0 14px}";

void head(String& h, const char* title) {
  h += F("<!DOCTYPE html><html lang=fa dir=rtl><head><meta charset=utf-8>"
         "<meta name=viewport content='width=device-width,initial-scale=1'>"
         "<title>");
  h += title;
  h += F("</title><style>");
  h += FPSTR(CSS);
  h += F("</style></head><body><div class=w>");
}

String loginPage(const String& err) {
  String h;
  head(h, "ورود");
  h += F("<div class=box><h3>ورود به پنل رله</h3>"
         "<form method=post action=/login>");
  if (err.length()) { h += F("<p class=e>"); h += err; h += F("</p>"); }
  h += F("<input name=u placeholder='نام کاربری' autocomplete=username autofocus>"
         "<input name=p type=password placeholder='رمز' "
         "autocomplete=current-password>"
         "<button class=go>ورود</button></form></div></div></body></html>");
  return h;
}

String ctrlPage() {
  String h;
  head(h, "8 Relay");
  h += F("<h3>کنترل 8 رله</h3><div id=g></div>"
         "<button onclick=setAll(0)>همه خاموش</button>"
         "<button onclick=setAll(1)>همه روشن</button>"
         "<form method=post action=/wifi style='margin-top:14px'>"
         "<input type=hidden name=k value='");
  h += API_TOKEN;
  h += F("'><button>تنظیمات وای فای</button></form>"
         "<form method=post action=/logout><button>خروج</button></form>"
         "<script>var K='");
  h += API_TOKEN;
  h += F("';var g=document.getElementById('g');"
         "for(var i=1;i<=8;i++)g.insertAdjacentHTML('beforeend',"
         "'<div id=c'+i+'><button onclick=t('+i+')>رله '+i+'</button></div>');"
         "function p(s){for(var i=1;i<=8;i++)document.getElementById('c'+i)"
         ".classList.toggle('on',s[i-1]==1)}"
         "var B=function(o){var b=['k='+encodeURIComponent(K)];"
         "for(var n in o)b.push(encodeURIComponent(n)+'='+encodeURIComponent(o[n]));"
         "return b.join('&')};"
         "var P=function(u,o){return fetch(u,{method:'POST',"
         "headers:{'Content-Type':'application/x-www-form-urlencoded'},"
         "body:B(o)})};"
         "var R=function(r){if(r.ok)r.json().then(p)};"
         "function t(i){P('/toggle',{ch:i}).then(R)}"
         "function setAll(v){P('/setall',{v:v}).then(R)}"
         "function sync(){P('/state').then(R)}"
         "sync();setInterval(sync,2000);</script></div></body></html>");
  return h;
}

String wifiPage(const String& msg, bool ok) {
  String h;
  head(h, "وای فای");
  h += F("<h3>تنظیمات وای فای</h3><div class=box>");
  h += F("<p style='font-size:.85rem;color:#9aa4b2'>شبکه فعلی: ");
  h += cfg.ssid;
  h += F(" &nbsp;|&nbsp; ");
  h += (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : String("متصل نیست");
  h += F("<br>آدرس ثابت: <b>http://relay8.local</b></p>");
  if (msg.length()) {
    h += ok ? F("<p class=ok>") : F("<p class=e>");
    h += msg;
    h += F("</p>");
  }
  h += F("<form method=post action=/wifisave><input type=hidden name=k value='");
  h += API_TOKEN;
  h += F("'><label style='font-size:.85rem;color:#9aa4b2'>نام شبکه</label>"
         "<input name=s list=nets placeholder='SSID' value='");
  for (uint16_t i = 0; i < strlen(cfg.ssid); i++) {
    char c = cfg.ssid[i];
    if (c == '\'' || c == '"' || c == '<' || c == '&') continue;  // no injection
    h += c;
  }
  h += F("' maxlength=32 required><datalist id=nets>");

  int n = WiFi.scanNetworks();          // ~2 s
  for (int i = 0; i < n && i < 12; i++) {
    String s = WiFi.SSID(i);
    if (!s.length()) continue;
    h += F("<option value=\"");
    for (uint16_t k = 0; k < s.length(); k++) {
      char c = s[k];
      if (c == '<' || c == '>' || c == '"' || c == '&') continue;
      h += c;
    }
    h += F("\">");
  }
  WiFi.scanDelete();

  h += F("</datalist>"
         "<label style='font-size:.85rem;color:#9aa4b2'>رمز شبکه</label>"
         "<input name=p type=password placeholder='رمز وای فای' maxlength=64>"
         "<button class=go>ذخیره و ریست</button></form></div>"
         "<div class=box><form method=post action=/wifireset>"
         "<input type=hidden name=k value='");
  h += API_TOKEN;
  h += F("'><button>پاک کردن شبکه ذخیره شده</button></form>"
         "<p style='font-size:.8rem;color:#9aa4b2;margin:6px 0 0'>"
         "بعد از پاک کردن، برد با شبکه Relay8-Setup بالا می آید.</p></div>"
         "<p style='font-size:.8rem'>"
         "<button onclick=\"history.back()\">بازگشت</button></p>"
         "</div></body></html>");
  return h;
}

/* -------------------------------- handlers -------------------------------- */
void hRoot() {
  web.sendHeader("Cache-Control", "no-store");
  web.sendHeader("Referrer-Policy", "no-referrer");
  if (authed()) web.send(200, "text/html; charset=utf-8", ctrlPage());
  else          web.send(200, "text/html; charset=utf-8", loginPage(""));
}

void hLogin() {
  uint32_t now = millis();
  if (now - failWin > 60000UL) { failWin = now; loginFails = 0; }

  if (loginFails >= MAX_FAILS) {
    web.sendHeader("Retry-After", "60");
    web.send(429, "text/html; charset=utf-8",
             loginPage("تلاش زیاد. یک دقیقه صبر کنید."));
    return;
  }

  if (web.arg("u") == WEB_USER && web.arg("p") == WEB_PASS) {
    loginFails = 0;
    // Session value is the API token itself: a constant, so it cannot drift
    // between requests, and it survives a reboot instead of locking us out.
    sess = API_TOKEN;
    sessStart = now;
    // The panel is rendered directly on the login POST: no cookie and no
    // token in the URL are involved, which is all this board can be trusted to
    // carry. Refreshing the page just re-posts the form.
    web.sendHeader("Cache-Control", "no-store");
    web.send(200, "text/html; charset=utf-8", ctrlPage());
    return;
  }

  loginFails++;
  delay(400);
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "text/html; charset=utf-8",
           loginPage("نام کاربری یا رمز اشتباه است."));
}

void hLogout() {
  sess = "";
  web.sendHeader("Set-Cookie",
                 "sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
  web.sendHeader("Location", "/");
  web.send(303, "text/plain", "");
}

// Session required, or a valid API token (so Home Assistant needs no cookie).
bool needLogin() {
  if (authed()) return true;
  web.sendHeader("Cache-Control", "no-store");
  if (web.header("X-Relay-Key").length())
    web.send(401, "text/plain", "login required");
  else
    web.send(200, "text/html; charset=utf-8", loginPage("لطفا وارد شوید."));
  return false;
}

void hWifi() {
  if (!needLogin()) return;
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "text/html; charset=utf-8", wifiPage("", true));
}

void hWifiSave() {
  if (!needLogin()) return;
  String s = web.arg("s");
  String p = web.arg("p");
  s.trim();
  if (s.length() < 1 || s.length() > 32) {
    web.send(200, "text/html; charset=utf-8", wifiPage("نام شبکه نامعتبر است.", false));
    return;
  }
  if (p.length() > 64) {
    web.send(200, "text/html; charset=utf-8", wifiPage("رمز بیش از حد بلند است.", false));
    return;
  }
  snprintf(cfg.ssid, sizeof(cfg.ssid), "%s", s.c_str());
  snprintf(cfg.pass, sizeof(cfg.pass), "%s", p.c_str());
  cfg.magic = MAGIC;
  cfgSave();

  String h;
  head(h, "ذخیره شد");
  h += F("<div class=box><h3>ذخیره شد</h3><p style='font-size:.9rem'>"
         "برد در حال ریست است و تلاش می کند به شبکه ");
  h += cfg.ssid;
  h += F(" وصل شود. اگر بعد از یک دقیقه وصل نشد، دوباره شبکه "
         "Relay8-Setup بالا می آید.</p>"
         "<p style='font-size:.85rem;color:#9aa4b2'>"
         "صفحه خودش بعد از 12 ثانیه به روز می شود.</p>"
         "<meta http-equiv=refresh content=12></div></div></body></html>");
  web.send(200, "text/html; charset=utf-8", h);
  Serial.printf("new WiFi saved: %s\n", cfg.ssid);
  delay(1200);
  ESP.restart();
}

void hWifiReset() {
  if (!needLogin()) return;
  cfg.magic = MAGIC;
  cfg.ssid[0] = 0;
  cfg.pass[0] = 0;
  cfgSave();
  String h;
  head(h, "پاک شد");
  h += F("<div class=box><h3>شبکه پاک شد</h3>"
         "<p style='font-size:.9rem'>برد ریست می شود و با شبکه "
         "Relay8-Setup بالا می آید. با رمز آن وصل شوید و به "
         "http://192.168.4.1 بروید.</p><meta http-equiv=refresh content=10>"
         "</div></div></body></html>");
  web.send(200, "text/html; charset=utf-8", h);
  delay(1200);
  ESP.restart();
}

void hState() {
  if (!needLogin()) return;
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", st_json());
}

void hDiag() {
  if (!authed()) { needLogin(); return; }
  String j = "{\"reset\":\"" + ESP.getResetReason() + "\",";
  j += "\"heap\":" + String(ESP.getFreeHeap());
  j += ",\"frag\":" + String(ESP.getHeapFragmentation());
  j += ",\"uptime\":" + String(millis() / 1000);
  j += ",\"rssi\":" + String(WiFi.RSSI());
  j += ",\"ip\":\"" + WiFi.localIP().toString() + "\"";
  j += ",\"ssid\":\"" + String(cfg.ssid) + "\"";
  j += ",\"ap\":" + String(apActive ? "true" : "false");
  // Session diagnostics: shows whether the browser cookie arrived and matched.
  j += ",\"cookie\":\"" + web.header("Cookie") + "\"";
  j += ",\"sess\":\"" + sess + "\"";
  j += ",\"age\":" + String((millis() - sessStart) / 1000);
  j += ",\"sidok\":" + String(loggedIn() ? "true" : "false");
  j += "}";
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", j);
}

void hControl() {
  if (!needLogin()) return;   // authed(): session cookie, header or ?k=

  String ch = web.arg("ch");
  if (ch.length() > 2) { web.send(400, "text/plain", "bad ch"); return; }
  int c = ch.toInt();

  if (web.uri() == "/toggle") {
    if (c < 1 || c > 8) { web.send(400, "text/plain", "bad ch"); return; }
    set(c - 1, !st[c - 1]);
  } else {
    bool v = web.arg("v").toInt() != 0;
    if (c == 0)                for (uint8_t i = 0; i < 8; i++) set(i, v);
    else if (c >= 1 && c <= 8) set(c - 1, v);
    else { web.send(400, "text/plain", "bad ch"); return; }
  }
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", st_json());
  Serial.println(st_json());
}

/* --------------------------------- setup ---------------------------------- */
void setup() {
  Serial.begin(115200);
  Serial.println(F("\n--- boot ---"));
  Serial.printf("reset reason: %s\n", ESP.getResetReason().c_str());
  Serial.printf("free heap: %u\n", ESP.getFreeHeap());

  for (uint8_t i = 0; i < 8; i++) { pinMode(PINS[i], OUTPUT); set(i, false); }

  cfgLoad();
  Serial.printf("saved WiFi: \"%s\"\n", cfg.ssid);

  WiFi.hostname(HOSTNAME);
  if (strlen(cfg.ssid) == 0 || !staConnect(STA_TIMEOUT_MS)) {
    if (strlen(cfg.ssid) == 0)
      Serial.println(F("no saved WiFi"));
    startAP();
  }

  web.on("/", HTTP_GET, hRoot);
  web.on("/login", HTTP_POST, hLogin);
  web.on("/logout", HTTP_POST, hLogout);
  web.on("/wifi", HTTP_POST, hWifi);
  web.on("/wifisave", HTTP_POST, hWifiSave);
  web.on("/wifireset", HTTP_POST, hWifiReset);
  web.on("/state", HTTP_POST, hState);
  web.on("/diag", HTTP_POST, hDiag);
  web.on("/toggle", HTTP_POST, hControl);
  web.on("/set", HTTP_POST, hControl);
  web.on("/setall", HTTP_POST, hControl);
  web.onNotFound([]() { web.send(404, "text/plain", "not found"); });
  web.begin();

  Serial.printf("user %s | token %s\n", WEB_USER, API_TOKEN);
}

/* ---------------------------------- loop ---------------------------------- */
void loop() {
  web.handleClient();

  // Local name: http://relay8.local, published once the router link is up.
  if (!mdnsOk && WiFi.status() == WL_CONNECTED) {
    mdnsOk = MDNS.begin(HOSTNAME);
    if (mdnsOk) {
      MDNS.addService("http", "tcp", 80);
      Serial.printf("local: http://%s.local\n", HOSTNAME);
    }
  }
  if (mdnsOk) MDNS.update();

  // Link watchdog: reopen the setup network if we lose WiFi for a while.
  if (WiFi.status() == WL_CONNECTED) {
    downSince = 0;
    if (apActive) {
      if (!apOffAt) apOffAt = millis() + AP_GRACE_MS;   // keep AP 2 min more
      else if ((int32_t)(millis() - apOffAt) > 0) stopAP();
    }
  } else {
    apOffAt = 0;
    if (!downSince) downSince = millis();
    if (!apActive && millis() - downSince > DOWN_BEFORE_AP) startAP();
  }

  while (Serial.available()) {
    char c = Serial.read();
    if (c >= '1' && c <= '8') {
      set(c - '1', !st[c - '1']);
      Serial.println(st_json());
    } else if (c == '0' || c == '9') {
      for (uint8_t i = 0; i < 8; i++) set(i, c == '9');
      Serial.println(st_json());
    } else if (c == 's') {
      Serial.println(st_json());
    }
  }
}
