// src/scanner.cpp  — passive AP + client observation
#include "scanner.h"
#include "capabilities.h"
#include <string.h>
#include <Arduino.h>

#if defined(ESP8266)
  #include <ESP8266WiFi.h>
  extern "C" {
    #include <user_interface.h>
  }
#elif defined(ESP32)
  #include <WiFi.h>
  #include <esp_wifi.h>
#endif

namespace scan {

static std::vector<ClientSeen> g_clients;

static void on_frame(uint8_t* buf, uint16_t len) {
  if (len < 24) return;
  uint8_t fc0 = buf[0];
  uint8_t type = (fc0 >> 2) & 0x03;
  if (type != 0) return;                 // mgmt only
  const uint8_t* src = buf + 10;         // SA
  if (src[0] & 0x01) return;             // skip multicast
  for (auto& c : g_clients) {
    if (memcmp(c.mac, src, 6) == 0) {
      c.last_seen_ms = millis();
      c.frames++;
      return;
    }
  }
  ClientSeen c{};
  memcpy(c.mac, src, 6);
  c.last_seen_ms = millis();
  c.frames = 1;
  g_clients.push_back(c);
}

#if defined(ESP8266)
static void rx_cb_8266(uint8_t* buf, uint16_t len) { on_frame(buf, len); }
#elif defined(ESP32)
static void rx_cb_esp32(void* buf, wifi_promiscuous_pkt_type_t) {
  auto* p = static_cast<wifi_promiscuous_pkt_t*>(buf);
  on_frame(p->payload, p->rx_ctrl.sig_len);
}
#endif

void begin() { g_clients.clear(); }

std::vector<ApInfo> scan_aps() {
  std::vector<ApInfo> out;
#if defined(ESP8266)
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  int n = WiFi.scanNetworks(false, true);
  for (int i = 0; i < n; ++i) {
    ApInfo a{};
    String ssid = WiFi.SSID(i);
    strncpy(a.ssid, ssid.c_str(), 32);
    a.hidden   = (ssid.length() == 0);
    a.channel  = (uint8_t)WiFi.channel(i);
    a.rssi     = WiFi.RSSI(i);
    a.security = (uint8_t)WiFi.encryptionType(i);
    const uint8_t* b = WiFi.BSSID(i);
    if (b) memcpy(a.bssid, b, 6);
    a.pmf = false;                       // 8266 scan API exposes no PMF hint
    out.push_back(a);
  }
  WiFi.scanDelete();
#elif defined(ESP32)
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  int n = WiFi.scanNetworks(false, true);
  for (int i = 0; i < n; ++i) {
    ApInfo a{};
    String ssid = WiFi.SSID(i);
    strncpy(a.ssid, ssid.c_str(), 32);
    a.hidden   = (ssid.length() == 0);
    a.channel  = (uint8_t)WiFi.channel(i);
    a.rssi     = WiFi.RSSI(i);
    a.security = (uint8_t)WiFi.encryptionType(i);
    const uint8_t* b = WiFi.BSSID(i);
    if (b) memcpy(a.bssid, b, 6);
    a.pmf = (a.security != 0);           // open = 0, secured => PMF-capable hint
    out.push_back(a);
  }
  WiFi.scanDelete();
#endif
  return out;
}

void scan_clients_begin(uint8_t channel) {
  g_clients.clear();
#if defined(ESP8266)
  wifi_set_channel(channel);
  wifi_promiscuous_enable(0);
  wifi_set_promiscuous_rx_cb(rx_cb_8266);
  wifi_promiscuous_enable(1);
#elif defined(ESP32)
  esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous_rx_cb(rx_cb_esp32);
  esp_wifi_set_promiscuous(true);
#endif
}

void scan_clients_end() {
#if defined(ESP8266)
  wifi_promiscuous_enable(0);
  wifi_set_promiscuous_rx_cb(nullptr);
#elif defined(ESP32)
  esp_wifi_set_promiscuous(false);
#endif
}

std::vector<ClientSeen> scan_clients_snapshot() { return g_clients; }

} // namespace scan
