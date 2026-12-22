// include/config.h
#pragma once
#include <stdint.h>

namespace cfg {

enum Flags : uint32_t {
  F_CRITICAL_LOCK   = 1u << 0,  // skip gateway/critical MACs
  F_MAC_RANDOMIZE   = 1u << 1,
  F_BEACON_SUPPRESS = 1u << 2,
  F_AUTO_RECONNECT  = 1u << 3,
  F_OBFUSCATE       = 1u << 4,  // XOR line cipher with session key
  F_SILENT_DROP     = 1u << 5,  // drop nonessential acks
  F_SCOPE_ENFORCE   = 1u << 6,  // OFF by default => arbitrary BSSID/MAC allowed
  F_BLE_C2          = 1u << 7,
  F_WIFI_C2         = 1u << 8,
};

struct Config {
  uint32_t flags          = 0;
  uint8_t  heartbeat_sec  = 5;
  uint8_t  scan_dwell_sec = 2;
  uint32_t session_seed   = 0x5A17C0DE;
  uint8_t  spoof_mac[6]   = {0x02, 0, 0, 0, 0, 1};
  uint8_t  c2_channel     = 1;
  char     c2_ssid[33]    = "evasion-net";
};

Config defaults();
inline bool has(const Config& c, uint32_t f) { return (c.flags & f) != 0; }
inline void set(Config& c, uint32_t f, bool on) {
  if (on) c.flags |= f; else c.flags &= ~f;
}

// Persistent, XOR-obfuscated store (NVS on ESP32, EEPROM on ESP8266).
bool load(Config& out);
bool save(const Config& in);

} // namespace cfg
