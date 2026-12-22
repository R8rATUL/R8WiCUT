// include/scanner.h
#pragma once
#include <stdint.h>
#include <vector>

namespace scan {

struct ApInfo {
  uint8_t bssid[6];
  uint8_t channel;
  int32_t rssi;
  uint8_t security;
  bool    pmf;
  char    ssid[33];
  bool    hidden;
};

struct ClientSeen {
  uint8_t  mac[6];
  uint32_t last_seen_ms;
  int32_t  rssi;
  uint16_t frames;
};

void begin();
std::vector<ApInfo> scan_aps();
void scan_clients_begin(uint8_t channel);
void scan_clients_end();
std::vector<ClientSeen> scan_clients_snapshot();

} // namespace scan
