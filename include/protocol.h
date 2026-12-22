// include/protocol.h  — shared wire contract, both targets
#pragma once
#include <stdint.h>
#include <stddef.h>

namespace proto {

constexpr uint32_t kSerialBaud = 115200;
constexpr size_t   kMaxLine     = 512;

enum class Cmd : uint8_t {
  HELLO, PING, STATUS, SCAN_APS, SCAN_CLIENTS,
  RUN_TEST, STOP, INJECT, SET, GET, C2, UNKNOWN
};

enum class Err : int16_t {
  OK = 0,
  INVALID_MAC = 1,
  INVALID_ARGS = 2,
  TIMEOUT = 3,
  UNSUPPORTED_BAND = 4,
  UNSUPPORTED_TARGET = 5,
  NOT_READY = 6,
  BUSY = 7,
  DENIED = 8,
  INTERNAL = 9
};

enum class ReportMode : uint8_t {
  EVASION_TEST,     // "detection_evasion_test"
  LOSS_VALIDATION   // "packet_loss_validation"
};

enum class InjectKind : uint8_t { DEAUTH, DISASSOC, BEACON, PROBE_RESP };

Cmd         parse_cmd(const char* s);
const char* err_name(Err e);
const char* report_mode_name(ReportMode m);

bool parse_mac(const char* s, uint8_t out[6]);
void mac_to_str(const uint8_t m[6], char* out /* >=18 */);

// 802.11 mgmt frame builders. Return bytes written, 0 on failure.
size_t build_deauth(uint8_t* buf, size_t cap,
                    const uint8_t bssid[6], const uint8_t sta[6], uint16_t reason);
size_t build_disassoc(uint8_t* buf, size_t cap,
                      const uint8_t bssid[6], const uint8_t sta[6], uint16_t reason);
size_t build_beacon(uint8_t* buf, size_t cap,
                    const uint8_t bssid[6], const uint8_t ssid[32],
                    uint8_t ssid_len, uint8_t channel);

} // namespace proto
