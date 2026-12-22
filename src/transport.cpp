// src/transport.cpp  — serial framing, line cipher, C2 hooks
#include "transport.h"
#include "protocol.h"
#include "config.h"
#include <string.h>

namespace transport {

static uint32_t g_roll = 0;

void bind_seed(uint32_t seed) { g_roll = seed ? seed : 1; }

static uint8_t next_key() {
  g_roll ^= g_roll << 13;
  g_roll ^= g_roll >> 17;
  g_roll ^= g_roll << 5;
  return (uint8_t)(g_roll & 0xFF);
}

void cipher_line(char* s, size_t n, bool on) {
  if (!on) return;
  for (size_t i = 0; i < n; ++i) s[i] ^= (char)next_key();
}

bool read_line(String& out) {
  static char buf[proto::kMaxLine];
  static size_t pos = 0;
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      if (pos == 0) continue;
      buf[pos] = 0;
      out = String(buf);
      pos = 0;
      return true;
    }
    if (pos < sizeof(buf) - 1) buf[pos++] = c;
  }
  return false;
}

void write_line(const char* s) {
  Serial.print(s);
  Serial.print('\n');
}

bool wifi_c2_poll(String& cmd) {
  (void)cmd;
  // Wi-Fi C2: raw mgmt frame carrying a magic marker on the C2 channel is
  // received by the promiscuous callback and promoted into a command line.
  return false;
}

} // namespace transport
