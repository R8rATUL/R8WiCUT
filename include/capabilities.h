// include/capabilities.h
#pragma once
#include <stdint.h>

#if !defined(ESP8266) && !defined(ESP32)
  #error "esp-worker: build target must be ESP8266 or ESP32"
#endif

namespace cap {

#if defined(ESP8266)
  #define SMITH_TARGET_NAME "esp8266"
  constexpr bool    kHasRawInject   = true;   // wifi_send_pkt_freedom
  constexpr bool    kHasPromiscuous = true;
  constexpr bool    kHasBle         = false;
  constexpr bool    kHas80211Tx     = false;
  constexpr uint8_t kMaxChannel     = 14;
  constexpr bool    kSupports5g     = false;
#elif defined(ESP32)
  #define SMITH_TARGET_NAME "esp32"
  constexpr bool    kHasRawInject   = true;   // esp_wifi_80211_tx
  constexpr bool    kHasPromiscuous = true;
  constexpr bool    kHasBle         = true;
  constexpr bool    kHas80211Tx     = true;
  constexpr uint8_t kMaxChannel     = 14;
  constexpr bool    kSupports5g     = false;
#endif

inline bool channel_supported(uint8_t ch) {
  return ch >= 1 && ch <= kMaxChannel;
}
inline bool is_broadcast(const uint8_t m[6]) {
  return m[0] == 0xFF && m[1] == 0xFF && m[2] == 0xFF &&
         m[3] == 0xFF && m[4] == 0xFF && m[5] == 0xFF;
}

} // namespace cap
