// src/config_store.cpp
#include "config.h"
#include <string.h>

#if defined(ESP32)
  #include <Preferences.h>
#elif defined(ESP8266)
  #include <EEPROM.h>
#endif

namespace cfg {

static constexpr uint32_t kMagic = 0xC0FFEE17u;
static constexpr uint32_t kMask  = 0xA5C39E71u;

struct Blob {
  uint32_t magic;
  Config   cfg;
};

static void roll(Blob& b) {
  // XOR-obfuscate the persisted image so raw flash reads don't show plaintext
  uint8_t* p = reinterpret_cast<uint8_t*>(&b);
  for (size_t i = 0; i < sizeof(Blob); ++i) {
    uint8_t k = (uint8_t)((kMask >> ((i & 3) * 8)) ^ (i * 17u));
    p[i] ^= k;
  }
}

Config defaults() { return Config{}; }

bool load(Config& out) {
  Blob b{};
#if defined(ESP32)
  Preferences p;
  if (!p.begin("espwkr", true)) return false;
  size_t n = p.getBytes("blob", &b, sizeof(b));
  p.end();
  if (n != sizeof(b)) return false;
#elif defined(ESP8266)
  EEPROM.begin(sizeof(Blob));
  EEPROM.get(0, b);
  EEPROM.end();
#endif
  roll(b);
  if (b.magic != kMagic) return false;
  out = b.cfg;
  return true;
}

bool save(const Config& in) {
  Blob b{};
  b.magic = kMagic;
  b.cfg   = in;
  roll(b);
#if defined(ESP32)
  Preferences p;
  if (!p.begin("espwkr", false)) return false;
  size_t w = p.putBytes("blob", &b, sizeof(b));
  p.end();
  return w == sizeof(b);
#elif defined(ESP8266)
  EEPROM.begin(sizeof(Blob));
  EEPROM.put(0, b);
  bool ok = EEPROM.commit();
  EEPROM.end();
  return ok;
#endif
}

} // namespace cfg
