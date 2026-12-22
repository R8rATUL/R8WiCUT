// include/transport.h
#pragma once
#include <Arduino.h>

namespace transport {

void bind_seed(uint32_t seed);
void cipher_line(char* s, size_t n, bool on);
bool read_line(String& out);
void write_line(const char* s);
bool wifi_c2_poll(String& cmd);

} // namespace transport
