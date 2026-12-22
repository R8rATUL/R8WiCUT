// include/injector.h
#pragma once
#include "protocol.h"
#include "state_machine.h"
#include "config.h"

namespace inject {

void   set_channel(uint8_t ch);
size_t emit(proto::InjectKind kind,
            const uint8_t bssid[6], const uint8_t sta[6],
            const char* ssid, uint8_t channel);
size_t tick(sm::Machine& m, const cfg::Config& c);

} // namespace inject
