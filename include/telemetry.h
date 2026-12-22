// include/telemetry.h
#pragma once
#include "state_machine.h"
#include "config.h"

namespace telemetry {
void tick(sm::Machine& m, const cfg::Config& c);
}
