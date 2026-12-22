// src/telemetry.cpp
#include "telemetry.h"
#include "protocol.h"
#include <Arduino.h>
#include <ArduinoJson.h>

namespace telemetry {

static uint32_t g_last_beat = 0;

void tick(sm::Machine& m, const cfg::Config& c) {
  uint32_t now = millis();
  uint32_t interval = (uint32_t)c.heartbeat_sec * 1000u;
  if (interval == 0) return;
  if (now - g_last_beat < interval) return;
  g_last_beat = now;

  StaticJsonDocument<256> d;
  d["type"] = "HEARTBEAT";
  d["state"] = sm::state_name(m.state());
  d["uptime_ms"] = now;
  d["frames"] = m.ctx().frames_sent;
  d["mode"] = proto::report_mode_name(proto::ReportMode::EVASION_TEST);
  serializeJson(d, Serial);
  Serial.print('\n');
}

} // namespace telemetry
