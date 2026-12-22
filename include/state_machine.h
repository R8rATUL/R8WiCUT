// include/state_machine.h
#pragma once
#include <stdint.h>

namespace sm {

enum class State : uint8_t { BOOT, IDLE, SCANNING, RUNNING, HALTING, ERROR };

struct Context {
  State    state       = State::BOOT;
  uint32_t run_id      = 0;
  uint32_t started_ms  = 0;
  uint32_t deadline_ms = 0;      // 0 => continuous
  bool     continuous  = false;
  uint8_t  target_bssid[6] = {0};
  uint8_t  target_sta[6]   = {0};
  uint8_t  channel     = 0;
  uint32_t frames_sent = 0;
};

class Machine {
public:
  bool transition(State to);
  State state() const { return ctx_.state; }
  Context&       ctx()       { return ctx_; }
  const Context& ctx() const { return ctx_; }
private:
  Context ctx_;
};

const char* state_name(State s);

} // namespace sm
