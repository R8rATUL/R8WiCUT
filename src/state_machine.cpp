// src/state_machine.cpp
#include "state_machine.h"

namespace sm {

const char* state_name(State s) {
  switch (s) {
    case State::BOOT:     return "BOOT";
    case State::IDLE:     return "IDLE";
    case State::SCANNING: return "SCANNING";
    case State::RUNNING:  return "RUNNING";
    case State::HALTING:  return "HALTING";
    default:              return "ERROR";
  }
}

bool Machine::transition(State to) {
  State from = ctx_.state;
  if (from == to) return true;
  bool ok = false;
  switch (from) {
    case State::BOOT:     ok = (to == State::IDLE); break;
    case State::IDLE:     ok = (to == State::SCANNING || to == State::RUNNING || to == State::ERROR); break;
    case State::SCANNING: ok = (to == State::IDLE || to == State::ERROR); break;
    case State::RUNNING:  ok = (to == State::HALTING || to == State::IDLE || to == State::ERROR); break;
    case State::HALTING:  ok = (to == State::IDLE); break;
    case State::ERROR:    ok = (to == State::IDLE); break;
  }
  if (ok) ctx_.state = to;
  return ok;
}

} // namespace sm
