// SPDX-License-Identifier: GPL-3.0-or-later

// LSE atomics (Armv8.1: CAS, CASP, SWP, LD<op>, ST<op>) done in software for a processor without
// them (Armv8.0, such as Cortex-A73/A53). The shared cache's become branches to exclusive-access
// loops when the firmware is prepared (tools/fwprep/lse.go); what traps here is the rest: code
// outside the cache (dyld, the programs) and sites with no room for a loop nearby.
#pragma once

#include <sys/ucontext.h>

#include <cstdint>

namespace idroid::lse {

// Does insn, at m.pc, and steps past it: false where it is no LSE instruction or its memory
// cannot be reached (it then traps as it would have).
bool emulate(mcontext_t& m, uint32_t insn);

}  // namespace idroid::lse
