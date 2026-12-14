// SPDX-License-Identifier: GPL-3.0-or-later

#include "lse.h"

#include "vm.h"

extern "C" {
int idroid_guest_cas8(void* addr, uint64_t* expected, uint64_t desired);
int idroid_guest_cas16(void* addr, uint64_t* expected, uint64_t desired);
int idroid_guest_cas32w(void* addr, uint64_t* expected, uint64_t desired);
int idroid_guest_cas64(void* addr, uint64_t* expected, uint64_t desired);
int idroid_guest_casp32(void* addr, uint64_t* expected, uint64_t d0, uint64_t d1);
int idroid_guest_casp64(void* addr, uint64_t* expected, uint64_t d0, uint64_t d1);
}

namespace idroid::lse {
namespace {

// 1 on swap, 0 on mismatch (*expected then holds what was read), -1 on a fault.
int cas(uint64_t addr, unsigned size, uint64_t* expected, uint64_t desired) {
  void* p = reinterpret_cast<void*>(addr);
  switch (size) {
    case 0: return idroid_guest_cas8(p, expected, desired);
    case 1: return idroid_guest_cas16(p, expected, desired);
    case 2: return idroid_guest_cas32w(p, expected, desired);
    default: return idroid_guest_cas64(p, expected, desired);
  }
}

int64_t sext(uint64_t v, unsigned size) {
  const unsigned shift = 64 - (8u << size);
  return static_cast<int64_t>(v << shift) >> shift;
}

}  // namespace

bool emulate(mcontext_t& m, uint32_t w) {
  const unsigned rs = (w >> 16) & 31, rn = (w >> 5) & 31, rt = w & 31;
  enum { kRmw, kCas, kCasp } kind;
  unsigned size, op = 0;
  if ((w & 0x3F200C00u) == 0x38200000u) {  // LD<op>, ST<op>, SWP
    const unsigned o3 = (w >> 15) & 1, opc = (w >> 12) & 7;
    if (o3 && opc) return false;  // LDAPR and the like
    kind = kRmw, size = w >> 30, op = o3 ? 8 : opc;
  } else if ((w & 0x3FA07C00u) == 0x08A07C00u) {  // CAS{A,L,AL}{B,H}
    kind = kCas, size = w >> 30;
  } else if ((w & 0xBFA07C00u) == 0x08207C00u) {  // CASP{A,L,AL}
    if ((rs & 1) || (rt & 1) || rs >= 30 || rt >= 30) return false;
    kind = kCasp, size = 2 + ((w >> 30) & 1);
  } else {
    return false;
  }
  const uint64_t addr = rn == 31 ? m.sp : m.regs[rn];
  const uint64_t bytes = (1ull << size) * (kind == kCasp ? 2 : 1);
  // Unaligned is an alignment fault without LSE2: let it trap as it would.
  if ((addr & (bytes - 1)) || !vm::range_in_guest(addr, bytes)) return false;
  const uint64_t mask = ~0ull >> (64 - (8u << size));
  const auto reg = [&](unsigned r) { return r == 31 ? 0 : m.regs[r]; };

  switch (kind) {
    case kRmw: {
      const uint64_t s = reg(rs) & mask;
      uint64_t old = 0;
      // A read: a compare-and-swap of 0 with 0 (what it stores, where it swaps, is what was there).
      if (cas(addr, size, &old, 0) < 0) return false;
      for (;;) {
        uint64_t nw;
        switch (op) {
          case 0: nw = old + s; break;   // ADD
          case 1: nw = old & ~s; break;  // CLR
          case 2: nw = old ^ s; break;   // EOR
          case 3: nw = old | s; break;   // SET
          case 4: nw = sext(old, size) > sext(s, size) ? old : s; break;  // SMAX
          case 5: nw = sext(old, size) < sext(s, size) ? old : s; break;  // SMIN
          case 6: nw = old > s ? old : s; break;                          // UMAX
          case 7: nw = old < s ? old : s; break;                          // UMIN
          default: nw = s; break;                                         // SWP
        }
        uint64_t expected = old;
        const int r = cas(addr, size, &expected, nw & mask);
        if (r == 1) break;
        if (r < 0) return false;
        old = expected;
      }
      if (rt != 31) m.regs[rt] = old;
      break;
    }
    case kCas: {
      uint64_t expected = reg(rs) & mask;
      if (cas(addr, size, &expected, reg(rt) & mask) < 0) return false;
      if (rs != 31) m.regs[rs] = expected;
      break;
    }
    case kCasp: {
      uint64_t expected[2] = {reg(rs) & mask, reg(rs + 1) & mask};
      void* p = reinterpret_cast<void*>(addr);
      const uint64_t d0 = reg(rt) & mask, d1 = reg(rt + 1) & mask;
      const int r = size == 3 ? idroid_guest_casp64(p, expected, d0, d1) : idroid_guest_casp32(p, expected, d0, d1);
      if (r < 0) return false;
      m.regs[rs] = expected[0];
      m.regs[rs + 1] = expected[1];
      break;
    }
  }
  m.pc += 4;
  return true;
}

}  // namespace idroid::lse
