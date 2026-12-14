// SPDX-License-Identifier: GPL-3.0-or-later

// Runs the LSE trampolines of lse.go on an arm64 host (lse_test.go). Each case on stdin:
//   u32 nwords; u32 memoff; u32 rn; u32 pad; u64 regs[31]; u64 nzcv; u8 mem[32]; u32 words[nwords]
// where words is the trampoline, made for address 0x1000 and to branch back to 0x1800. The
// harness puts the site (a branch to it) at the start of a page, sets the registers (regs[rn]
// to the memory's address, or SP to it where rn is 31), runs the site and writes on stdout:
//   u64 before[31]; u64 after[31]; u64 nzcv; u64 sp_delta; u8 mem[32]; u32 redzone_ok
//
// Built as C++ with -DLSE_EMULATE and ikernel's kernel/lse.cpp and kernel/lse_asm.S, the words
// are an LSE instruction and a branch back, and a SIGILL handler does what ikernel's does: on
// a processor without LSE each one is done by idroid::lse::emulate.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef LSE_EMULATE
#include <signal.h>
#include <ucontext.h>

#include "lse.h"

static uint64_t g_emulated;
static void on_sigill(int, siginfo_t*, void* ctx) {
  mcontext_t& m = static_cast<ucontext_t*>(ctx)->uc_mcontext;
  uint32_t insn;
  memcpy(&insn, reinterpret_cast<void*>(m.pc), 4);
  if (!idroid::lse::emulate(m, insn)) {
    fprintf(stderr, "not emulated: %#x at %#llx\n", insn, (unsigned long long)m.pc);
    _exit(3);
  }
  g_emulated++;
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Copied into the page: loads x0..x30 and NZCV from [x0], then the site.
extern char lse_enter[], lse_enter_end[];
// Copied to page+0x1800: stores x0..x30, NZCV and SP below SP, then returns to lse_run's caller.
extern char lse_exit[], lse_exit_end[];
// void lse_run(uint64_t *state, void *page, uint64_t sp)
extern void lse_run(uint64_t *state, void *page, uint64_t sp);
#ifdef __cplusplus
}
#endif

__asm__(
    ".text\n"
    ".globl lse_run\n"
    "lse_run:\n"
    "  stp x29, x30, [sp, #-112]!\n"
    "  stp x19, x20, [sp, #16]\n"
    "  stp x21, x22, [sp, #32]\n"
    "  stp x23, x24, [sp, #48]\n"
    "  stp x25, x26, [sp, #64]\n"
    "  stp x27, x28, [sp, #80]\n"
    "  str x18, [sp, #96]\n"
    "  mov x9, sp\n"
    "  str x9, [x2, #64]\n"  // the host's SP, above the test's
    "  mov sp, x2\n"
    "  br x1\n"
    ".globl lse_enter\n"
    "lse_enter:\n"
    "  ldr x1, [x0, #248]\n"
    "  msr nzcv, x1\n"
    "  ldp x2, x3, [x0, #16]\n"
    "  ldp x4, x5, [x0, #32]\n"
    "  ldp x6, x7, [x0, #48]\n"
    "  ldp x8, x9, [x0, #64]\n"
    "  ldp x10, x11, [x0, #80]\n"
    "  ldp x12, x13, [x0, #96]\n"
    "  ldp x14, x15, [x0, #112]\n"
    "  ldp x16, x17, [x0, #128]\n"
    "  ldp x18, x19, [x0, #144]\n"
    "  ldp x20, x21, [x0, #160]\n"
    "  ldp x22, x23, [x0, #176]\n"
    "  ldp x24, x25, [x0, #192]\n"
    "  ldp x26, x27, [x0, #208]\n"
    "  ldp x28, x29, [x0, #224]\n"
    "  ldr x30, [x0, #240]\n"
    "  ldr x1, [x0, #8]\n"
    "  ldr x0, [x0]\n"
    ".globl lse_enter_end\n"
    "lse_enter_end:\n"
    ".globl lse_exit\n"
    "lse_exit:\n"
    "  sub sp, sp, #1280\n"
    "  stp x0, x1, [sp, #0]\n"
    "  stp x2, x3, [sp, #16]\n"
    "  stp x4, x5, [sp, #32]\n"
    "  stp x6, x7, [sp, #48]\n"
    "  stp x8, x9, [sp, #64]\n"
    "  stp x10, x11, [sp, #80]\n"
    "  stp x12, x13, [sp, #96]\n"
    "  stp x14, x15, [sp, #112]\n"
    "  stp x16, x17, [sp, #128]\n"
    "  stp x18, x19, [sp, #144]\n"
    "  stp x20, x21, [sp, #160]\n"
    "  stp x22, x23, [sp, #176]\n"
    "  stp x24, x25, [sp, #192]\n"
    "  stp x26, x27, [sp, #208]\n"
    "  stp x28, x29, [sp, #224]\n"
    "  str x30, [sp, #240]\n"
    "  mrs x0, nzcv\n"
    "  str x0, [sp, #248]\n"
    "  add x0, sp, #1280\n"
    "  str x0, [sp, #256]\n"
    "  ldr x1, [x0, #64]\n"
    "  mov sp, x1\n"
    "  ldr x18, [sp, #96]\n"
    "  ldp x19, x20, [sp, #16]\n"
    "  ldp x21, x22, [sp, #32]\n"
    "  ldp x23, x24, [sp, #48]\n"
    "  ldp x25, x26, [sp, #64]\n"
    "  ldp x27, x28, [sp, #80]\n"
    "  ldp x29, x30, [sp], #112\n"
    "  ret\n"
    ".globl lse_exit_end\n"
    "lse_exit_end:\n");

#ifndef LSE_EMULATE
static uint64_t stack_area[16384] __attribute__((aligned(16)));
static uint8_t data_area[64] __attribute__((aligned(16)));
#endif

int main(void) {
#ifdef LSE_EMULATE
  // The memory where ikernel's guest is (vm::range_in_guest).
  uint8_t* area = (uint8_t*)mmap((void*)0x300000000ull, 0x40000, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (area != (uint8_t*)0x300000000ull) {
    perror("mmap guest area");
    return 1;
  }
  uint64_t* stack_area = (uint64_t*)area;
  uint8_t* data_area = area + 0x30000;
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sigill;
  // On a stack of its own, as ikernel's: the test's red zone must stay as it was.
  static uint8_t alt[65536];
  stack_t ss;
  memset(&ss, 0, sizeof ss);
  ss.ss_sp = alt;
  ss.ss_size = sizeof alt;
  sigaltstack(&ss, NULL);
  sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK;
  sigaction(SIGILL, &sa, NULL);
#endif
  uint8_t* page = (uint8_t*)mmap(NULL, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (page == MAP_FAILED) {
    perror("mmap");
    return 1;
  }
  const size_t enter = lse_enter_end - lse_enter, leave = lse_exit_end - lse_exit;
  memcpy(page, lse_enter, enter);
  memcpy(page + 0x1800, lse_exit, leave);
  struct {
    uint32_t nwords, memoff, rn, pad;
  } h;
  while (fread(&h, sizeof h, 1, stdin) == 1) {
    uint64_t state[32];
    uint8_t mem[32];
    uint32_t words[64];
    if (h.nwords > 64 || fread(state, sizeof state, 1, stdin) != 1 || fread(mem, sizeof mem, 1, stdin) != 1 ||
        fread(words, 4, h.nwords, stdin) != h.nwords) {
      fprintf(stderr, "short case\n");
      return 1;
    }
    // The site, then the trampoline at +0x1000.
    const uint32_t site_off = (uint32_t)enter;
    const uint32_t site = 0x14000000u | (((0x1000u - site_off) >> 2) & 0x3ffffffu);
    memcpy(page + site_off, &site, 4);
    memcpy(page + 0x1000, words, h.nwords * 4);
    __builtin___clear_cache((char*)page, (char*)page + 0x4000);

    uint64_t sp = (uint64_t)&stack_area[8192];
    uint8_t* target = h.rn == 31 ? (uint8_t*)sp : data_area;
    memcpy(target, mem, sizeof mem);
    if (h.rn != 31) state[h.rn] = (uint64_t)target;
    // The red zone and what lies below it hold a pattern the trampoline must leave (above its frame).
    uint8_t* rz = (uint8_t*)sp - 128;
    memset(rz, 0xA5, 128);
    uint64_t before[31];
    memcpy(before, state, sizeof before);
    lse_run(state, page, sp);
    uint64_t* out = (uint64_t*)(sp - 1280);
    uint64_t after[31], nzcv = out[31], sp_delta = out[32] - sp;
    memcpy(after, out, sizeof after);
    uint32_t redzone_ok = 1;
    for (int i = 0; i < 128; i++) redzone_ok &= rz[i] == 0xA5;
    memcpy(mem, target, sizeof mem);
    fwrite(before, sizeof before, 1, stdout);
    fwrite(after, sizeof after, 1, stdout);
    fwrite(&nzcv, 8, 1, stdout);
    fwrite(&sp_delta, 8, 1, stdout);
    fwrite(mem, sizeof mem, 1, stdout);
    fwrite(&redzone_ok, 4, 1, stdout);
  }
#ifdef LSE_EMULATE
  fprintf(stderr, "lseharness: %llu instructions emulated\n", (unsigned long long)g_emulated);
#endif
  return 0;
}
