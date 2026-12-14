// SPDX-License-Identifier: GPL-3.0-or-later

    .text
    .p2align 2
    .globl idroid_lse_fault_lo
    .globl idroid_lse_fault_hi
    .globl idroid_lse_recover
idroid_lse_fault_lo:

// Software LSE atomics (lse.cpp) for a processor without them (Armv8.0), fault-contained: a fault
// in [idroid_lse_fault_lo, idroid_lse_fault_hi) that signals.cpp does not resolve (a write into
// memory being made shareable, a CoW snapshot, a remote mapping) resumes at idroid_lse_recover.
// int idroid_guest_casN(void* addr, uint64_t* expected, uint64_t desired): 1 on swap, 0 on mismatch (*expected becomes the value read, zero-extended), -1 on a fault.
// Ordered as LDAXR/STLXR followed by DMB ISH: as strong as any LSE ordering.
    .globl idroid_guest_cas8
    .type idroid_guest_cas8, %function
idroid_guest_cas8:
    ldrb w3, [x1]
1:  ldaxrb w4, [x0]
    cmp w4, w3
    b.ne 2f
    stlxrb w5, w2, [x0]
    cbnz w5, 1b
    dmb ish
    mov w0, #1
    ret
2:  clrex
    str x4, [x1]
    mov w0, #0
    ret
    .size idroid_guest_cas8, .-idroid_guest_cas8

    .globl idroid_guest_cas16
    .type idroid_guest_cas16, %function
idroid_guest_cas16:
    ldrh w3, [x1]
1:  ldaxrh w4, [x0]
    cmp w4, w3
    b.ne 2f
    stlxrh w5, w2, [x0]
    cbnz w5, 1b
    dmb ish
    mov w0, #1
    ret
2:  clrex
    str x4, [x1]
    mov w0, #0
    ret
    .size idroid_guest_cas16, .-idroid_guest_cas16

    .globl idroid_guest_cas32w
    .type idroid_guest_cas32w, %function
idroid_guest_cas32w:
    ldr w3, [x1]
1:  ldaxr w4, [x0]
    cmp w4, w3
    b.ne 2f
    stlxr w5, w2, [x0]
    cbnz w5, 1b
    dmb ish
    mov w0, #1
    ret
2:  clrex
    str x4, [x1]
    mov w0, #0
    ret
    .size idroid_guest_cas32w, .-idroid_guest_cas32w

    .globl idroid_guest_cas64
    .type idroid_guest_cas64, %function
idroid_guest_cas64:
    ldr x3, [x1]
1:  ldaxr x4, [x0]
    cmp x4, x3
    b.ne 2f
    stlxr w5, x2, [x0]
    cbnz w5, 1b
    dmb ish
    mov w0, #1
    ret
2:  clrex
    str x4, [x1]
    mov w0, #0
    ret
    .size idroid_guest_cas64, .-idroid_guest_cas64

// int idroid_guest_casp32(void* addr, uint64_t expected[2], uint64_t d0, uint64_t d1): CASP. A pair read by
// LDAXP is one atomic read only once a store to it succeeds: on a mismatch it is written back.
    .globl idroid_guest_casp32
    .type idroid_guest_casp32, %function
idroid_guest_casp32:
    ldr w4, [x1]
    ldr w5, [x1, #8]
1:  ldaxp w6, w7, [x0]
    cmp w6, w4
    ccmp w7, w5, #0, eq
    b.ne 2f
    stlxp w8, w2, w3, [x0]
    cbnz w8, 1b
    dmb ish
    mov w0, #1
    ret
2:  stlxp w8, w6, w7, [x0]
    cbnz w8, 1b
    dmb ish
    str x6, [x1]
    str x7, [x1, #8]
    mov w0, #0
    ret
    .size idroid_guest_casp32, .-idroid_guest_casp32

// int idroid_guest_casp64(void* addr, uint64_t expected[2], uint64_t d0, uint64_t d1): CASP. A pair read by
// LDAXP is one atomic read only once a store to it succeeds: on a mismatch it is written back.
    .globl idroid_guest_casp64
    .type idroid_guest_casp64, %function
idroid_guest_casp64:
    ldr x4, [x1]
    ldr x5, [x1, #8]
1:  ldaxp x6, x7, [x0]
    cmp x6, x4
    ccmp x7, x5, #0, eq
    b.ne 2f
    stlxp w8, x2, x3, [x0]
    cbnz w8, 1b
    dmb ish
    mov w0, #1
    ret
2:  stlxp w8, x6, x7, [x0]
    cbnz w8, 1b
    dmb ish
    str x6, [x1]
    str x7, [x1, #8]
    mov w0, #0
    ret
    .size idroid_guest_casp64, .-idroid_guest_casp64

idroid_lse_fault_hi:
// Every helper is a leaf with nothing on the stack: returning -1 from here returns from it.
idroid_lse_recover:
    clrex
    mov w0, #-1
    ret

    .section .note.GNU-stack,"",%progbits
