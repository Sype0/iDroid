// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
)

// LSE (Armv8.1 atomics) for a host without them (Options.NoLse): Cortex-A53/A55-less
// Armv8.0 cores such as the A73/A53 of a Snapdragon 685. The cache has about a million of
// CAS, CASP, SWP and LD<op>/ST<op>; each one traps there, and a trap is a signal and its
// return, microseconds every time. So each becomes a branch to a trampoline that does the
// same with an exclusive load/store loop (what a compiler emits for Armv8.0) and branches
// back. The trampolines go into the zero padding at the end of the images' __TEXT segments
// (and between their sections), which nothing maps to anything; a site with no padding
// within a branch's reach is left to ikernel, which does it in software (kernel/lse.cpp).
//
// A trampoline keeps every register but the instruction's own results, and the flags: the
// registers it needs are saved on the stack below the 128-byte red zone Apple's ABI gives a
// leaf function, and SP is moved past them first, so a signal taken in the trampoline does
// not write over them. Ordering: an acquire is LDAXR, a release STLXR, and acquire-release
// ends with DMB ISH as Linux's fully ordered atomics do on Armv8.0.

type lseKind uint8

const (
	lseRMW  lseKind = iota + 1 // LD<op>, ST<op> (Rt = ZR), SWP
	lseCAS                     // CAS{A,L,AL}{B,H}
	lseCASP                    // CASP{A,L,AL}
)

// The RMW ops, by opc, and SWP.
const (
	lseAdd uint32 = iota
	lseClr
	lseEor
	lseSet
	lseSmax
	lseSmin
	lseUmax
	lseUmin
	lseSwp
)

type lseInsn struct {
	kind       lseKind
	size       uint32 // log2 of the bytes: 0..3; CASP: 2 (W pairs) or 3 (X pairs)
	acq, rel   bool
	op         uint32 // lseRMW
	rs, rt, rn uint32
}

// decodeLse decodes w, an LSE instruction, or says it is none.
func decodeLse(w uint32) (lseInsn, bool) {
	rs, rn, rt := (w>>16)&31, (w>>5)&31, w&31
	switch {
	case w&0x3F200C00 == 0x38200000: // size 111 0 00 A R 1 Rs o3 opc 00 Rn Rt
		o3, opc := (w>>15)&1, (w>>12)&7
		op := opc
		if o3 == 1 {
			if opc != 0 { // LDAPR (RCpc), LD64B/ST64B and the like
				return lseInsn{}, false
			}
			op = lseSwp
		}
		return lseInsn{kind: lseRMW, size: w >> 30, acq: w&(1<<23) != 0, rel: w&(1<<22) != 0,
			op: op, rs: rs, rt: rt, rn: rn}, true
	case w&0x3FA07C00 == 0x08A07C00: // size 001000 1 L 1 Rs o0 11111 Rn Rt
		return lseInsn{kind: lseCAS, size: w >> 30, acq: w&(1<<22) != 0, rel: w&(1<<15) != 0,
			rs: rs, rt: rt, rn: rn}, true
	case w&0xBFA07C00 == 0x08207C00: // 0 sz 001000 0 L 1 Rs o0 11111 Rn Rt
		if rs&1 != 0 || rt&1 != 0 || rs >= 30 || rt >= 30 {
			return lseInsn{}, false // unpredictable: left to trap
		}
		return lseInsn{kind: lseCASP, size: 2 + (w>>30)&1, acq: w&(1<<22) != 0, rel: w&(1<<15) != 0,
			rs: rs, rt: rt, rn: rn}, true
	}
	return lseInsn{}, false
}

// ---- encodings ----

func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

const (
	insnDmbIsh = 0xD5033BBF
	insnClrex  = 0xD5033F5F
	condGT     = 0xC
	condLT     = 0xB
	condHI     = 0x8
	condLO     = 0x3
)

func encLdxr(size, rt, rn uint32, acq bool) uint32 {
	return 0x085F7C00 | size<<30 | b2u(acq)<<15 | rn<<5 | rt
}
func encStxr(size, rs, rt, rn uint32, rel bool) uint32 {
	return 0x08007C00 | size<<30 | rs<<16 | b2u(rel)<<15 | rn<<5 | rt
}
func encLdxp(sz, rt, rt2, rn uint32, acq bool) uint32 {
	return 0x887F0000 | sz<<30 | b2u(acq)<<15 | rt2<<10 | rn<<5 | rt
}
func encStxp(sz, rs, rt, rt2, rn uint32, rel bool) uint32 {
	return 0x88200000 | sz<<30 | rs<<16 | b2u(rel)<<15 | rt2<<10 | rn<<5 | rt
}

// Logical and arithmetic (shifted register, no shift): base | sf<<31 | Rm<<16 | Rn<<5 | Rd.
const (
	dpAdd  = 0x0B000000
	dpAnd  = 0x0A000000
	dpBic  = 0x0A200000
	dpOrr  = 0x2A000000
	dpEor  = 0x4A000000
	dpSubs = 0x6B000000
)

func encDP(base uint32, x bool, rd, rn, rm uint32) uint32 {
	return base | b2u(x)<<31 | rm<<16 | rn<<5 | rd
}
func encCsel(x bool, rd, rn, rm, cond uint32) uint32 {
	return 0x1A800000 | b2u(x)<<31 | rm<<16 | cond<<12 | rn<<5 | rd
}
func encMov(rd, rm uint32) uint32 { return 0xAA0003E0 | rm<<16 | rd }
func encSxt(size, rd, rn uint32) uint32 { // SXTB/SXTH Wd, Wn
	return 0x13000000 | (8<<size-1)<<10 | rn<<5 | rd
}
func encUxt(size, rd, rn uint32) uint32 { // UXTB/UXTH Wd, Wn (AND Wd, Wn, #0xff/#0xffff)
	return 0x12000000 | (8<<size-1)<<10 | rn<<5 | rd
}
func encCbnz(x bool, rt uint32, from, to int) uint32 {
	return 0x35000000 | b2u(x)<<31 | uint32(to-from)&0x7FFFF<<5 | rt
}
func encMrsNzcv(rt uint32) uint32 { return 0xD53B4200 | rt }
func encMsrNzcv(rt uint32) uint32 { return 0xD51B4200 | rt }
func encSubSP(imm uint32) uint32  { return 0xD10003FF | imm<<10 }
func encAddSP(imm uint32) uint32  { return 0x910003FF | imm<<10 }
func encAddFromSP(rd, imm uint32) uint32 {
	return 0x910003E0 | imm<<10 | rd
}
func encStp(rt, rt2, off uint32) uint32 { return 0xA90003E0 | (off/8)&0x7F<<15 | rt2<<10 | rt }
func encLdp(rt, rt2, off uint32) uint32 { return 0xA94003E0 | (off/8)&0x7F<<15 | rt2<<10 | rt }
func encStr(rt, off uint32) uint32      { return 0xF90003E0 | (off/8)<<10 | rt }
func encLdr(rt, off uint32) uint32      { return 0xF94003E0 | (off/8)<<10 | rt }

// lseRedZone is what a leaf function may keep below SP (Apple's arm64 ABI).
const lseRedZone = 128

// lseMaxWords is the most words a trampoline takes.
const lseMaxWords = 32

// lseTrampoline is the code at `at` that does in, then branches to back.
func lseTrampoline(in lseInsn, at, back uint64) []uint32 {
	c := lseCode(in, 0)
	c[len(c)-1] = branch(at+uint64(len(c)-1)*4, back)
	return c
}

// lseCode does in and returns (RET): a body that sites call (lseCache). Its branches are
// relative: it runs wherever it is put. spExtra is how far SP is below the site's when it
// starts (a stub's saved X30), which an SP-based address takes back.
func lseCode(in lseInsn, spExtra uint32) []uint32 {
	used := map[uint32]bool{in.rs: true, in.rt: true, in.rn: true}
	if in.kind == lseCASP {
		used[in.rs+1], used[in.rt+1] = true, true
	}
	minmax := in.kind == lseRMW && in.op >= lseSmax && in.op <= lseUmin
	n := 0
	switch in.kind {
	case lseRMW:
		n = 3 // old, new, status
		if minmax {
			n += 2 // the operand extended, the flags
		}
	case lseCAS:
		n = 2 // old, status (and the operand extended)
	case lseCASP:
		n = 4 // old pair, difference, status
	}
	base := in.rn
	if in.rn == 31 {
		n++
	}
	var t []uint32
	for r := uint32(0); len(t) < n; r++ {
		if !used[r] {
			t = append(t, r)
		}
	}
	if in.rn == 31 {
		base, t = t[len(t)-1], t[:len(t)-1]
	}
	saved := append([]uint32(nil), t...)
	if in.rn == 31 {
		saved = append(saved, base)
	}
	frame := uint32(lseRedZone + (len(saved)+1)/2*16)

	var c []uint32
	emit := func(w ...uint32) { c = append(c, w...) }
	emit(encSubSP(frame))
	for i := 0; i < len(saved); i += 2 {
		if i+1 < len(saved) {
			emit(encStp(saved[i], saved[i+1], uint32(i*8)))
		} else {
			emit(encStr(saved[i], uint32(i*8)))
		}
	}
	if in.rn == 31 {
		emit(encAddFromSP(base, frame+spExtra))
	}
	x := in.size == 3
	full := in.acq && in.rel
	switch in.kind {
	case lseRMW:
		old, nw, st := t[0], t[1], t[2]
		var ext, flags uint32
		if minmax {
			ext, flags = t[3], t[4]
			emit(encMrsNzcv(flags))
		}
		loop := len(c)
		emit(encLdxr(in.size, old, base, in.acq))
		src := nw
		switch in.op {
		case lseAdd:
			emit(encDP(dpAdd, x, nw, old, in.rs))
		case lseClr:
			emit(encDP(dpBic, x, nw, old, in.rs))
		case lseEor:
			emit(encDP(dpEor, x, nw, old, in.rs))
		case lseSet:
			emit(encDP(dpOrr, x, nw, old, in.rs))
		case lseSwp:
			src = in.rs
		default:
			cond := map[uint32]uint32{lseSmax: condGT, lseSmin: condLT, lseUmax: condHI, lseUmin: condLO}[in.op]
			signed := in.op == lseSmax || in.op == lseSmin
			switch {
			case in.size >= 2:
				emit(encDP(dpSubs, x, 31, old, in.rs))
			case signed:
				emit(encSxt(in.size, ext, in.rs), encSxt(in.size, nw, old), encDP(dpSubs, false, 31, nw, ext))
			default:
				emit(encUxt(in.size, ext, in.rs), encDP(dpSubs, false, 31, old, ext))
			}
			emit(encCsel(x, nw, old, in.rs, cond))
		}
		emit(encStxr(in.size, st, src, base, in.rel))
		emit(encCbnz(false, st, len(c), loop))
		if full {
			emit(insnDmbIsh)
		}
		if minmax {
			emit(encMsrNzcv(flags))
		}
		if in.rt != 31 {
			emit(encMov(in.rt, old))
		}
	case lseCAS:
		old, st := t[0], t[1]
		loop := len(c)
		emit(encLdxr(in.size, old, base, in.acq))
		if in.size < 2 {
			emit(encUxt(in.size, st, in.rs), encDP(dpEor, false, st, old, st))
		} else {
			emit(encDP(dpEor, x, st, old, in.rs))
		}
		fail := len(c)
		emit(0) // cbnz st, fail
		emit(encStxr(in.size, st, in.rt, base, in.rel))
		emit(encCbnz(false, st, len(c), loop))
		if full {
			emit(insnDmbIsh)
		}
		done := len(c)
		emit(0) // b done
		c[fail] = encCbnz(x, st, fail, len(c))
		emit(insnClrex)
		c[done] = branch(uint64(done*4), uint64(len(c)*4))
		if in.rs != 31 {
			emit(encMov(in.rs, old))
		}
	case lseCASP:
		o0, o1, d, st := t[0], t[1], t[2], t[3]
		sz := in.size - 2
		loop := len(c)
		emit(encLdxp(sz, o0, o1, base, in.acq))
		emit(encDP(dpEor, x, d, o0, in.rs), encDP(dpEor, x, st, o1, in.rs+1), encDP(dpOrr, x, d, d, st))
		ne := len(c)
		emit(0) // cbnz d, mismatch
		emit(encStxp(sz, st, in.rt, in.rt+1, base, in.rel))
		emit(encCbnz(false, st, len(c), loop))
		if full {
			emit(insnDmbIsh)
		}
		done := len(c)
		emit(0) // b done
		// A pair read by LDXP is one atomic read only once a store to it succeeds: on a
		// mismatch it is written back as it was, as compilers do for Armv8.0.
		c[ne] = encCbnz(x, d, ne, len(c))
		emit(encStxp(sz, st, o0, o1, base, false))
		emit(encCbnz(false, st, len(c), loop))
		c[done] = branch(uint64(done*4), uint64(len(c)*4))
		emit(encMov(in.rs, o0), encMov(in.rs+1, o1))
	}
	for i := 0; i < len(saved); i += 2 {
		if i+1 < len(saved) {
			emit(encLdp(saved[i], saved[i+1], uint32(i*8)))
		} else {
			emit(encLdr(saved[i], uint32(i*8)))
		}
	}
	emit(encAddSP(frame))
	emit(insnRet)
	if len(c) > lseMaxWords {
		panic(fmt.Sprintf("lse trampoline of %d words", len(c)))
	}
	return c
}
