// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLseDecode(t *testing.T) {
	for _, c := range lseDecodeCases {
		got, ok := decodeLse(c.w)
		if !ok || got != c.in {
			t.Errorf("%s (%#08x): decoded %+v %v, want %+v", c.asm, c.w, got, ok, c.in)
		}
	}
	for _, w := range lseNotDecoded {
		if in, ok := decodeLse(w); ok {
			t.Errorf("%#08x decoded as %+v", w, in)
		}
	}
}

// lseModel is what the instruction does to the registers and the memory at off.
func lseModel(in lseInsn, regs *[31]uint64, mem []byte, off int) {
	reg := func(r uint32) uint64 {
		if r == 31 {
			return 0
		}
		return regs[r]
	}
	set := func(r uint32, v uint64) {
		if r != 31 {
			regs[r] = v
		}
	}
	esize := 1 << in.size
	mask := ^uint64(0) >> (64 - 8*esize)
	load := func(at int) uint64 {
		var v uint64
		for i := esize - 1; i >= 0; i-- {
			v = v<<8 | uint64(mem[at+i])
		}
		return v
	}
	store := func(at int, v uint64) {
		for i := 0; i < esize; i++ {
			mem[at+i] = byte(v >> (8 * i))
		}
	}
	sext := func(v uint64) int64 { return int64(v<<(64-8*esize)) >> (64 - 8*esize) }
	switch in.kind {
	case lseRMW:
		old, s := load(off), reg(in.rs)&mask
		var nw uint64
		switch in.op {
		case lseAdd:
			nw = old + s
		case lseClr:
			nw = old &^ s
		case lseEor:
			nw = old ^ s
		case lseSet:
			nw = old | s
		case lseSmax:
			nw = map[bool]uint64{true: old, false: s}[sext(old) > sext(s)]
		case lseSmin:
			nw = map[bool]uint64{true: old, false: s}[sext(old) < sext(s)]
		case lseUmax:
			nw = map[bool]uint64{true: old, false: s}[old > s]
		case lseUmin:
			nw = map[bool]uint64{true: old, false: s}[old < s]
		case lseSwp:
			nw = s
		}
		store(off, nw&mask)
		set(in.rt, old)
	case lseCAS:
		old := load(off)
		if old == reg(in.rs)&mask {
			store(off, reg(in.rt)&mask)
		}
		set(in.rs, old)
	case lseCASP:
		o0, o1 := load(off), load(off+esize)
		if o0 == reg(in.rs)&mask && o1 == reg(in.rs+1)&mask {
			store(off, reg(in.rt)&mask)
			store(off+esize, reg(in.rt+1)&mask)
		}
		set(in.rs, o0)
		set(in.rs+1, o1)
	}
}

// lseCase is an instruction, the registers and the memory it starts with.
type lseCase struct {
	in     lseInsn
	regs   [31]uint64
	nzcv   uint64
	mem    [32]byte // the operand first
	words  []uint32 // run at 0x1000, ending in a branch to 0x1800
	lrGone bool     // X30 is the site's BL's: not compared
}

// lseCases are n random instructions.
func lseCases(n int) []lseCase {
	rng := rand.New(rand.NewSource(1))
	var cases []lseCase
	for i := 0; i < n; i++ {
		var in lseInsn
		in.kind = lseKind(1 + rng.Intn(3))
		in.acq, in.rel = rng.Intn(2) == 1, rng.Intn(2) == 1
		in.rn = uint32(rng.Intn(32))
		switch in.kind {
		case lseRMW:
			in.size, in.op = uint32(rng.Intn(4)), uint32(rng.Intn(9))
			in.rs, in.rt = uint32(rng.Intn(32)), uint32(rng.Intn(32))
		case lseCAS:
			in.size = uint32(rng.Intn(4))
			in.rs, in.rt = uint32(rng.Intn(32)), uint32(rng.Intn(32))
		case lseCASP:
			in.size = uint32(2 + rng.Intn(2))
			in.rs, in.rt = uint32(rng.Intn(15)*2), uint32(rng.Intn(15)*2)
		}
		c := lseCase{in: in, nzcv: uint64(rng.Intn(16)) << 28}
		for r := range c.regs {
			c.regs[r] = rng.Uint64()
		}
		rng.Read(c.mem[:])
		// Make comparisons and extremes meet often; with garbage above the operand's size.
		esize := 1 << in.size
		if rng.Intn(2) == 0 {
			lo := func(at int) uint64 {
				var v uint64
				for k := esize - 1; k >= 0; k-- {
					v = v<<8 | uint64(c.mem[at+k])
				}
				return v
			}
			high := rng.Uint64() << (8 * esize)
			if esize == 8 {
				high = 0
			}
			if in.rs != 31 {
				c.regs[in.rs] = lo(0) | high
			}
			if in.kind == lseCASP {
				c.regs[in.rs+1] = lo(esize) | high
			}
		}
		cases = append(cases, c)
	}
	return cases
}

// encodeLse is in's instruction word.
func encodeLse(in lseInsn) uint32 {
	switch in.kind {
	case lseRMW:
		op := in.op << 12
		if in.op == lseSwp {
			op = 1 << 15
		}
		return 0x38200000 | in.size<<30 | b2u(in.acq)<<23 | b2u(in.rel)<<22 | in.rs<<16 | op | in.rn<<5 | in.rt
	case lseCAS:
		return 0x08A07C00 | in.size<<30 | b2u(in.acq)<<22 | in.rs<<16 | b2u(in.rel)<<15 | in.rn<<5 | in.rt
	default:
		return 0x08207C00 | (in.size-2)<<30 | b2u(in.acq)<<22 | in.rs<<16 | b2u(in.rel)<<15 | in.rn<<5 | in.rt
	}
}

// lseHarness builds testdata/lseharness.c with args, or skips the test.
func lseHarness(t *testing.T, cxx bool, args ...string) string {
	if runtime.GOARCH != "arm64" {
		t.Skip("not an arm64 host")
	}
	names := []string{"cc", "clang", "gcc"}
	env := os.Getenv("CC")
	if cxx {
		names, env = []string{"c++", "clang++", "g++"}, os.Getenv("CXX")
	}
	cc := env
	for _, c := range names {
		if cc != "" {
			break
		}
		if _, err := exec.LookPath(c); err == nil {
			cc = c
		}
	}
	if cc == "" {
		t.Skip("no compiler")
	}
	bin := filepath.Join(t.TempDir(), "lseharness")
	args = append([]string{"-O1", "-o", bin}, args...)
	if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", cc, err, out)
	}
	return bin
}

// runLse runs the cases in the harness bin and checks each against lseModel.
func runLse(t *testing.T, bin string, cases []lseCase) {
	var stdin bytes.Buffer
	le := binary.LittleEndian
	for _, c := range cases {
		binary.Write(&stdin, le, [4]uint32{uint32(len(c.words)), 0, c.in.rn, 0})
		binary.Write(&stdin, le, c.regs)
		binary.Write(&stdin, le, c.nzcv)
		binary.Write(&stdin, le, c.mem)
		binary.Write(&stdin, le, c.words)
	}
	// LSE_HARNESS_WRAPPER runs it under another processor: "qemu-aarch64 -cpu cortex-a53" is
	// an Armv8.0 one, without LSE, on any host.
	argv := append(strings.Fields(os.Getenv("LSE_HARNESS_WRAPPER")), bin)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = &stdin
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("harness: %v", err)
	}
	r := bytes.NewReader(out)
	fails := 0
	for i, c := range cases {
		var before, after [31]uint64
		var nzcv, spDelta uint64
		var mem [32]byte
		var redzone uint32
		for _, v := range []any{&before, &after, &nzcv, &spDelta, &mem, &redzone} {
			if err := binary.Read(r, le, v); err != nil {
				t.Fatalf("case %d: harness output: %v", i, err)
			}
		}
		want, wantMem := before, c.mem
		lseModel(c.in, &want, wantMem[:], 0)
		if c.lrGone {
			want[30] = after[30]
		}
		if after != want || mem != wantMem || nzcv != c.nzcv || spDelta != 0 || redzone != 1 {
			fails++
			if fails <= 10 {
				t.Errorf("case %d %+v (%#08x):\n regs %x\n want %x\n mem %x want %x\n nzcv %x want %x sp %d redzone %d",
					i, c.in, encodeLse(c.in), after, want, mem, wantMem, nzcv, c.nzcv, int64(spDelta), redzone)
			}
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		t.Errorf("harness wrote more than asked")
	}
	t.Logf("%d run, %d wrong", len(cases), fails)
}

// TestLseTrampolinesRun runs trampolines for random instructions on this machine (an arm64
// host with a C compiler) and checks each against lseModel.
func TestLseTrampolinesRun(t *testing.T) {
	bin := lseHarness(t, false, "testdata/lseharness.c")
	cases := lseCases(20000)
	for i := range cases {
		cases[i].words = lseTrampoline(cases[i].in, 0x1000, 0x1800)
	}
	runLse(t, bin, cases)
}

// TestLseBodiesRun runs the shared bodies as sites call them: by a BL (the site's X30 is free)
// and through a stub.
func TestLseBodiesRun(t *testing.T) {
	bin := lseHarness(t, false, "testdata/lseharness.c")
	n := 20000
	if v := os.Getenv("LSE_CASES"); v != "" {
		fmt.Sscan(v, &n)
	}
	var cases []lseCase
	for _, c := range lseCases(n) {
		if !lseNamesX30(c.in) { // those get a loop of their own (TestLseTrampolinesRun)
			cases = append(cases, c)
		}
	}
	for i := range cases {
		in := cases[i].in
		if i%2 == 0 { // bl body; b 0x1800; body at 0x1040
			cases[i].words = append([]uint32{bl(0x1000, 0x1040), branch(0x1004, 0x1800)}, make([]uint32, 14)...)
			cases[i].words = append(cases[i].words, lseCode(in, 0)...)
			cases[i].lrGone = true
		} else { // the stub at 0x1000, then the body
			cases[i].words = append([]uint32{insnStrX30Pre, bl(0x1004, 0x1040), insnLdrX30Post, branch(0x100C, 0x1800)}, make([]uint32, 12)...)
			cases[i].words = append(cases[i].words, lseCode(in, lseStubSP)...)
		}
	}
	runLse(t, bin, cases)
}

// TestLseEmulationRuns runs the instructions themselves: on a host without LSE each traps and
// ikernel's software LSE (kernel/lse.cpp) does it; on one with LSE they check lseModel.
func TestLseEmulationRuns(t *testing.T) {
	bin := lseHarness(t, true, "-std=c++20", "-DLSE_EMULATE", "-I../../kernel", "-x", "c++",
		"testdata/lseharness.c", "-x", "none", "../../kernel/lse.cpp", "../../kernel/lse_asm.S")
	cases := lseCases(20000)
	for i := range cases {
		cases[i].words = []uint32{encodeLse(cases[i].in), branch(0x1004, 0x1800)}
	}
	runLse(t, bin, cases)
}

func TestLseEncodeRoundTrip(t *testing.T) {
	for _, c := range lseDecodeCases {
		if w := encodeLse(c.in); w != c.w {
			t.Errorf("%s: encoded %#08x, want %#08x", c.asm, w, c.w)
		}
	}
}

// TestLsePlace rewrites two sites of an image into a hole after its mapping: one where X30 is
// overwritten by a call (a BL to a shared body), one followed by RET (a stub).
func TestLsePlace(t *testing.T) {
	b, m := pauthImage("/usr/lib/libobjc.A.dylib")
	const ldaddal = 0xF8E10062 // ldaddal x1, x2, [x3]
	put := func(off uint64, w uint32) { binary.LittleEndian.PutUint32(b[off:], w) }
	get := func(off uint64) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	// __text is 8 bytes at +0x1000 in pauthImage: make it 16.
	lc := m.foff + 32
	binary.LittleEndian.PutUint64(b[lc+72+40:], 16)
	put(m.foff+0x1000, ldaddal)
	put(m.foff+0x1004, 0x94000010) // bl
	put(m.foff+0x1008, ldaddal)
	put(m.foff+0x100C, insnRet)
	// A cache's header with the one mapping, before the image.
	copy(b, "dyld_v1  arm64e")
	binary.LittleEndian.PutUint32(b[0x10:], 0x200)
	binary.LittleEndian.PutUint32(b[0x14:], 1)
	binary.LittleEndian.PutUint64(b[0x200:], m.addr)
	binary.LittleEndian.PutUint64(b[0x208:], m.size)
	binary.LittleEndian.PutUint64(b[0x210:], m.foff)
	binary.LittleEndian.PutUint32(b[0x218:], 5)
	binary.LittleEndian.PutUint32(b[0x21C:], 5)
	sites, maps, err := lseFileSites(b, 0)
	if err != nil || len(sites) != 2 {
		t.Fatalf("%d sites, %v", len(sites), err)
	}
	_ = maps
	gap := &lseGap{lo: m.addr + m.size + 0x4000, hi: m.addr + m.size + 0x14000, bodies: map[uint64]uint64{}}
	gap.next = gap.lo
	st := lsePlace([][]byte{b}, sites, []*lseGap{gap})
	if st.called != 1 || st.stubbed != 1 || st.left != 0 {
		t.Fatalf("stats %+v", st)
	}
	in, _ := decodeLse(ldaddal)
	first := get(m.foff + 0x1000)
	if first&0xFC000000 != insnBl {
		t.Fatalf("site 1: %#08x, want a BL", first)
	}
	a := m.addr + 0x1000 + uint64(int64(int32(first<<6))>>4)
	body := lseCode(in, 0)
	for i, w := range body {
		if got := gap.words[(a-gap.lo)/4+uint64(i)]; got != w {
			t.Fatalf("body word %d: %#08x, want %#08x", i, got, w)
		}
	}
	second := get(m.foff + 0x1008)
	if second&0xFC000000 != 0x14000000 {
		t.Fatalf("site 2: %#08x, want a B", second)
	}
	stub := m.addr + 0x1008 + uint64(int64(int32(second<<6))>>4)
	sw := gap.words[(stub-gap.lo)/4:][:4]
	if sw[0] != insnStrX30Pre || sw[2] != insnLdrX30Post || sw[3] != branch(stub+12, m.addr+0x100C) {
		t.Errorf("stub %#08x", sw)
	}
	f := lseFile([]*lseGap{gap})
	maps2, err := plainMappings(f)
	if err != nil || len(maps2) != 1 || maps2[0].addr != gap.lo || maps2[0].initp != 5 {
		t.Fatalf("file mappings %+v %v", maps2, err)
	}
}

func TestLrDead(t *testing.T) {
	for _, c := range []struct {
		name  string
		words []uint32
		dead  bool
	}{
		{"a call", []uint32{0xD503201F, 0x94000010}, true},
		{"ret", []uint32{insnRet}, false},
		{"epilogue reload", []uint32{0xA8C17BFD, insnRet}, true},                // ldp x29, x30, [sp], #16
		{"stp x29, x30 (shrink-wrapped prologue)", []uint32{0xA9BF7BFD}, false}, // reads X30
		{"mov x0, x30", []uint32{0xAA1E03E0}, false},
		{"b.ne to a call / ret", []uint32{0x54000041, 0x94000010, insnRet}, false}, // b.ne +8: one way returns
		{"cbz to a call, else a call", []uint32{0xB4000040, 0x94000010, 0x94000010}, true},
		{"br x16 (a tail call)", []uint32{0xD61F0200}, false},
		{"autibsp", []uint32{0xD50323FF}, false},
		{"off the end", []uint32{0xD503201F}, false},
	} {
		b := make([]byte, 4+4*len(c.words))
		for i, w := range c.words {
			binary.LittleEndian.PutUint32(b[4+4*i:], w)
		}
		if got := lrDead(b, 0, 0, uint64(len(b))); got != c.dead {
			t.Errorf("%s: %v, want %v", c.name, got, c.dead)
		}
	}
}

// Made with llvm-mc -triple=aarch64 -mattr=+lse -show-encoding.
var lseDecodeCases = []struct {
	asm string
	w   uint32
	in  lseInsn
}{
	{"ldaddb w20, w9, [x25]", 0x38340329, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 0, rs: 20, rt: 9, rn: 25}},
	{"ldaddab w3, w4, [x6]", 0x38a300c4, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 0, rs: 3, rt: 4, rn: 6}},
	{"ldaddlb w23, w3, [x13]", 0x387701a3, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 0, rs: 23, rt: 3, rn: 13}},
	{"ldaddalb w2, w5, [x27]", 0x38e20365, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 0, rs: 2, rt: 5, rn: 27}},
	{"ldclrb w26, w4, [x15]", 0x383a11e4, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 1, rs: 26, rt: 4, rn: 15}},
	{"ldclrab w5, w27, [x3]", 0x38a5107b, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 1, rs: 5, rt: 27, rn: 3}},
	{"ldclrlb w7, w14, [x3]", 0x3867106e, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 1, rs: 7, rt: 14, rn: 3}},
	{"ldclralb w25, w3, [x14]", 0x38f911c3, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 1, rs: 25, rt: 3, rn: 14}},
	{"ldeorb w2, w8, [x18]", 0x38222248, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 2, rs: 2, rt: 8, rn: 18}},
	{"ldeorab w26, w9, [x7]", 0x38ba20e9, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 2, rs: 26, rt: 9, rn: 7}},
	{"ldeorlb w19, w11, [x6]", 0x387320cb, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 2, rs: 19, rt: 11, rn: 6}},
	{"ldeoralb w12, w23, [x6]", 0x38ec20d7, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 2, rs: 12, rt: 23, rn: 6}},
	{"ldsetb w4, w3, [x13]", 0x382431a3, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 3, rs: 4, rt: 3, rn: 13}},
	{"ldsetab wzr, w27, [x20]", 0x38bf329b, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 3, rs: 31, rt: 27, rn: 20}},
	{"ldsetlb w29, w29, [x23]", 0x387d32fd, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 3, rs: 29, rt: 29, rn: 23}},
	{"ldsetalb w19, w15, [x11]", 0x38f3316f, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 3, rs: 19, rt: 15, rn: 11}},
	{"ldsmaxb w15, w5, [x19]", 0x382f4265, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 4, rs: 15, rt: 5, rn: 19}},
	{"ldsmaxab wzr, w21, [x28]", 0x38bf4395, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 4, rs: 31, rt: 21, rn: 28}},
	{"ldsmaxlb w18, w4, [x7]", 0x387240e4, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 4, rs: 18, rt: 4, rn: 7}},
	{"ldsmaxalb w26, w10, [x21]", 0x38fa42aa, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 4, rs: 26, rt: 10, rn: 21}},
	{"ldsminb w9, wzr, [x26]", 0x3829535f, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 5, rs: 9, rt: 31, rn: 26}},
	{"ldsminab w2, w4, [x20]", 0x38a25284, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 5, rs: 2, rt: 4, rn: 20}},
	{"ldsminlb w21, w22, [sp]", 0x387553f6, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 5, rs: 21, rt: 22, rn: 31}},
	{"ldsminalb w29, w4, [x5]", 0x38fd50a4, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 5, rs: 29, rt: 4, rn: 5}},
	{"ldumaxb w17, w30, [x4]", 0x3831609e, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 6, rs: 17, rt: 30, rn: 4}},
	{"ldumaxab w3, w19, [x28]", 0x38a36393, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 6, rs: 3, rt: 19, rn: 28}},
	{"ldumaxlb w18, w24, [x22]", 0x387262d8, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 6, rs: 18, rt: 24, rn: 22}},
	{"ldumaxalb w1, w29, [x22]", 0x38e162dd, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 6, rs: 1, rt: 29, rn: 22}},
	{"lduminb w10, w7, [sp]", 0x382a73e7, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 7, rs: 10, rt: 7, rn: 31}},
	{"lduminab w3, w13, [x18]", 0x38a3724d, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 7, rs: 3, rt: 13, rn: 18}},
	{"lduminlb w8, w15, [x25]", 0x3868732f, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 7, rs: 8, rt: 15, rn: 25}},
	{"lduminalb w25, wzr, [x5]", 0x38f970bf, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 7, rs: 25, rt: 31, rn: 5}},
	{"swpb w10, w28, [x25]", 0x382a833c, lseInsn{kind: lseRMW, size: 0, acq: false, rel: false, op: 8, rs: 10, rt: 28, rn: 25}},
	{"swpab w17, w8, [x27]", 0x38b18368, lseInsn{kind: lseRMW, size: 0, acq: true, rel: false, op: 8, rs: 17, rt: 8, rn: 27}},
	{"swplb w17, w26, [x22]", 0x387182da, lseInsn{kind: lseRMW, size: 0, acq: false, rel: true, op: 8, rs: 17, rt: 26, rn: 22}},
	{"swpalb w24, w14, [x9]", 0x38f8812e, lseInsn{kind: lseRMW, size: 0, acq: true, rel: true, op: 8, rs: 24, rt: 14, rn: 9}},
	{"casb w5, w11, [x9]", 0x08a57d2b, lseInsn{kind: lseCAS, size: 0, acq: false, rel: false, op: 0, rs: 5, rt: 11, rn: 9}},
	{"casab w14, w14, [x0]", 0x08ee7c0e, lseInsn{kind: lseCAS, size: 0, acq: true, rel: false, op: 0, rs: 14, rt: 14, rn: 0}},
	{"caslb wzr, w11, [x16]", 0x08bffe0b, lseInsn{kind: lseCAS, size: 0, acq: false, rel: true, op: 0, rs: 31, rt: 11, rn: 16}},
	{"casalb w18, w0, [x9]", 0x08f2fd20, lseInsn{kind: lseCAS, size: 0, acq: true, rel: true, op: 0, rs: 18, rt: 0, rn: 9}},
	{"ldaddh w26, w23, [x20]", 0x783a0297, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 0, rs: 26, rt: 23, rn: 20}},
	{"ldaddah w8, w3, [x29]", 0x78a803a3, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 0, rs: 8, rt: 3, rn: 29}},
	{"ldaddlh w25, w25, [x25]", 0x78790339, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 0, rs: 25, rt: 25, rn: 25}},
	{"ldaddalh w25, w6, [x30]", 0x78f903c6, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 0, rs: 25, rt: 6, rn: 30}},
	{"ldclrh w25, w3, [x12]", 0x78391183, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 1, rs: 25, rt: 3, rn: 12}},
	{"ldclrah w4, w13, [x28]", 0x78a4138d, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 1, rs: 4, rt: 13, rn: 28}},
	{"ldclrlh w10, w7, [x21]", 0x786a12a7, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 1, rs: 10, rt: 7, rn: 21}},
	{"ldclralh w3, w6, [x0]", 0x78e31006, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 1, rs: 3, rt: 6, rn: 0}},
	{"ldeorh w9, w6, [x23]", 0x782922e6, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 2, rs: 9, rt: 6, rn: 23}},
	{"ldeorah w1, w4, [x13]", 0x78a121a4, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 2, rs: 1, rt: 4, rn: 13}},
	{"ldeorlh w24, w9, [x16]", 0x78782209, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 2, rs: 24, rt: 9, rn: 16}},
	{"ldeoralh w22, w23, [x30]", 0x78f623d7, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 2, rs: 22, rt: 23, rn: 30}},
	{"ldseth w7, w7, [sp]", 0x782733e7, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 3, rs: 7, rt: 7, rn: 31}},
	{"ldsetah w29, w30, [x30]", 0x78bd33de, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 3, rs: 29, rt: 30, rn: 30}},
	{"ldsetlh w19, w5, [x9]", 0x78733125, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 3, rs: 19, rt: 5, rn: 9}},
	{"ldsetalh w6, w21, [x16]", 0x78e63215, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 3, rs: 6, rt: 21, rn: 16}},
	{"ldsmaxh w30, w10, [x1]", 0x783e402a, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 4, rs: 30, rt: 10, rn: 1}},
	{"ldsmaxah w13, w23, [x9]", 0x78ad4137, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 4, rs: 13, rt: 23, rn: 9}},
	{"ldsmaxlh w1, w19, [x5]", 0x786140b3, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 4, rs: 1, rt: 19, rn: 5}},
	{"ldsmaxalh w16, w23, [x10]", 0x78f04157, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 4, rs: 16, rt: 23, rn: 10}},
	{"ldsminh w22, w14, [x21]", 0x783652ae, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 5, rs: 22, rt: 14, rn: 21}},
	{"ldsminah w14, w12, [x15]", 0x78ae51ec, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 5, rs: 14, rt: 12, rn: 15}},
	{"ldsminlh w25, w14, [x12]", 0x7879518e, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 5, rs: 25, rt: 14, rn: 12}},
	{"ldsminalh wzr, w22, [x1]", 0x78ff5036, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 5, rs: 31, rt: 22, rn: 1}},
	{"ldumaxh w1, w17, [x30]", 0x782163d1, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 6, rs: 1, rt: 17, rn: 30}},
	{"ldumaxah w16, w12, [x22]", 0x78b062cc, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 6, rs: 16, rt: 12, rn: 22}},
	{"ldumaxlh w28, w22, [x23]", 0x787c62f6, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 6, rs: 28, rt: 22, rn: 23}},
	{"ldumaxalh w5, w14, [x6]", 0x78e560ce, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 6, rs: 5, rt: 14, rn: 6}},
	{"lduminh w14, w30, [x12]", 0x782e719e, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 7, rs: 14, rt: 30, rn: 12}},
	{"lduminah w21, w13, [x30]", 0x78b573cd, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 7, rs: 21, rt: 13, rn: 30}},
	{"lduminlh w0, w30, [x22]", 0x786072de, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 7, rs: 0, rt: 30, rn: 22}},
	{"lduminalh w5, w7, [x24]", 0x78e57307, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 7, rs: 5, rt: 7, rn: 24}},
	{"swph w12, w30, [x11]", 0x782c817e, lseInsn{kind: lseRMW, size: 1, acq: false, rel: false, op: 8, rs: 12, rt: 30, rn: 11}},
	{"swpah w27, w21, [x5]", 0x78bb80b5, lseInsn{kind: lseRMW, size: 1, acq: true, rel: false, op: 8, rs: 27, rt: 21, rn: 5}},
	{"swplh w25, w29, [x25]", 0x7879833d, lseInsn{kind: lseRMW, size: 1, acq: false, rel: true, op: 8, rs: 25, rt: 29, rn: 25}},
	{"swpalh w5, w10, [x10]", 0x78e5814a, lseInsn{kind: lseRMW, size: 1, acq: true, rel: true, op: 8, rs: 5, rt: 10, rn: 10}},
	{"cash w8, w1, [x9]", 0x48a87d21, lseInsn{kind: lseCAS, size: 1, acq: false, rel: false, op: 0, rs: 8, rt: 1, rn: 9}},
	{"casah w29, w9, [x30]", 0x48fd7fc9, lseInsn{kind: lseCAS, size: 1, acq: true, rel: false, op: 0, rs: 29, rt: 9, rn: 30}},
	{"caslh w22, w9, [x8]", 0x48b6fd09, lseInsn{kind: lseCAS, size: 1, acq: false, rel: true, op: 0, rs: 22, rt: 9, rn: 8}},
	{"casalh w1, w0, [x6]", 0x48e1fcc0, lseInsn{kind: lseCAS, size: 1, acq: true, rel: true, op: 0, rs: 1, rt: 0, rn: 6}},
	{"ldadd w8, w27, [x12]", 0xb828019b, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 0, rs: 8, rt: 27, rn: 12}},
	{"ldadda w13, w1, [x16]", 0xb8ad0201, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 0, rs: 13, rt: 1, rn: 16}},
	{"ldaddl w13, w18, [x15]", 0xb86d01f2, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 0, rs: 13, rt: 18, rn: 15}},
	{"ldaddal w20, w16, [x26]", 0xb8f40350, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 0, rs: 20, rt: 16, rn: 26}},
	{"ldclr w8, w3, [x22]", 0xb82812c3, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 1, rs: 8, rt: 3, rn: 22}},
	{"ldclra w29, w26, [x8]", 0xb8bd111a, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 1, rs: 29, rt: 26, rn: 8}},
	{"ldclrl w9, w1, [x28]", 0xb8691381, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 1, rs: 9, rt: 1, rn: 28}},
	{"ldclral w11, w0, [x9]", 0xb8eb1120, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 1, rs: 11, rt: 0, rn: 9}},
	{"ldeor w11, w9, [x30]", 0xb82b23c9, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 2, rs: 11, rt: 9, rn: 30}},
	{"ldeora w7, w3, [x20]", 0xb8a72283, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 2, rs: 7, rt: 3, rn: 20}},
	{"ldeorl w30, w6, [x3]", 0xb87e2066, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 2, rs: 30, rt: 6, rn: 3}},
	{"ldeoral w15, w12, [x17]", 0xb8ef222c, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 2, rs: 15, rt: 12, rn: 17}},
	{"ldset w2, w6, [x28]", 0xb8223386, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 3, rs: 2, rt: 6, rn: 28}},
	{"ldseta w1, w4, [x28]", 0xb8a13384, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 3, rs: 1, rt: 4, rn: 28}},
	{"ldsetl w20, w12, [x17]", 0xb874322c, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 3, rs: 20, rt: 12, rn: 17}},
	{"ldsetal w28, w30, [x15]", 0xb8fc31fe, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 3, rs: 28, rt: 30, rn: 15}},
	{"ldsmax w16, w12, [x28]", 0xb830438c, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 4, rs: 16, rt: 12, rn: 28}},
	{"ldsmaxa w8, w26, [x7]", 0xb8a840fa, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 4, rs: 8, rt: 26, rn: 7}},
	{"ldsmaxl w25, w28, [x20]", 0xb879429c, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 4, rs: 25, rt: 28, rn: 20}},
	{"ldsmaxal w4, w15, [x27]", 0xb8e4436f, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 4, rs: 4, rt: 15, rn: 27}},
	{"ldsmin w4, w13, [x19]", 0xb824526d, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 5, rs: 4, rt: 13, rn: 19}},
	{"ldsmina w7, w9, [x23]", 0xb8a752e9, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 5, rs: 7, rt: 9, rn: 23}},
	{"ldsminl w9, w16, [x8]", 0xb8695110, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 5, rs: 9, rt: 16, rn: 8}},
	{"ldsminal w29, w14, [x6]", 0xb8fd50ce, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 5, rs: 29, rt: 14, rn: 6}},
	{"ldumax w25, wzr, [x10]", 0xb839615f, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 6, rs: 25, rt: 31, rn: 10}},
	{"ldumaxa w14, w10, [x27]", 0xb8ae636a, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 6, rs: 14, rt: 10, rn: 27}},
	{"ldumaxl w25, w21, [x26]", 0xb8796355, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 6, rs: 25, rt: 21, rn: 26}},
	{"ldumaxal w12, w22, [x20]", 0xb8ec6296, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 6, rs: 12, rt: 22, rn: 20}},
	{"ldumin w5, w23, [x1]", 0xb8257037, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 7, rs: 5, rt: 23, rn: 1}},
	{"ldumina w21, w29, [x28]", 0xb8b5739d, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 7, rs: 21, rt: 29, rn: 28}},
	{"lduminl w1, w24, [x21]", 0xb86172b8, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 7, rs: 1, rt: 24, rn: 21}},
	{"lduminal w18, w4, [x7]", 0xb8f270e4, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 7, rs: 18, rt: 4, rn: 7}},
	{"swp w14, w6, [x5]", 0xb82e80a6, lseInsn{kind: lseRMW, size: 2, acq: false, rel: false, op: 8, rs: 14, rt: 6, rn: 5}},
	{"swpa w16, w17, [x2]", 0xb8b08051, lseInsn{kind: lseRMW, size: 2, acq: true, rel: false, op: 8, rs: 16, rt: 17, rn: 2}},
	{"swpl w11, w17, [x8]", 0xb86b8111, lseInsn{kind: lseRMW, size: 2, acq: false, rel: true, op: 8, rs: 11, rt: 17, rn: 8}},
	{"swpal w27, w16, [x25]", 0xb8fb8330, lseInsn{kind: lseRMW, size: 2, acq: true, rel: true, op: 8, rs: 27, rt: 16, rn: 25}},
	{"cas w9, wzr, [x20]", 0x88a97e9f, lseInsn{kind: lseCAS, size: 2, acq: false, rel: false, op: 0, rs: 9, rt: 31, rn: 20}},
	{"casa w5, w17, [x3]", 0x88e57c71, lseInsn{kind: lseCAS, size: 2, acq: true, rel: false, op: 0, rs: 5, rt: 17, rn: 3}},
	{"casl w11, w27, [x4]", 0x88abfc9b, lseInsn{kind: lseCAS, size: 2, acq: false, rel: true, op: 0, rs: 11, rt: 27, rn: 4}},
	{"casal w17, w1, [x5]", 0x88f1fca1, lseInsn{kind: lseCAS, size: 2, acq: true, rel: true, op: 0, rs: 17, rt: 1, rn: 5}},
	{"ldadd x16, x5, [x14]", 0xf83001c5, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 0, rs: 16, rt: 5, rn: 14}},
	{"ldadda x4, x16, [x7]", 0xf8a400f0, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 0, rs: 4, rt: 16, rn: 7}},
	{"ldaddl x29, x0, [x21]", 0xf87d02a0, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 0, rs: 29, rt: 0, rn: 21}},
	{"ldaddal x26, x17, [x8]", 0xf8fa0111, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 0, rs: 26, rt: 17, rn: 8}},
	{"ldclr x2, x15, [x7]", 0xf82210ef, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 1, rs: 2, rt: 15, rn: 7}},
	{"ldclra x10, x16, [x3]", 0xf8aa1070, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 1, rs: 10, rt: 16, rn: 3}},
	{"ldclrl x11, x12, [x19]", 0xf86b126c, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 1, rs: 11, rt: 12, rn: 19}},
	{"ldclral x19, x13, [x18]", 0xf8f3124d, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 1, rs: 19, rt: 13, rn: 18}},
	{"ldeor x28, x11, [x17]", 0xf83c222b, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 2, rs: 28, rt: 11, rn: 17}},
	{"ldeora x22, x1, [x16]", 0xf8b62201, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 2, rs: 22, rt: 1, rn: 16}},
	{"ldeorl x2, x0, [x1]", 0xf8622020, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 2, rs: 2, rt: 0, rn: 1}},
	{"ldeoral x12, x30, [x15]", 0xf8ec21fe, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 2, rs: 12, rt: 30, rn: 15}},
	{"ldset x28, x6, [x27]", 0xf83c3366, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 3, rs: 28, rt: 6, rn: 27}},
	{"ldseta xzr, x25, [x19]", 0xf8bf3279, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 3, rs: 31, rt: 25, rn: 19}},
	{"ldsetl x13, x14, [x21]", 0xf86d32ae, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 3, rs: 13, rt: 14, rn: 21}},
	{"ldsetal x12, x8, [x25]", 0xf8ec3328, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 3, rs: 12, rt: 8, rn: 25}},
	{"ldsmax x22, x3, [x8]", 0xf8364103, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 4, rs: 22, rt: 3, rn: 8}},
	{"ldsmaxa x0, x4, [x16]", 0xf8a04204, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 4, rs: 0, rt: 4, rn: 16}},
	{"ldsmaxl x27, x10, [x3]", 0xf87b406a, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 4, rs: 27, rt: 10, rn: 3}},
	{"ldsmaxal x5, x24, [x18]", 0xf8e54258, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 4, rs: 5, rt: 24, rn: 18}},
	{"ldsmin x15, x18, [x2]", 0xf82f5052, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 5, rs: 15, rt: 18, rn: 2}},
	{"ldsmina x29, x11, [x10]", 0xf8bd514b, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 5, rs: 29, rt: 11, rn: 10}},
	{"ldsminl x17, x28, [x0]", 0xf871501c, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 5, rs: 17, rt: 28, rn: 0}},
	{"ldsminal x16, x23, [x21]", 0xf8f052b7, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 5, rs: 16, rt: 23, rn: 21}},
	{"ldumax x20, x15, [x2]", 0xf834604f, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 6, rs: 20, rt: 15, rn: 2}},
	{"ldumaxa x19, x13, [x22]", 0xf8b362cd, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 6, rs: 19, rt: 13, rn: 22}},
	{"ldumaxl x11, x0, [x21]", 0xf86b62a0, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 6, rs: 11, rt: 0, rn: 21}},
	{"ldumaxal x24, x5, [x30]", 0xf8f863c5, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 6, rs: 24, rt: 5, rn: 30}},
	{"ldumin x17, x12, [x15]", 0xf83171ec, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 7, rs: 17, rt: 12, rn: 15}},
	{"ldumina x0, x5, [x16]", 0xf8a07205, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 7, rs: 0, rt: 5, rn: 16}},
	{"lduminl x5, x9, [x25]", 0xf8657329, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 7, rs: 5, rt: 9, rn: 25}},
	{"lduminal x2, x25, [x1]", 0xf8e27039, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 7, rs: 2, rt: 25, rn: 1}},
	{"swp x19, x19, [x14]", 0xf83381d3, lseInsn{kind: lseRMW, size: 3, acq: false, rel: false, op: 8, rs: 19, rt: 19, rn: 14}},
	{"swpa x5, x9, [x24]", 0xf8a58309, lseInsn{kind: lseRMW, size: 3, acq: true, rel: false, op: 8, rs: 5, rt: 9, rn: 24}},
	{"swpl x20, xzr, [x9]", 0xf874813f, lseInsn{kind: lseRMW, size: 3, acq: false, rel: true, op: 8, rs: 20, rt: 31, rn: 9}},
	{"swpal x18, x9, [x2]", 0xf8f28049, lseInsn{kind: lseRMW, size: 3, acq: true, rel: true, op: 8, rs: 18, rt: 9, rn: 2}},
	{"cas x27, x8, [x1]", 0xc8bb7c28, lseInsn{kind: lseCAS, size: 3, acq: false, rel: false, op: 0, rs: 27, rt: 8, rn: 1}},
	{"casa x14, x5, [x1]", 0xc8ee7c25, lseInsn{kind: lseCAS, size: 3, acq: true, rel: false, op: 0, rs: 14, rt: 5, rn: 1}},
	{"casl x2, x8, [x23]", 0xc8a2fee8, lseInsn{kind: lseCAS, size: 3, acq: false, rel: true, op: 0, rs: 2, rt: 8, rn: 23}},
	{"casal x6, x24, [x28]", 0xc8e6ff98, lseInsn{kind: lseCAS, size: 3, acq: true, rel: true, op: 0, rs: 6, rt: 24, rn: 28}},
	{"casp w16, w17, w0, w1, [x1]", 0x08307c20, lseInsn{kind: lseCASP, size: 2, acq: false, rel: false, op: 0, rs: 16, rt: 0, rn: 1}},
	{"caspa w20, w21, w16, w17, [x15]", 0x08747df0, lseInsn{kind: lseCASP, size: 2, acq: true, rel: false, op: 0, rs: 20, rt: 16, rn: 15}},
	{"caspl w14, w15, w8, w9, [x0]", 0x082efc08, lseInsn{kind: lseCASP, size: 2, acq: false, rel: true, op: 0, rs: 14, rt: 8, rn: 0}},
	{"caspal w14, w15, w24, w25, [x4]", 0x086efc98, lseInsn{kind: lseCASP, size: 2, acq: true, rel: true, op: 0, rs: 14, rt: 24, rn: 4}},
	{"casp x22, x23, x28, x29, [x5]", 0x48367cbc, lseInsn{kind: lseCASP, size: 3, acq: false, rel: false, op: 0, rs: 22, rt: 28, rn: 5}},
	{"caspa x20, x21, x16, x17, [x4]", 0x48747c90, lseInsn{kind: lseCASP, size: 3, acq: true, rel: false, op: 0, rs: 20, rt: 16, rn: 4}},
	{"caspl x22, x23, x22, x23, [x30]", 0x4836ffd6, lseInsn{kind: lseCASP, size: 3, acq: false, rel: true, op: 0, rs: 22, rt: 22, rn: 30}},
	{"caspal x8, x9, x24, x25, [x4]", 0x4868fc98, lseInsn{kind: lseCASP, size: 3, acq: true, rel: true, op: 0, rs: 8, rt: 24, rn: 4}},
}

var lseNotDecoded = []uint32{0xf8bfc041, 0x38bfc041, 0xc85f7c41, 0xc8037c41, 0xc87f0440, 0xc8230440, 0xc8dffc41, 0xc89ffc41, 0x885ffc41, 0xf8636841, 0xb8236841, 0x38636841, 0xf9400441, 0xf8a36840}
