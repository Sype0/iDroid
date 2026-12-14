// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
)

// Where the trampolines go (lse.go). The cache's images are packed: their padding has room for
// a few percent of the sites. But the cache's address space has holes: each subcache of code
// starts 4 MiB into a 128 MiB slot, so some 3 MiB lie unmapped before and after each one, and
// every site is within a branch of two of them. The trampolines go there, in a file of their
// own (lseFileName) whose header is a cache's: ikernel maps every cache file at the addresses
// its mapping table names (kernel/loader.cpp), dyld knows nothing of it.
//
// Three megabytes for a subcache of up to 180,000 sites is too little for a loop each, so the
// loops are bodies shared by every site of the same instruction word that ends in RET, and a
// site calls one:
//
//   - where X30 is written before it is read again on every path from the site (a call, or the
//     epilogue's reload of the saved one: most sites in a function that makes calls), the site
//     itself becomes BL body, and costs nothing of its own;
//   - elsewhere it becomes B stub, a stub of four words that saves X30 below the red zone,
//     calls the body (made for SP so far down), takes X30 back and branches back;
//   - an instruction that names X30 itself (rare) gets a whole loop of its own that branches
//     back (lseTrampoline), as a call would change its operand.
//
// What has no room left traps and is done in software (kernel/lse.cpp).

const lseFileName = "dyld_shared_cache_arm64e.idroid-lse"

const (
	insnBl          = 0x94000000
	lseStubSP       = 144        // what a stub moves SP by: the red zone and X30's slot
	insnStrX30Pre   = 0xF8170FFE // str x30, [sp, #-144]!
	insnLdrX30Post  = 0xF84907FE // ldr x30, [sp], #144
	lseStubWords    = 4
	lseGapMin       = 64 << 10
	lsePageAlign    = 0x4000
	lseHeaderBytes  = 0x4000
	lseMappingTable = 0x200
)

// lseReach is how far a trampoline may be from its site: B's and BL's ±128 MiB, less a margin.
const lseReach = 128<<20 - 1<<16

func dist(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// lsePatched says whether addr is in a code patch's words, of any cache: those are checked
// against the firmware's own instructions, so they stay as they are (and trap).
func lsePatched(addr uint64) bool {
	for _, list := range [][]codePatch{codePatches, watchCodePatches, macCodePatches} {
		for _, p := range list {
			if addr >= p.addr && addr < p.addr+uint64(max(len(p.words), len(p.expect)))*4 {
				return true
			}
		}
	}
	return false
}

func bl(from, to uint64) uint32 { return insnBl | uint32(((to-from)>>2)&0x3FFFFFF) }

type lseSite struct {
	file         int
	off, addr    uint64
	secLo, secHi uint64 // the code section's file offsets, for lrDead
}

// lseImageSites adds the LSE sites of the image whose header is at file offset h in mapping m.
func lseImageSites(b []byte, m mapping, h uint64, cmds [][3]uint64, file int, sites []lseSite) []lseSite {
	for _, c := range cmds {
		lc, size := c[0], c[2]
		if c[1] != lcSegment64 || size < 72 {
			continue
		}
		nsects := uint64(le.Uint32(b[lc+64:]))
		for s := lc + 72; s+80 <= lc+size && nsects > 0; s, nsects = s+80, nsects-1 {
			addr, ssize, flags := le.Uint64(b[s+32:]), le.Uint64(b[s+40:]), le.Uint32(b[s+64:])
			if flags&(sectInstrPure|sectInstrSome) == 0 || addr < m.addr || addr+ssize > m.addr+m.size {
				continue
			}
			from := m.foff + addr - m.addr
			for off := from; off+4 <= from+ssize; off += 4 {
				if _, ok := decodeLse(le.Uint32(b[off:])); ok && !lsePatched(m.addr+off-m.foff) {
					sites = append(sites, lseSite{file, off, m.addr + off - m.foff, from, from + ssize})
				}
			}
		}
	}
	return sites
}

// lseFileSites is every LSE site in the cache file b's code.
func lseFileSites(b []byte, file int) ([]lseSite, []mapping, error) {
	maps, err := plainMappings(b)
	if err != nil {
		return nil, nil, err
	}
	var sites []lseSite
	for _, m := range maps {
		if m.initp&4 == 0 {
			continue
		}
		end := m.foff + m.size
		for h := m.foff; h+32 <= end; h += 0x1000 {
			if le.Uint32(b[h:]) != machMagic64 || le.Uint32(b[h+4:]) != cpuTypeArm64 {
				continue
			}
			ncmds, cmdsEnd := le.Uint32(b[h+16:]), h+32+uint64(le.Uint32(b[h+20:]))
			if cmdsEnd > end {
				continue
			}
			var cmds [][3]uint64
			for i, lc := uint32(0), h+32; i < ncmds && lc+8 <= cmdsEnd; i++ {
				cmd, size := le.Uint32(b[lc:]), uint64(le.Uint32(b[lc+4:]))
				if size < 8 || lc+size > cmdsEnd {
					break
				}
				cmds = append(cmds, [3]uint64{lc, uint64(cmd), size})
				lc += size
			}
			if codeKeep[installName(b, cmds)] {
				continue
			}
			sites = lseImageSites(b, m, h, cmds, file, sites)
		}
	}
	return sites, maps, nil
}

// lrDead says whether X30 is written before it is read on every path from the instruction after
// off, within the code section [lo, hi): then a BL at off loses nothing. Conservative: any
// instruction naming register 30 in any register field, a return, an indirect branch, a system
// call, a hint other than NOP/BTI (PAC*/AUT*/XPACLRI read X30), leaving the section or a long
// way all count as a read.
func lrDead(b []byte, off, lo, hi uint64) bool {
	todo := []uint64{off + 4}
	seen := map[uint64]bool{}
	for len(todo) > 0 {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if p < lo || p+4 > hi {
			return false
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		if len(seen) > 256 {
			return false
		}
		w := le.Uint32(b[p:])
		rt, rn, rt2, rm := w&31, (w>>5)&31, (w>>10)&31, (w>>16)&31
		target := func(imm uint32, bits uint) uint64 { // a PC-relative word offset, sign-extended
			return p + uint64(int64(int32(imm<<(32-bits)))>>(32-bits)*4)
		}
		switch {
		case w&0xFC000000 == insnBl:
			continue // X30 written: this path is done
		case w&0xFFFFFC1F == 0xD63F0000: // BLR Xn
			if rn == 30 {
				return false
			}
			continue
		case w&0xFFC00000 == 0xA9400000, w&0xFFC00000 == 0xA8C00000, w&0xFFC00000 == 0xA9C00000: // LDP X
			if rt == 30 || rt2 == 30 {
				if rn == 30 {
					return false
				}
				continue
			}
		case w&0xFFC00000 == 0xF9400000, w&0xFFE00C00 == 0xF8400400, w&0xFFE00C00 == 0xF8400C00: // LDR X
			if rt == 30 {
				if rn == 30 {
					return false
				}
				continue
			}
		case w&0xFC000000 == 0x14000000: // B
			todo = append(todo, target(w&0x3FFFFFF, 26))
			continue
		case w&0xFF000010 == 0x54000000: // B.cond
			todo = append(todo, target((w>>5)&0x7FFFF, 19), p+4)
			continue
		case w&0x7E000000 == 0x34000000: // CBZ, CBNZ
			if rt == 30 {
				return false
			}
			todo = append(todo, target((w>>5)&0x7FFFF, 19), p+4)
			continue
		case w&0x7E000000 == 0x36000000: // TBZ, TBNZ
			if rt == 30 {
				return false
			}
			todo = append(todo, target((w>>5)&0x3FFF, 14), p+4)
			continue
		case w&0xFE000000 == 0xD6000000: // RET, BR, BLRAA... : X30 may be read
			return false
		case w&0xFF000000 == 0xD4000000: // SVC, BRK...
			return false
		case w&0xFFFFF01F == 0xD503201F: // hints
			if w != insnNop && w&0xFFFFFF3F != 0xD503241F { // NOP, BTI
				return false
			}
			todo = append(todo, p+4)
			continue
		}
		if rt == 30 || rn == 30 || rt2 == 30 || rm == 30 {
			return false
		}
		todo = append(todo, p+4)
	}
	return true
}

// lseGap is a hole in the cache's address space that trampolines go into.
type lseGap struct {
	lo, hi, next uint64
	bodies       map[uint64]uint64 // instruction word<<1 | stub path: the body's address
	words        []uint32          // from lo
}

func (g *lseGap) put(at uint64, words []uint32) {
	i := int((at - g.lo) / 4)
	for len(g.words) < i+len(words) {
		g.words = append(g.words, 0)
	}
	copy(g.words[i:], words)
}

// lseGaps are the holes of at least lseGapMin next to code, less the cache's dynamic region.
func lseGaps(maps []mapping, dynLo, dynHi uint64) []*lseGap {
	sort.Slice(maps, func(i, j int) bool { return maps[i].addr < maps[j].addr })
	var gaps []*lseGap
	for i := 0; i+1 < len(maps); i++ {
		lo, hi := maps[i].addr+maps[i].size, maps[i+1].addr
		for j := 0; j <= i; j++ { // a mapping that reaches further
			lo = max(lo, maps[j].addr+maps[j].size)
		}
		if maps[i].initp&4 == 0 && maps[i+1].initp&4 == 0 {
			continue
		}
		lo, hi = (lo+lsePageAlign-1)&^(lsePageAlign-1), hi&^(lsePageAlign-1)
		if hi <= lo || hi-lo < lseGapMin || (dynLo < hi && dynHi > lo) {
			continue
		}
		gaps = append(gaps, &lseGap{lo: lo, hi: hi, next: lo, bodies: map[uint64]uint64{}})
	}
	return gaps
}

type lseStats struct{ sites, called, stubbed, inline, left, gaps int }

// lseNamesX30 says whether in reads or writes X30 as an operand.
func lseNamesX30(in lseInsn) bool {
	if in.rs == 30 || in.rt == 30 || in.rn == 30 {
		return true
	}
	return in.kind == lseCASP && (in.rs+1 == 30 || in.rt+1 == 30)
}

// lsePlace makes each site's trampoline in the gaps and rewrites the site (in files[site.file]).
func lsePlace(files [][]byte, sites []lseSite, gaps []*lseGap) lseStats {
	sort.Slice(sites, func(i, j int) bool { return sites[i].addr < sites[j].addr })
	st := lseStats{sites: len(sites)}
	for _, s := range sites {
		b := files[s.file]
		w := le.Uint32(b[s.off:])
		in, _ := decodeLse(w)
		dead := lrDead(b, s.off, s.secLo, s.secHi)
		spExtra := uint32(0)
		key := uint64(w) << 1
		if !dead {
			spExtra, key = lseStubSP, key|1
		}
		// The gaps either side, nearest first.
		at := sort.Search(len(gaps), func(i int) bool { return gaps[i].lo >= s.addr })
		var cands []*lseGap
		if at < len(gaps) {
			cands = append(cands, gaps[at])
		}
		if at > 0 {
			cands = append(cands, gaps[at-1])
		}
		if len(cands) == 2 && dist(cands[1].hi, s.addr) < dist(cands[0].lo, s.addr) {
			cands[0], cands[1] = cands[1], cands[0]
		}
		body := lseCode(in, spExtra)
		need := uint64(len(body)) * 4
		done := false
		if lseNamesX30(in) {
			for _, g := range cands {
				if g.next+need <= g.hi && dist(g.next, s.addr) <= lseReach && dist(g.next+need, s.addr) <= lseReach {
					g.put(g.next, lseTrampoline(in, g.next, s.addr+4))
					le.PutUint32(b[s.off:], branch(s.addr, g.next))
					g.next += need
					done = true
					st.inline++
					break
				}
			}
		} else if dead {
			for _, g := range cands {
				if a, ok := g.bodies[key]; ok && dist(a, s.addr) <= lseReach {
					le.PutUint32(b[s.off:], bl(s.addr, a))
					done = true
					break
				}
			}
			for _, g := range cands {
				if done {
					break
				}
				if g.next+need <= g.hi && dist(g.next, s.addr) <= lseReach && dist(g.next+need, s.addr) <= lseReach {
					a := g.next
					g.put(a, body)
					g.next += need
					g.bodies[key] = a
					le.PutUint32(b[s.off:], bl(s.addr, a))
					done = true
				}
			}
			if done {
				st.called++
			}
		} else {
			for _, g := range cands {
				a, have := g.bodies[key]
				room := uint64(lseStubWords * 4)
				if !have {
					room += need
				}
				stub := g.next
				if g.next+room > g.hi || dist(stub, s.addr) > lseReach || dist(stub+room, s.addr) > lseReach {
					continue
				}
				g.next += lseStubWords * 4
				if !have {
					a = g.next
					g.put(a, body)
					g.next += need
					g.bodies[key] = a
				}
				g.put(stub, []uint32{insnStrX30Pre, bl(stub+4, a), insnLdrX30Post, branch(stub+12, s.addr+4)})
				le.PutUint32(b[s.off:], branch(s.addr, stub))
				done = true
				st.stubbed++
				break
			}
		}
		if !done {
			st.left++
		}
	}
	for _, g := range gaps {
		if g.next > g.lo {
			st.gaps++
		}
	}
	return st
}

// lseFile is the file of the gaps' trampolines: a cache's header and mapping table, and each
// used gap's pages, mapped read-only and executable.
func lseFile(gaps []*lseGap) []byte {
	var used []*lseGap
	for _, g := range gaps {
		if g.next > g.lo {
			used = append(used, g)
		}
	}
	out := make([]byte, lseHeaderBytes)
	copy(out, "dyld_v1  arm64e\x00")
	le.PutUint32(out[0x10:], lseMappingTable)
	le.PutUint32(out[0x14:], uint32(len(used)))
	for i, g := range used {
		size := (g.next - g.lo + lsePageAlign - 1) &^ (lsePageAlign - 1)
		e := out[lseMappingTable+i*32:]
		le.PutUint64(e, g.lo)
		le.PutUint64(e[8:], size)
		le.PutUint64(e[16:], uint64(len(out)))
		le.PutUint32(e[24:], 5) // max r-x
		le.PutUint32(e[28:], 5) // init r-x
		page := make([]byte, size)
		for j, w := range g.words {
			le.PutUint32(page[j*4:], w)
		}
		out = append(out, page...)
	}
	return out
}

// rewriteLseCache rewrites the LSE sites of the prepared cache in dir, once: where lseFileName
// is there already, the sites are branches by now and nothing is done.
func rewriteLseCache(dir string) error {
	dest := filepath.Join(dir, lseFileName)
	if _, err := os.Stat(dest); err == nil {
		return nil
	}
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	sort.Strings(all)
	var files [][]byte
	var sites []lseSite
	var maps []mapping
	var dynLo, dynHi uint64
	defer func() {
		for _, b := range files {
			syscall.Munmap(b)
		}
	}()
	for _, p := range all {
		name := filepath.Base(p)
		if !cacheFileName.MatchString(name) {
			continue
		}
		f, err := os.OpenFile(p, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil || info.Size() < 0x200 {
			f.Close()
			continue
		}
		b, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		files = append(files, b)
		if string(b[:7]) != "dyld_v1" {
			continue
		}
		s, m, err := lseFileSites(b, len(files)-1)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		sites = append(sites, s...)
		maps = append(maps, m...)
		if name == "dyld_shared_cache_arm64e" && len(m) > 0 && len(b) >= 0x200 {
			base := m[0].addr
			for _, x := range m {
				base = min(base, x.addr)
			}
			if off, size := le.Uint64(b[0x1F0:]), le.Uint64(b[0x1F8:]); off != 0 && size != 0 {
				dynLo, dynHi = base+off, base+off+size
			}
		}
	}
	gaps := lseGaps(maps, dynLo, dynHi)
	st := lsePlace(files, sites, gaps)
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, lseFile(gaps), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	bytes := 0
	for _, g := range gaps {
		bytes += int(g.next - g.lo)
	}
	fmt.Fprintf(os.Stderr, "fwprep: lse: %d sites: %d call a shared loop, %d through a stub, %d a loop of their own, %d left to ikernel; %.1f MiB of trampolines in %d holes\n",
		st.sites, st.called, st.stubbed, st.inline, st.left, float64(bytes)/(1<<20), st.gaps)
	return nil
}
