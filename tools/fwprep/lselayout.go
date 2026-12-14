// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
)

// lseLayoutCmd reports where a prepared or unprepared cache's mappings lie, the address space
// between them, and how far each LSE site still there is from it: where trampolines for the
// sites the images' padding has no room for could go (lse.go).
//
//	fwprep lse-layout <directory of dyld_shared_cache_arm64e*>
func lseLayoutCmd(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: fwprep lse-layout <cache directory>")
	}
	all, err := filepath.Glob(filepath.Join(args[0], "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	type span struct {
		lo, hi uint64
		prot   uint32
		file   string
	}
	var spans []span
	var sites []uint64
	dead := 0
	for _, p := range all {
		if discardCacheFile(filepath.Base(p)) {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		info, _ := f.Stat()
		if info.Size() < 0x200 {
			f.Close()
			continue
		}
		b, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
		f.Close()
		if err != nil {
			return err
		}
		if string(b[:7]) == "dyld_v1" {
			found, maps, err := lseFileSites(b, 0)
			if err != nil {
				return err
			}
			for _, m := range maps {
				spans = append(spans, span{m.addr, m.addr + m.size, m.initp, filepath.Base(p)})
			}
			for _, s := range found {
				sites = append(sites, s.addr)
				if lrDead(b, s.off, s.secLo, s.secHi) {
					dead++
				}
			}
		}
		syscall.Munmap(b)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	sort.Slice(sites, func(i, j int) bool { return sites[i] < sites[j] })
	fmt.Printf("mappings:\n")
	for _, s := range spans {
		fmt.Printf("  %#011x-%#011x %8.2f MiB prot %d %s\n", s.lo, s.hi, float64(s.hi-s.lo)/(1<<20), s.prot, s.file)
	}
	// The gaps: between mappings, and the 2 GiB on each side of the cache.
	type gap struct{ lo, hi uint64 }
	var gaps []gap
	if len(spans) > 0 {
		gaps = append(gaps, gap{spans[0].lo - 2<<30, spans[0].lo})
		hi := spans[0].hi
		for _, s := range spans[1:] {
			if s.lo > hi {
				gaps = append(gaps, gap{hi, s.lo})
			}
			hi = max(hi, s.hi)
		}
		gaps = append(gaps, gap{hi, hi + 2<<30})
	}
	fmt.Printf("gaps:\n")
	for _, g := range gaps {
		fmt.Printf("  %#011x-%#011x %10.2f MiB\n", g.lo, g.hi, float64(g.hi-g.lo)/(1<<20))
	}
	// Each site's distance to the nearest gap of at least 64 KiB.
	reach := 0
	far := map[uint64]int{}
	for _, a := range sites {
		best := ^uint64(0)
		for _, g := range gaps {
			if g.hi-g.lo < 64<<10 {
				continue
			}
			d := uint64(0)
			if a < g.lo {
				d = g.lo - a
			} else if a >= g.hi {
				d = a - g.hi
			}
			best = min(best, d)
		}
		if best <= lseReach {
			reach++
		}
		far[best>>27]++
	}
	fmt.Printf("LSE sites: %d; within a branch of a gap: %d; X30 free after: %d\n", len(sites), reach, dead)
	var keys []uint64
	for k := range far {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, k := range keys {
		fmt.Printf("  %4d-%4d MiB from a gap: %d sites\n", k*128, k*128+128, far[k])
	}
	return nil
}
