// syz-aster-gen generates batches of syzkaller programs restricted to the
// syscalls Asterinas implements, and converts each to a standalone C file.
//
//	gen mode (default):
//	  syz-aster-gen -enable enabled_calls.json -seeds DIR -n 64 -out DIR
//	  Each program is either freshly generated or a mutation of a seed
//	  (SyzGPT output / earlier interesting programs).
//
//	validate mode:
//	  syz-aster-gen -validate -enable enabled_calls.json -seeds DIR -out DIR
//	  Parses every seed, drops calls not enabled on Asterinas, writes the
//	  cleaned programs to DIR and a JSON report to stdout.
//
// Copied into the syzkaller tree by fuzz/env/setup.sh.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/csource"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

var (
	flagEnable   = flag.String("enable", "", "JSON list of enabled syzkaller call names")
	flagSeeds    = flag.String("seeds", "", "directory with seed programs (*.syz, *.txt)")
	flagOut      = flag.String("out", "", "output directory")
	flagN        = flag.Int("n", 32, "number of programs to generate")
	flagLen      = flag.Int("len", 12, "max calls per program")
	flagSeed     = flag.Int64("seed", -1, "PRNG seed (-1: time based)")
	flagMutate   = flag.Float64("mutate", 0.7, "probability of mutating a seed instead of generating")
	flagTrace    = flag.Bool("trace", true, "C programs print each syscall result")
	flagValidate = flag.Bool("validate", false, "validate/clean seeds instead of generating")
	flagPrefix   = flag.String("prefix", "p", "file name prefix")
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func loadEnabled(target *prog.Target) map[*prog.Syscall]bool {
	data, err := os.ReadFile(*flagEnable)
	if err != nil {
		fail("read enable list: %v", err)
	}
	var names []string
	if err := json.Unmarshal(data, &names); err != nil {
		fail("parse enable list: %v", err)
	}
	ids, err := mgrconfig.ParseEnabledSyscalls(target, names, nil)
	if err != nil {
		fail("enabled syscalls: %v", err)
	}
	enabled := make(map[*prog.Syscall]bool)
	for _, id := range ids {
		enabled[target.Syscalls[id]] = true
	}
	enabled, disabled := target.TransitivelyEnabledCalls(enabled)
	if len(disabled) > 0 {
		fmt.Fprintf(os.Stderr, "transitively disabled %d calls (missing resource constructors)\n", len(disabled))
	}
	return enabled
}

type seedFile struct {
	path string
	data []byte
}

func readSeeds() []seedFile {
	if *flagSeeds == "" {
		return nil
	}
	var out []seedFile
	_ = filepath.Walk(*flagSeeds, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".syz" && ext != ".txt" && ext != "" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err == nil && len(strings.TrimSpace(string(data))) > 0 {
			out = append(out, seedFile{path, data})
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

// clean parses a seed and removes calls that are not enabled.
func clean(target *prog.Target, enabled map[*prog.Syscall]bool, data []byte) (*prog.Prog, int, error) {
	p, err := target.Deserialize(data, prog.NonStrict)
	if err != nil {
		return nil, 0, err
	}
	dropped := 0
	for i := len(p.Calls) - 1; i >= 0; i-- {
		if !enabled[p.Calls[i].Meta] {
			p.RemoveCall(i)
			dropped++
		}
	}
	if len(p.Calls) == 0 {
		return nil, dropped, fmt.Errorf("no enabled calls left")
	}
	return p, dropped, nil
}

type seedReport struct {
	File    string `json:"file"`
	OK      bool   `json:"ok"`
	Calls   int    `json:"calls"`
	Dropped int    `json:"dropped"`
	Error   string `json:"error,omitempty"`
}

func validate(target *prog.Target, enabled map[*prog.Syscall]bool) {
	var reps []seedReport
	for _, s := range readSeeds() {
		r := seedReport{File: s.path}
		p, dropped, err := clean(target, enabled, s.data)
		r.Dropped = dropped
		if err != nil {
			r.Error = err.Error()
		} else {
			r.OK = true
			r.Calls = len(p.Calls)
			name := strings.TrimSuffix(filepath.Base(s.path), filepath.Ext(s.path)) + ".syz"
			if err := os.WriteFile(filepath.Join(*flagOut, name), p.Serialize(), 0o644); err != nil {
				fail("%v", err)
			}
		}
		reps = append(reps, r)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	_ = enc.Encode(reps)
}

func generate(target *prog.Target, enabled map[*prog.Syscall]bool) {
	seed := time.Now().UnixNano()
	if *flagSeed != -1 {
		seed = *flagSeed
	}
	rs := rand.NewSource(seed)
	rnd := rand.New(rs)

	var corpus []*prog.Prog
	var syzgptSeeds []*prog.Prog
	for _, s := range readSeeds() {
		if p, _, err := clean(target, enabled, s.data); err == nil {
			corpus = append(corpus, p)
			base := filepath.Base(s.path)
			if strings.HasPrefix(base, "syzgpt_") || strings.HasPrefix(base, "preserved_") {
				syzgptSeeds = append(syzgptSeeds, p)
			}
		}
	}
	ct := target.BuildChoiceTable(corpus, enabled)
	opts := csource.Options{
		Procs:      1,
		Slowdown:   1,
		Sandbox:    "none",
		HandleSegv: true,
		Trace:      *flagTrace,
	}
	type meta struct {
		Name   string `json:"name"`
		Origin string `json:"origin"`
		Calls  int    `json:"calls"`
	}
	var metas []meta
	for i := 0; i < *flagN; i++ {
		var p *prog.Prog
		origin := "generate"
		if len(corpus) > 0 && rnd.Float64() < *flagMutate {
			// Give LLM-synthesized SyzGPT seeds 50% of mutation slots so they are
			// not diluted by the 600+ generic corpus_24h.db seeds.
			if len(syzgptSeeds) > 0 && rnd.Float64() < 0.5 {
				p = syzgptSeeds[rnd.Intn(len(syzgptSeeds))].Clone()
				origin = "mutate:syzgpt"
			} else {
				p = corpus[rnd.Intn(len(corpus))].Clone()
				origin = "mutate:corpus"
			}
			p.Mutate(rs, *flagLen, ct, nil, corpus)
		} else {
			p = target.Generate(rs, *flagLen, ct)
		}
		src, err := csource.Write(p, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "csource failed for program %d: %v\n", i, err)
			continue
		}
		name := fmt.Sprintf("%s%05d", *flagPrefix, i)
		if err := os.WriteFile(filepath.Join(*flagOut, name+".syz"), p.Serialize(), 0o644); err != nil {
			fail("%v", err)
		}
		if err := os.WriteFile(filepath.Join(*flagOut, name+".c"), src, 0o644); err != nil {
			fail("%v", err)
		}
		metas = append(metas, meta{name, origin, len(p.Calls)})
	}
	data, _ := json.MarshalIndent(map[string]any{
		"seed": seed, "corpus": len(corpus), "enabled": len(enabled), "programs": metas,
	}, "", " ")
	if err := os.WriteFile(filepath.Join(*flagOut, "gen.json"), data, 0o644); err != nil {
		fail("%v", err)
	}
}

func main() {
	flag.Parse()
	if *flagEnable == "" || *flagOut == "" {
		fail("-enable and -out are required")
	}
	target, err := prog.GetTarget("linux", "amd64")
	if err != nil {
		fail("%v", err)
	}
	if err := os.MkdirAll(*flagOut, 0o755); err != nil {
		fail("%v", err)
	}
	enabled := loadEnabled(target)
	if *flagValidate {
		validate(target, enabled)
	} else {
		generate(target, enabled)
	}
}
