// syz-aster-info dumps the syscall list of a syzkaller target as JSON.
// It is copied into the syzkaller tree by fuzz/env/setup.sh and built there,
// because it must import syzkaller's internal packages.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

type call struct {
	Name     string `json:"name"`
	CallName string `json:"call_name"`
	NR       uint64 `json:"nr"`
	Args     int    `json:"args"`
	Attrs    struct {
		Disabled bool `json:"disabled"`
		NoGen    bool `json:"no_generate"`
	} `json:"attrs"`
}

func main() {
	osName := flag.String("os", "linux", "target OS")
	arch := flag.String("arch", "amd64", "target arch")
	flag.Parse()
	target, err := prog.GetTarget(*osName, *arch)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out := make([]call, 0, len(target.Syscalls))
	for _, sc := range target.Syscalls {
		c := call{Name: sc.Name, CallName: sc.CallName, NR: sc.NR, Args: len(sc.Args)}
		c.Attrs.Disabled = sc.Attrs.Disabled
		c.Attrs.NoGen = sc.Attrs.NoGenerate
		out = append(out, c)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
