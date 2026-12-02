package main

import (
	"crypto/sha256"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	ts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/c_sharp"
	"github.com/odvcencio/gotreesitter/grammars/java"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/odvcencio/gotreesitter/grammars/python"
	"github.com/odvcencio/gotreesitter/grammars/typescript"
)

func lang(name string) *ts.Language {
	switch name {
	case "java":
		return java.Language()
	case "python":
		return python.Language()
	case "javascript":
		return javascript.Language()
	case "typescript":
		return typescript.Language()
	case "csharp":
		return c_sharp.Language()
	}
	panic(name)
}

func main() {
	l := flag.String("lang", "", "")
	dir := flag.String("dir", "", "")
	ext := flag.String("ext", "", "")
	maxMB := flag.Int("mb", 20, "")
	adv := flag.String("adv", "", "adversarial file")
	dump := flag.String("dump", "", "dump file")
	flag.Parse()
	debug.SetGCPercent(100)
	t0 := time.Now()
	lg := lang(*l)
	p := ts.NewParser(lg)
	tr, _ := p.Parse([]byte("x"))
	if tr != nil {
		tr.Release()
	}
	startup := time.Since(t0)
	if *adv != "" {
		src, _ := os.ReadFile(*adv)
		p.SetTimeoutMicros(5_000_000)
		p.SetMemoryBudgetBytes(64 << 20)
		t := time.Now()
		tr, err := p.Parse(src)
		fmt.Printf("adv %s: %v err=%v stop=%v\n", filepath.Base(*adv), time.Since(t), err, func() any {
			if tr == nil {
				return nil
			}
			return tr.ParseStopReason()
		}())
		return
	}
	var files []string
	var total int64
	filepath.WalkDir(*dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, *ext) {
			return nil
		}
		fi, _ := d.Info()
		if fi.Size() > 2<<20 || total > int64(*maxMB)<<20 {
			return nil
		}
		total += fi.Size()
		files = append(files, path)
		return nil
	})
	srcs := make([][]byte, len(files))
	for i, f := range files {
		srcs[i], _ = os.ReadFile(f)
	}
	var dw *os.File
	if *dump != "" {
		dw, _ = os.Create(*dump)
		defer dw.Close()
	}
	var peak uint64
	errs := 0
	t := time.Now()
	for fileIdx, s := range srcs {
		runtime.GC()
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		tr, err := p.Parse(s)
		runtime.ReadMemStats(&b)
		if d := b.TotalAlloc - a.TotalAlloc; d > peak {
			peak = d
		}
		if err != nil || tr == nil {
			errs++
			continue
		}
		if tr.RootNode().HasError() {
			errs++
		}
		if dw != nil {
			h := sha256.New()
			cnt := 0
			var walk func(n *ts.Node)
			walk = func(n *ts.Node) {
				if n.IsNamed() && !n.IsError() && !n.IsMissing() {
					fmt.Fprintf(h, "%d,%d;", n.StartByte(), n.EndByte())
					cnt++
				}
				for i := 0; i < n.ChildCount(); i++ {
					walk(n.Child(i))
				}
			}
			walk(tr.RootNode())
			fmt.Fprintf(dw, "%s\t%v\t%x\t%d\n", files[fileIdx], tr.RootNode().HasError(), h.Sum(nil)[:8], cnt)
		}
		tr.Release()
	}
	el := time.Since(t)
	fmt.Printf("%s files=%d MB=%.1f startup=%v parse=%v MB/s=%.2f maxAllocPerFile=%.1fMB errTrees=%d\n", *l, len(files), float64(total)/1e6, startup, el, float64(total)/1e6/el.Seconds(), float64(peak)/1e6, errs)
}
