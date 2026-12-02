package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	wasi "github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

func main() {
	wasmPath := flag.String("wasm", "", "")
	dir := flag.String("dir", "", "")
	ext := flag.String("ext", "", "")
	maxMB := flag.Int("mb", 10, "")
	adv := flag.String("adv", "", "")
	interp := flag.Bool("interp", false, "")
	perFile := flag.Bool("perfile", false, "fresh instance per file")
	dump := flag.String("dump", "", "")
	noclose := flag.Bool("noclose", false, "")
	flag.Parse()
	ctx := context.Background()
	bin, _ := os.ReadFile(*wasmPath)
	cfg := wazero.NewRuntimeConfigCompiler()
	if *interp {
		cfg = wazero.NewRuntimeConfigInterpreter()
	}
	cfg = cfg.WithMemoryLimitPages(1024).WithCloseOnContextDone(!*noclose) // 64 MiB
	t0 := time.Now()
	r := wazero.NewRuntimeWithConfig(ctx, cfg)
	wasi.MustInstantiate(ctx, r)
	cm, err := r.CompileModule(ctx, bin)
	if err != nil {
		panic(err)
	}
	inst := func() api.Module {
		m, err := r.InstantiateModule(ctx, cm, wazero.NewModuleConfig().WithName("").WithSysNanotime().WithStartFunctions("_initialize"))
		if err != nil {
			panic(err)
		}
		return m
	}
	m := inst()
	var lastTable []byte
	budgetMS := uint64(5000)
	if v := os.Getenv("KK_BUDGET"); v != "" {
		fmt.Sscan(v, &budgetMS)
	}
	parse := func(m api.Module, ctx context.Context, src []byte) (int32, uint32, error) {
		lastTable = nil
		ptr, err := m.ExportedFunction("kk_alloc").Call(ctx, uint64(len(src)+1))
		if err != nil {
			return 0, 0, err
		}
		m.Memory().Write(uint32(ptr[0]), src)
		res, err := m.ExportedFunction("kk_parse").Call(ctx, ptr[0], uint64(len(src)), budgetMS)
		m.ExportedFunction("kk_free").Call(ctx, ptr[0])
		if err != nil {
			return 0, m.Memory().Size(), err
		}
		n := int32(uint32(res[0]))
		tp, _ := m.ExportedFunction("kk_table").Call(ctx)
		if n > 0 {
			buf, ok := m.Memory().Read(uint32(tp[0]), uint32(n)*20)
			if !ok {
				return n, 0, fmt.Errorf("table read")
			}
			lastTable = append([]byte(nil), buf...)
		}
		return n, m.Memory().Size(), nil
	}
	parse(m, ctx, []byte("x"))
	startup := time.Since(t0)
	if *adv != "" {
		src, _ := os.ReadFile(*adv)
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		t := time.Now()
		n, mem, err := parse(m, c, src)
		fmt.Printf("adv %s: %v nodes=%d mem=%dMB err=%v\n", filepath.Base(*adv), time.Since(t), n, mem>>20, err)
		return
	}
	var srcs [][]byte
	var names []string
	var total int64
	filepath.WalkDir(*dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, *ext) {
			return nil
		}
		fi, _ := d.Info()
		if fi.Size() > 2<<20 || total > int64(*maxMB)<<20 {
			return nil
		}
		b, _ := os.ReadFile(path)
		srcs = append(srcs, b)
		names = append(names, path)
		total += fi.Size()
		return nil
	})
	var dw *os.File
	if *dump != "" {
		dw, _ = os.Create(*dump)
		defer dw.Close()
	}
	var maxMem uint32
	fails := 0
	t := time.Now()
	for fi, s := range srcs {
		mm := m
		if *perFile {
			mm = inst()
		}
		_, mem, err := parse(mm, ctx, s)
		if err != nil {
			fails++
			if !*perFile {
				m = inst()
			}
		}
		if dw != nil && err == nil {
			h := sha256.New()
			cnt, hasErr := 0, false
			for i := 0; i+20 <= len(lastTable); i += 20 {
				st := binary.LittleEndian.Uint32(lastTable[i+4:])
				en := binary.LittleEndian.Uint32(lastTable[i+8:])
				fl := binary.LittleEndian.Uint32(lastTable[i+16:])
				if fl&2 != 0 {
					hasErr = true
					continue
				}
				if fl&1 != 0 {
					fmt.Fprintf(h, "%d,%d;", st, en)
					cnt++
				}
			}
			fmt.Fprintf(dw, "%s\t%v\t%x\t%d\n", names[fi], hasErr, h.Sum(nil)[:8], cnt)
		}
		if mem > maxMem {
			maxMem = mem
		}
		if *perFile {
			mm.Close(ctx)
		}
	}
	el := time.Since(t)
	fmt.Printf("%s files=%d MB=%.1f startup=%v parse=%v MB/s=%.2f maxMem=%dMB fails=%d\n", filepath.Base(*wasmPath), len(srcs), float64(total)/1e6, startup, el, float64(total)/1e6/el.Seconds(), maxMem>>20, fails)
}
