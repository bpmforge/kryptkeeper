// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
)

// loadCorpus reads source files under $KK_CORPUS with the given extension, up
// to maxBytes in total. The benchmark skips when it is unset.
func loadCorpus(b *testing.B, ext string, maxBytes int) [][]byte {
	b.Helper()
	root := os.Getenv("KK_CORPUS")
	if root == "" {
		b.Skip("set KK_CORPUS to a checkout to measure throughput")
	}
	var out [][]byte
	total := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ext) || total > maxBytes {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 2<<20 {
			return nil
		}
		if src, err := os.ReadFile(p); err == nil {
			out = append(out, src)
			total += len(src)
		}
		return nil
	})
	if len(out) == 0 {
		b.Skip("no " + ext + " files under KK_CORPUS")
	}
	return out
}

// BenchmarkDetectJava measures the whole detector: parse, facts and matching.
func BenchmarkDetectJava(b *testing.B) {
	srcs := loadCorpus(b, ".java", 6<<20)
	benchDetect(b, "java", srcs)
}

func benchDetect(b *testing.B, lang string, srcs [][]byte) {
	e, err := NewEngine(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	defer e.Close(context.Background())
	rs := mustRules(b)
	d := NewDetector(e, lang)
	total := 0
	for _, s := range srcs {
		total += len(s)
	}
	if _, err := d.Detect(context.Background(), &codescan.File{Path: "warm", Language: lang, Content: []byte("x")}, rs); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(total))
	b.ResetTimer()
	degraded, hits := 0, 0
	for i := 0; i < b.N; i++ {
		degraded, hits = 0, 0
		for _, s := range srcs {
			h, err := d.Detect(context.Background(), &codescan.File{Path: "f", Language: lang, Content: s}, rs)
			hits += len(h)
			if err != nil {
				degraded++
			}
		}
	}
	b.ReportMetric(float64(len(srcs)), "files")
	b.ReportMetric(float64(degraded), "degraded")
	b.ReportMetric(float64(hits), "hits")
}

// BenchmarkLexJava measures the fallback path alone.
func BenchmarkLexJava(b *testing.B) {
	srcs := loadCorpus(b, ".java", 6<<20)
	total := 0
	for _, s := range srcs {
		total += len(s)
	}
	b.SetBytes(int64(total))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, s := range srcs {
			FromTokens("java", Lex("java", s), s)
		}
	}
}
