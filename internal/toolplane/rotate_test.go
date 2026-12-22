package toolplane

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func TestRotatingFileRotatesAtLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "toolcalls.log")
	r, err := openRotating(path, 100, 5)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("a", 49) + "\n" // 50 bytes
	for i := 0; i < 2; i++ {
		r.Write([]byte(line))
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotated before the limit: %v", err)
	}
	r.Write([]byte(line))
	r.Close()
	if got := len(readLines(t, path+".1")); got != 2 {
		t.Fatalf(".1 has %d lines, want 2", got)
	}
	if got := len(readLines(t, path)); got != 1 {
		t.Fatalf("live file has %d lines, want 1", got)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v, want 0644", fi.Mode().Perm())
	}
}

func TestRotatingFilePrunesToKeep(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "toolcalls.log")
	r, err := openRotating(path, 10, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		fmt.Fprintf(r, "line-%03d\n", i) // 9 bytes: one per file
	}
	r.Close()
	ents, _ := os.ReadDir(dir)
	if len(ents) != 4 {
		t.Fatalf("%d files, want live + 3", len(ents))
	}
	for n, want := range map[string]string{"": "line-009", ".1": "line-008", ".2": "line-007", ".3": "line-006"} {
		if got := readLines(t, path+n); len(got) != 1 || got[0] != want {
			t.Fatalf("%s = %v, want %s", path+n, got, want)
		}
	}
}

func TestRotatingFileTrimsOversizedOnOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "toolcalls.log")
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&b, "old-%04d\n", i) // 9 bytes each
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := openRotating(path, 100, 5)
	if err != nil {
		t.Fatal(err)
	}
	r.Write([]byte("new\n"))
	r.Close()

	old := readLines(t, path+".1")
	fi, _ := os.Stat(path + ".1")
	if fi.Size() > 100 || fi.Mode().Perm() != 0o644 {
		t.Fatalf(".1 size %d mode %v", fi.Size(), fi.Mode().Perm())
	}
	if len(old) == 0 || old[len(old)-1] != "old-0999" || !strings.HasPrefix(old[0], "old-") || len(old[0]) != 8 {
		t.Fatalf(".1 not the newest whole lines: %q", old)
	}
	if got := readLines(t, path); len(got) != 1 || got[0] != "new" {
		t.Fatalf("live = %v", got)
	}
	if _, err := os.Stat(path + ".trim"); !os.IsNotExist(err) {
		t.Fatal("trim temp file left behind")
	}
}

func TestRotatingFileAtLimitOnOpenRotatesWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "toolcalls.log")
	os.WriteFile(path, []byte(strings.Repeat("x", 99)+"\n"), 0o644)
	r, err := openRotating(path, 100, 5)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	if fi, _ := os.Stat(path + ".1"); fi == nil || fi.Size() != 100 {
		t.Fatal("full file not rotated to .1")
	}
}

func TestFileAuditorConcurrentRotationKeepsWholeLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "toolcalls.log")
	rf, err := openRotating(path, 4096, 1000)
	if err != nil {
		t.Fatal(err)
	}
	a := &FileAuditor{w: rf}
	const workers, per = 16, 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				a.RecordToolCall(ToolCall{Tool: fmt.Sprintf("w%d-%d", w, i), Allowed: true})
			}
		}(w)
	}
	wg.Wait()
	a.Close()

	seen := map[string]bool{}
	ents, _ := os.ReadDir(dir)
	if len(ents) < 2 {
		t.Fatal("no rotation happened")
	}
	for _, e := range ents {
		f, _ := os.Open(filepath.Join(dir, e.Name()))
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := sc.Text()
			if !strings.HasPrefix(l, `{"at":`) || !strings.HasSuffix(l, "}") {
				t.Fatalf("interleaved line in %s: %q", e.Name(), l)
			}
			i := strings.Index(l, `"tool":"`) + 8
			seen[l[i:i+strings.IndexByte(l[i:], '"')]] = true
		}
		f.Close()
		if fi, _ := e.Info(); fi.Size() > 4096 {
			t.Fatalf("%s is %d bytes, over the limit", e.Name(), fi.Size())
		}
	}
	if len(seen) != workers*per {
		t.Fatalf("%d records, want %d", len(seen), workers*per)
	}
}

func TestRotatingFileConcurrentDirectWriters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "toolcalls.log")
	r, err := openRotating(path, 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				fmt.Fprintf(r, "<w%d-%03d>\n", w, i)
			}
		}(w)
	}
	wg.Wait()
	r.Close()
	n := 0
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		for _, l := range readLines(t, filepath.Join(dir, e.Name())) {
			if !strings.HasPrefix(l, "<w") || !strings.HasSuffix(l, ">") || len(l) != 8 {
				t.Fatalf("torn line %q", l)
			}
			n++
		}
	}
	if n != 8*300 {
		t.Fatalf("%d lines, want %d", n, 8*300)
	}
}

func TestNewFileAuditorTrimsOversizedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "toolcalls.log")
	line := strings.Repeat("z", 1023) + "\n"
	big := strings.Repeat(line, AuditMaxBytes/1024+100)
	if err := os.WriteFile(path, []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := NewFileAuditor(path)
	if err != nil {
		t.Fatal(err)
	}
	a.RecordToolCall(ToolCall{Tool: "x"})
	a.Close()
	fi, _ := os.Stat(path + ".1")
	if fi == nil || fi.Size() > AuditMaxBytes {
		t.Fatalf(".1 = %v, want ≤ %d bytes", fi, AuditMaxBytes)
	}
	if got := readLines(t, path); len(got) != 1 {
		t.Fatalf("live file has %d lines, want 1", len(got))
	}
}
