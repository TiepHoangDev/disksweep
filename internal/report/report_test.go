package report

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"disksweep/internal/sys"
)

func TestReport(t *testing.T) {
	r, err := New(t.TempDir(), Meta{Version: "v1", Commit: "abc", Args: []string{"--list"}, Roots: []string{"/r"}})
	if err != nil {
		t.Fatal(err)
	}
	r.FreeSpace("/", 1<<30, false)
	r.FreeSpace("/", 3<<30, true)
	r.Step("cache:npm")(Failed, errors.New("original: access denied"))
	r.Command(sys.Result{Cmd: "docker system df", ExitCode: 1, Stderr: strings.Repeat("x\n", 80) + "last line", Err: errors.New("exit status 1")})
	r.DeleteFailure("cache:npm", "/r/locked|file", errors.New("being used"))
	r.Detector("docker@host", 0, 0, errors.New("daemon down"))
	func() {
		defer r.Recover("test")
		panic("kaboom")
	}()
	if r.Errors() != 3 {
		t.Error("errors", r.Errors())
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(r.Path())
	if err != nil {
		t.Fatal(err)
	}
	md := string(b)
	if !strings.HasPrefix(md, "Gửi file này cho AI") {
		t.Error("first line")
	}
	for _, want := range []string{"original: access denied", "docker system df", "exit 1", "last line", "(bỏ 31 dòng đầu)",
		`/r/locked\|file`, "being used", "daemon down", "kaboom", "goroutine", "2.0 GB", "abc"} {
		if !strings.Contains(md, want) {
			t.Error("missing", want)
		}
	}
	hb, err := os.ReadFile(r.HTMLPath())
	if err != nil {
		t.Fatal(err)
	}
	page := string(hb)
	for _, want := range []string{"<!doctype html>", "original: access denied", "/r/locked|file", "<code>docker system df</code>",
		`<pre class="err">`, "2.0 GB", filepath.Base(r.Path())} {
		if !strings.Contains(page, want) {
			t.Error("html missing", want)
		}
	}
	if !strings.Contains(r.HTML(), "being used") {
		t.Error("HTML() lacks the content of the file")
	}
	r.Block("<script>alert(1)</script>", "a < b")
	if h := r.HTML(); strings.Contains(h, "<script>") || !strings.Contains(h, "a &lt; b") {
		t.Error("html not escaped")
	}
	jsonl, err := os.ReadFile(strings.TrimSuffix(r.Path(), ".md") + ".jsonl")
	if err != nil || !strings.Contains(string(jsonl), `"msg":"delete failed"`) {
		t.Error(err, "jsonl")
	}
}
