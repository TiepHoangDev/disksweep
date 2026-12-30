package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"disksweep/internal/detect"
	"disksweep/internal/protect"
	"disksweep/internal/report"
	"disksweep/internal/scan"
	"disksweep/internal/sys"
)

// testServer has a scanned temp tree and no detectors running.
func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	write := func(name string, size int64) {
		p := filepath.Join(data, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
	}
	// NTFS and Linux files made by Truncate: size on disk may differ, so the big
	// file is only asserted when the filesystem reports it as big.
	write("small/a", 10)
	write("large/deep/b", 3<<20)
	write("large/c", 1<<20)
	write("big.bin", scan.BigFile+1)
	if runtime.GOOS == "linux" { // Linux sizes are allocated blocks
		if err := os.WriteFile(filepath.Join(data, "big.bin"), make([]byte, scan.BigFile+1), 0o644); err != nil {
			t.Fatal(err)
		}
		for name, n := range map[string]int{"large/deep/b": 3 << 20, "large/c": 1 << 20} {
			if err := os.WriteFile(filepath.Join(data, name), make([]byte, n), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("root1", 100)
	write("root2", 100)

	rep, err := report.New(filepath.Join(dir, "reports"), report.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rep.Close(); err != nil {
			t.Error(err)
		}
	})
	env := &detect.Env{OS: runtime.GOOS, Report: rep, Runner: rep.Runner(sys.ExecRunner{}), Getenv: func(string) string { return "" },
		Protect: &protect.Protector{OS: runtime.GOOS, Extra: []string{filepath.Join(dir, "reports")}}}
	ctx := context.Background()
	cfg := Config{Env: env, Opts: detect.Options{Roots: []string{data}, MinSize: 1, Top: 10}}
	sv := &Server{cfg: cfg, token: "secret", host: "127.0.0.1:1234", ctx: ctx, quit: func() {}, s: newSession(ctx, cfg)}
	tree, err := (&scan.Walker{}).Scan(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	sv.s.roots = []*root{{path: data, progress: &scan.Progress{}, tree: tree, done: true}}
	return sv, data
}

func do(sv *Server, method, path, body string, mod func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = sv.host
	r.Header.Set(tokenHeader, sv.token)
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	sv.Handler().ServeHTTP(w, r)
	return w
}

func TestRejectsForeignRequests(t *testing.T) {
	sv, data := testServer(t)
	path := "/api/tree?path=" + strings.ReplaceAll(data, `\`, "%5C")
	if w := do(sv, "GET", path, "", nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	cases := map[string]func(*http.Request){
		"no token":       func(r *http.Request) { r.Header.Del(tokenHeader) },
		"wrong token":    func(r *http.Request) { r.Header.Set(tokenHeader, "secreT") },
		"rebound host":   func(r *http.Request) { r.Host = "evil.example:1234" },
		"foreign origin": func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") },
		"null origin":    func(r *http.Request) { r.Header.Set("Origin", "null") },
	}
	for name, mod := range cases {
		if w := do(sv, "GET", path, "", mod); w.Code != 403 {
			t.Error(name, w.Code)
		}
		if w := do(sv, "POST", "/api/execute", `{"ids":["dir:x"]}`, mod); w.Code != 403 {
			t.Error(name, "execute", w.Code)
		}
		if w := do(sv, "GET", "/api/report", "", mod); w.Code != 403 {
			t.Error(name, "report", w.Code)
		}
	}
	if w := do(sv, "GET", "/api/report", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"html":"\u003c!doctype html\u003e`) {
		t.Error("report", w.Code, w.Body.String()[:min(200, w.Body.Len())])
	}
	if w := do(sv, "GET", "/", "", func(r *http.Request) { r.Host = "evil.example" }); w.Code != 403 {
		t.Error("static with foreign host", w.Code)
	}
	if w := do(sv, "GET", path, "", func(r *http.Request) { r.Header.Set("Origin", "http://"+sv.host) }); w.Code != 200 {
		t.Error("own origin", w.Code)
	}
}

func TestNewRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.168.1.1:80"} {
		if _, err := New(context.Background(), Config{Addr: addr}); err == nil {
			t.Error("accepted", addr)
		}
	}
}

func TestTreeOrderAndAggregation(t *testing.T) {
	sv, data := testServer(t)
	l, err := sv.s.tree(data)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range l.Children {
		names = append(names, r.Name)
	}
	want := "big.bin,large,small,2 tệp khác"
	if got := strings.Join(names, ","); got != want {
		t.Fatalf("children %q, want %q", got, want)
	}
	if other := l.Children[3]; other.Type != "other" || other.ID != "" || other.Files != 2 {
		t.Fatalf("aggregate row must not be tickable: %+v", other)
	}
}

func TestExecuteRefusesAndDeletes(t *testing.T) {
	sv, data := testServer(t)
	body := func(confirmWord string, ids ...string) string {
		b, err := json.Marshal(execRequest{IDs: ids, Confirm: confirmWord})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	large := "dir:" + filepath.Join(data, "large")
	outside := "dir:" + filepath.Dir(data) // real folder, but not in the tree
	reports := filepath.Join(filepath.Dir(data), "reports")
	sv.s.items = []detect.Item{{ID: "dir:" + reports, Paths: []string{reports}, Action: detect.Action{Kind: detect.ActDelete}}}
	for name, c := range map[string]struct {
		body string
		code int
	}{
		"not in tree":        {body("XOA", large, outside), 403},
		"unknown id":         {body("XOA", "cache:nope"), 403},
		"protected":          {body("XOA", large, "dir:"+reports), 403},
		"dot dot":            {body("XOA", large+string(filepath.Separator)+".."+string(filepath.Separator)+".."), 403},
		"small file":         {body("XOA", "file:"+filepath.Join(data, "root1")), 403},
		"missing XOA":        {body("", large), 400},
		"nothing is deleted": {body("XOA"), 400},
	} {
		if w := do(sv, "POST", "/api/execute", c.body, nil); w.Code != c.code {
			t.Error(name, w.Code, w.Body)
		}
	}
	if _, err := os.Stat(filepath.Join(data, "large", "c")); err != nil {
		t.Fatal("a refused request deleted something", err)
	}
	// The folder covers the one inside it.
	p, err := sv.s.preview([]string{large, large + string(filepath.Separator) + "deep"})
	if err != nil || len(p.Items) != 1 {
		t.Fatal(p, err)
	}
	if w := do(sv, "POST", "/api/execute", body("XOA", large), nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	sv.s.wait()
	if _, err := os.Stat(filepath.Join(data, "large")); !os.IsNotExist(err) {
		t.Fatal("not deleted", err)
	}
	l, err := sv.s.tree(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range l.Children {
		if r.Name == "large" {
			t.Fatal("deleted folder still in the tree")
		}
	}
	if last := sv.s.execLog[len(sv.s.execLog)-1]; last.Type != "done" || last.Errors != 0 || last.Count != 0 {
		t.Fatalf("%+v", last)
	}
}

func TestElevate(t *testing.T) {
	sv, _ := testServer(t)
	if w := do(sv, "POST", "/api/elevate", "", nil); w.Code != 409 {
		t.Fatal("elevate without a way to do it", w.Code, w.Body)
	}
	sv.cfg.Elevate = func(context.Context) (string, error) { return "", sys.ErrElevationDeclined }
	if w := do(sv, "POST", "/api/elevate", "", nil); w.Code != 409 || !strings.Contains(w.Body.String(), sys.ErrElevationDeclined.Error()) {
		t.Fatal("declined", w.Code, w.Body)
	}
	sv.cfg.Elevate = func(context.Context) (string, error) { return "http://127.0.0.1:1/#t=x", nil }
	if w := do(sv, "POST", "/api/elevate", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "127.0.0.1:1") {
		t.Fatal("elevated", w.Code, w.Body)
	}
}
