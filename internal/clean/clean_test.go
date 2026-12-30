package clean

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"disksweep/internal/detect"
	"disksweep/internal/protect"
	"disksweep/internal/report"
	"disksweep/internal/sys"
)

func write(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func deleter(failed *[]string) *Deleter {
	return &Deleter{Protect: &protect.Protector{OS: runtime.GOOS}, OnFail: func(p string, err error) {
		*failed = append(*failed, p+": "+err.Error())
	}}
}

func TestDeleteDoesNotFollowLink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside", "keep.txt")
	write(t, outside)
	target := filepath.Join(dir, "target")
	write(t, filepath.Join(target, "a", "f.txt"))
	if err := makeLink(filepath.Dir(outside), filepath.Join(target, "a", "link")); err != nil {
		t.Skip("không tạo được link:", err)
	}
	var failed []string
	if n := deleter(&failed).Delete(context.Background(), target); n != 0 {
		t.Fatal(n, failed)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Error("target still there", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Error("file behind the link was deleted:", err)
	}
}

func TestDeleteContinuesPastFailuresAndKeepsVHDX(t *testing.T) {
	target := filepath.Join(t.TempDir(), "target")
	locked := filepath.Join(target, "b", "locked.bin")
	write(t, locked)
	write(t, filepath.Join(target, "a.txt"))
	write(t, filepath.Join(target, "c", "d.txt"))
	vhd := filepath.Join(target, "disk.vhdx")
	write(t, vhd)
	ro := filepath.Join(target, "readonly.txt")
	write(t, ro)
	if err := os.Chmod(ro, 0o444); err != nil {
		t.Fatal(err)
	}
	release := lock(t, locked)
	defer release()

	var failed []string
	n := deleter(&failed).Delete(context.Background(), target)
	if n != 2 {
		t.Fatalf("want 2 failures (locked, vhdx), got %d: %v", n, failed)
	}
	for _, p := range []string{filepath.Join(target, "a.txt"), filepath.Join(target, "c"), ro} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Error("should be deleted:", p, err)
		}
	}
	for _, p := range []string{locked, vhd} {
		if _, err := os.Lstat(p); err != nil {
			t.Error("should remain:", p, err)
		}
	}
}

func testEnv(t *testing.T) *detect.Env {
	t.Helper()
	rep, err := report.New(t.TempDir(), report.Meta{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rep.Close(); err != nil {
			t.Error(err)
		}
	})
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	return &detect.Env{OS: runtime.GOOS, Report: rep, Home: home, Runner: rep.Runner(&fakeRunner{}),
		Protect: &protect.Protector{OS: runtime.GOOS, Home: home}, Getenv: os.Getenv}
}

func TestResolveRefusesProtected(t *testing.T) {
	env := testEnv(t)
	ok := filepath.Join(t.TempDir(), "x")
	write(t, filepath.Join(ok, "f"))
	items, err := Resolve(env, []string{"dir:" + ok}, nil)
	if err != nil || len(items) != 1 || items[0].Safety != detect.DataLoss {
		t.Fatal(items, err)
	}
	protected := "dir:" + env.Home
	for _, ids := range [][]string{{protected}, {"dir:" + ok, protected}, {"nope"}} {
		if items, err := Resolve(env, ids, nil); err == nil {
			t.Error("must refuse", ids, items)
		}
	}
	// A candidate already marked protected stays refused.
	cand := []detect.Item{{ID: "cache:x", Protected: "lý do"}}
	if _, err := Resolve(env, []string{"cache:x"}, cand); err == nil || !strings.Contains(err.Error(), "lý do") {
		t.Error(err)
	}
}

func TestSplitIDs(t *testing.T) {
	got := SplitIDs(`dir:D:\a,b,docker-images@host, cache:npm`)
	want := []string{`dir:D:\a,b`, "docker-images@host", "cache:npm"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

type fakeRunner struct {
	calls []string
	fail  string // commands containing this fail
}

func (f *fakeRunner) LookPath(n string) (string, error) { return n, nil }

func (f *fakeRunner) Run(_ context.Context, c sys.Cmd) sys.Result {
	f.calls = append(f.calls, c.String())
	r := sys.Result{Cmd: c.String()}
	if f.fail != "" && strings.Contains(c.String(), f.fail) {
		r.ExitCode, r.Err, r.Stderr = 1, os.ErrInvalid, "boom from daemon"
	}
	return r
}

func TestExecutorOrderDryRunAndVolumes(t *testing.T) {
	env := testEnv(t)
	fake := &fakeRunner{}
	env.Runner = env.Report.Runner(fake)
	docker := func(id string, order int, argv ...string) detect.Item {
		return detect.Item{ID: id, Title: id, Order: order, Action: detect.Action{Kind: detect.ActDocker, Argv: argv}}
	}
	items := []detect.Item{
		docker("cache", detect.OrderBuildCache, "builder", "prune", "-af"),
		docker("vol", detect.OrderVolumes, "volume", "prune", "-af"),
	}
	x := &Executor{Env: env, DryRun: true}
	s := x.Run(context.Background(), items)
	if len(fake.calls) != 1 || !strings.Contains(fake.calls[0], "volume ls") || s.Errors != 0 {
		t.Fatal("dry-run must only list volumes:", fake.calls, s.Errors)
	}

	fake.calls, fake.fail = nil, "volume ls"
	x.DryRun = false
	s = x.Run(context.Background(), items)
	if s.Errors != 1 || !strings.Contains(s.Steps[0].Err.Error(), "boom from daemon") {
		t.Fatal(s.Steps)
	}
	if strings.Contains(strings.Join(fake.calls, "\n"), "volume prune") {
		t.Error("volumes must not be pruned when they cannot be listed")
	}
	if !strings.Contains(strings.Join(fake.calls, "\n"), "builder prune") {
		t.Error("a failed step must not stop the others")
	}
}

func TestCompactAlwaysRestartsAfterShutdown(t *testing.T) {
	env := testEnv(t)
	fake := &fakeRunner{fail: "--shutdown"}
	env.Runner = env.Report.Runner(&dfRunner{fake})
	vhd := filepath.Join(t.TempDir(), "ext4.vhdx")
	write(t, vhd)
	s := (&Executor{Env: env}).Run(context.Background(), []detect.Item{{ID: "wsl-compact@D", Title: "c",
		Action: detect.Action{Kind: detect.ActCompact, Distro: "D", VHD: vhd}}})
	all := strings.Join(fake.calls, "\n")
	if s.Errors != 1 || !strings.Contains(all, "wsl -d D --exec true") || strings.Contains(all, "powershell") {
		t.Fatal(s.Errors, all)
	}
}

func TestCompactTrimsViaSbinAndMountsReadOnly(t *testing.T) {
	env := testEnv(t)
	fake := &fakeRunner{}
	env.Runner = env.Report.Runner(&dfRunner{fake})
	vhd := filepath.Join(t.TempDir(), "ext4.vhdx")
	write(t, vhd)
	// Fake runner only: nothing is trimmed, shut down or compacted for real.
	s := (&Executor{Env: env, DryRun: false}).Run(context.Background(), []detect.Item{{ID: "wsl-compact@D", Title: "c",
		Action: detect.Action{Kind: detect.ActCompact, Distro: "D", VHD: vhd}}})
	all := strings.Join(fake.calls, "\n")
	if s.Errors != 0 || !strings.Contains(all, "--exec sh -c") || !strings.Contains(all, "/sbin") || !strings.Contains(all, "powershell") {
		t.Fatal(s.Errors, all)
	}
	script := optimizeScript(`C:\d\ext4.vhdx`, `C:\t\o.log`)
	mount := strings.Index(script, "Mount-VHD -Path 'C:\\d\\ext4.vhdx' -ReadOnly")
	opt := strings.Index(script, "Optimize-VHD -Path 'C:\\d\\ext4.vhdx' -Mode Full")
	dis := strings.Index(script, "Dismount-VHD")
	if mount < 0 || opt < mount || dis < opt {
		t.Fatal("Optimize-VHD must run between a read-only mount and the dismount:", script)
	}
}

type dfRunner struct{ *fakeRunner }

func (d *dfRunner) Run(ctx context.Context, c sys.Cmd) sys.Result {
	r := d.fakeRunner.Run(ctx, c)
	if strings.Contains(c.String(), "df -B1") {
		r.Stdout = "Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/sdd 100 40 60 40% /\n"
	}
	return r
}
