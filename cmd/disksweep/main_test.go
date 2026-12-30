package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFlagsAroundPaths(t *testing.T) {
	o, err := parse([]string{"--list", "somewhere", "--top", "10", "--min-size=2GB", "--select", "cache:npm,dir:/x"}, io.Discard)
	if err != nil || !o.list || o.top != 10 || o.minSize != 2<<30 || len(o.paths) != 1 || len(o.ids) != 2 {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestSelectRefusesProtectedAndDeletesTemp(t *testing.T) {
	dir := t.TempDir()
	reports := filepath.Join(dir, "reports")
	target := filepath.Join(dir, "x")
	if err := os.MkdirAll(filepath.Join(target, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	code := run([]string{"--report-dir", reports, "--yes", "--select", "dir:" + target + ",dir:" + home}, &out, &errOut)
	if code != 2 {
		t.Fatal("protected ID must refuse", code, errOut.String())
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("nothing may be deleted when one ID is protected")
	}
	if code := run([]string{"--report-dir", reports, "--select", "dir:" + target}, &out, &errOut); code != 2 {
		t.Fatal("must require --yes", code)
	}
	if code := run([]string{"--report-dir", reports, "--yes", "--select", "dir:" + target}, &out, &errOut); code != 0 {
		t.Fatal(code, out.String(), errOut.String())
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("not deleted", err)
	}
}
