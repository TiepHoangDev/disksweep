// Package clean executes the ticked items.
package clean

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"disksweep/internal/protect"
	"disksweep/internal/sys"
)

// Deleter removes trees without ever following a link and keeps going after failures.
type Deleter struct {
	Protect *protect.Protector
	OnFail  func(path string, err error)
}

var errProtected = errors.New("được bảo vệ, không xoá")

// Delete removes path. It returns the number of failed paths.
func (d *Deleter) Delete(ctx context.Context, path string) int {
	// Full check (links in parents, short names) on the target itself.
	if v := d.Protect.Check(path); v.Protected() {
		d.OnFail(path, errors.Join(errProtected, errors.New(v.Reason)))
		return 1
	}
	return d.remove(ctx, filepath.Clean(path))
}

func (d *Deleter) remove(ctx context.Context, path string) int {
	fail := func(err error) int {
		d.OnFail(path, err)
		return 1
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0
	}
	if err != nil {
		return fail(err)
	}
	// Static rules only: the walk below never crosses a link.
	if v := d.Protect.CheckEntry(path); v.Protected() {
		return fail(errors.Join(errProtected, errors.New(v.Reason)))
	}
	failed := 0
	if fi.IsDir() && !sys.IsLink(fi.Mode()) {
		entries, err := os.ReadDir(path)
		if errors.Is(err, fs.ErrPermission) && runtime.GOOS != "windows" {
			if cerr := os.Chmod(path, fi.Mode().Perm()|0o700); cerr == nil {
				entries, err = os.ReadDir(path)
			}
		}
		if err != nil {
			failed += fail(err)
		}
		for _, e := range entries {
			failed += d.remove(ctx, filepath.Join(path, e.Name()))
		}
	}
	if err := removeOne(path, fi); err != nil && !errors.Is(err, fs.ErrNotExist) {
		// "not empty" after a reported child failure is noise.
		if failed == 0 {
			return fail(err)
		}
	}
	return failed
}

// removeOne removes a file, empty folder or link, clearing read-only when needed.
func removeOne(path string, fi fs.FileInfo) error {
	err := os.Remove(path)
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		return err
	}
	var cerr error
	switch {
	case runtime.GOOS == "windows" && !sys.IsLink(fi.Mode()):
		cerr = os.Chmod(path, 0o666) // clears the read-only attribute
	case runtime.GOOS != "windows":
		parent := filepath.Dir(path)
		var pi fs.FileInfo
		if pi, cerr = os.Lstat(parent); cerr == nil {
			cerr = os.Chmod(parent, pi.Mode().Perm()|0o200)
		}
	default:
		return err
	}
	if cerr != nil {
		return errors.Join(err, cerr)
	}
	return os.Remove(path)
}
