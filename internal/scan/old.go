package scan

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"disksweep/internal/sys"
)

// Entry is a file or folder old enough to be removed from a temp folder.
type Entry struct {
	Path string
	Size int64
}

// Old lists what a temp cleaner may remove below root. Links are never followed.
//
// wholeEntries=false (Windows %TEMP%): old files, plus old folders in dirs
// (deepest first) to be removed if they end up empty.
// wholeEntries=true (Linux /tmp): direct children owned by the user in which
// nothing changed since cutoff.
func Old(ctx context.Context, root string, cutoff time.Time, wholeEntries bool, stats *Stats) (files []Entry, dirs []string, err error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil, err
	}
	// visit returns the size and newest change below path.
	var visit func(path string, e os.DirEntry, collect bool) (int64, time.Time)
	visit = func(path string, e os.DirEntry, collect bool) (int64, time.Time) {
		var newest time.Time
		if ctx.Err() != nil {
			return 0, time.Now()
		}
		fi, err := e.Info() // does not follow links
		if err != nil {
			stats.add(path, err)
			return 0, time.Now() // unknown age: treat as new
		}
		if sys.IsLink(fi.Mode()) || !fi.IsDir() {
			size := int64(0)
			if fi.Mode().IsRegular() {
				size = sys.AllocatedSize(path, fi)
			}
			if collect && fi.Mode().IsRegular() && fi.ModTime().Before(cutoff) {
				files = append(files, Entry{path, size})
			}
			return size, fi.ModTime()
		}
		newest = fi.ModTime()
		children, err := os.ReadDir(path)
		if err != nil {
			stats.add(path, err)
			newest = time.Now()
		}
		var size int64
		for _, c := range children {
			s, t := visit(filepath.Join(path, c.Name()), c, collect)
			size += s
			if t.After(newest) {
				newest = t
			}
		}
		if collect && fi.ModTime().Before(cutoff) {
			dirs = append(dirs, path) // post-order: deepest first
		}
		return size, newest
	}
	for _, e := range entries {
		path := filepath.Join(root, e.Name())
		if !wholeEntries {
			visit(path, e, true)
			continue
		}
		fi, err := e.Info()
		if err != nil {
			stats.add(path, err)
			continue
		}
		// Sockets and pipes belong to running programs.
		if !sys.OwnedByMe(fi) || fi.Mode()&(os.ModeSocket|os.ModeNamedPipe|os.ModeDevice) != 0 {
			continue
		}
		if size, newest := visit(path, e, false); newest.Before(cutoff) {
			files = append(files, Entry{path, size})
		}
	}
	return files, dirs, ctx.Err()
}
