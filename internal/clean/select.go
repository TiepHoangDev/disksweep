package clean

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"disksweep/internal/detect"
	"disksweep/internal/scan"
	"disksweep/internal/sys"
)

// A comma separates IDs only when an ID prefix follows, so paths may contain commas.
var idStart = regexp.MustCompile(`,\s*(dir:|docker-|wsl-compact@|recyclebin:|temp:|cache:|trash:|journal:|apt:)`)

// SplitIDs splits the --select value.
func SplitIDs(v string) []string {
	v = idStart.ReplaceAllString(v, "\x00$1")
	var out []string
	for _, s := range strings.Split(v, "\x00") {
		if s = strings.Trim(strings.TrimSpace(s), ","); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// OnlyFolders reports that no detector or scan is needed to resolve ids.
func OnlyFolders(ids []string) bool {
	for _, id := range ids {
		if !strings.HasPrefix(id, "dir:") {
			return false
		}
	}
	return true
}

// Resolve turns IDs into items. Any unknown or protected ID refuses the whole selection.
func Resolve(env *detect.Env, ids []string, candidates []detect.Item) ([]detect.Item, error) {
	byID := map[string]detect.Item{}
	for _, it := range candidates {
		byID[it.ID] = it
	}
	var out []detect.Item
	var errs []error
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		it, ok := byID[id]
		if path, isDir := strings.CutPrefix(id, "dir:"); isDir {
			if v := env.Protect.Check(path); v.Protected() {
				errs = append(errs, fmt.Errorf("%s: được bảo vệ, không xoá (%s)", id, v.Reason))
				continue
			}
			if !ok {
				fi, err := os.Lstat(path)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", id, err))
					continue
				}
				if !fi.IsDir() || sys.IsLink(fi.Mode()) {
					errs = append(errs, fmt.Errorf("%s: không phải thư mục thật", id))
					continue
				}
				clean := filepath.Clean(path)
				w := &scan.Walker{OnPanic: env.Report.Panic}
				node, err := w.Scan(context.Background(), clean)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", id, err))
					continue
				}
				// A fresh root has no parent to tell a pattern by: labelled as plain data.
				it = detect.FolderItem(node, env.Protect, nil, time.Now())
				it.ID = id
				ok = true
			}
		}
		if !ok {
			errs = append(errs, fmt.Errorf("%s: không có mục nào mang ID này", id))
			continue
		}
		if it.Protected != "" {
			errs = append(errs, fmt.Errorf("%s: được bảo vệ, không xoá (%s)", id, it.Protected))
			continue
		}
		out = append(out, it)
	}
	return out, errors.Join(errs...)
}
