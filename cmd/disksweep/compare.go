package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"disksweep/internal/detect"
	"disksweep/internal/mft"
	"disksweep/internal/scan"
	"disksweep/internal/sys"
)

type folder struct {
	path          string
	walker, table int64 // table counts every name of a hard linked file
}

// sizes maps every folder of a tree, by lower-cased path, to its size.
func sizes(path string, n *scan.Node, out map[string]int64) {
	out[strings.ToLower(path)] = n.Size
	for _, c := range n.Children {
		sizes(filepath.Join(path, c.Name), c, out)
	}
}

func countDirs(n *scan.Node) int64 {
	total := int64(len(n.Children))
	for _, c := range n.Children {
		total += countDirs(c)
	}
	return total
}

func percentDiff(walker, table int64) string {
	if walker == 0 {
		if table == 0 {
			return "0.0%"
		}
		return "mới"
	}
	return fmt.Sprintf("%+.1f%%", float64(table-walker)*100/float64(walker))
}

// pairs walks both trees together. own is the difference of a folder minus that
// of its subfolders: where a difference really comes from.
func pairs(path string, w, t *scan.Node, all, own *[]folder) {
	children := map[string]*scan.Node{}
	if t != nil {
		for _, c := range t.Children {
			children[strings.ToLower(c.Name)] = c
		}
	}
	var wsize, tsize int64
	if w != nil {
		wsize = w.Size
	}
	if t != nil {
		tsize = t.Size
	}
	mine := folder{path, wsize, tsize}
	visit := func(name string, wc, tc *scan.Node) {
		child := folder{path: filepath.Join(path, name)}
		if wc != nil {
			child.walker = wc.Size
		}
		if tc != nil {
			child.table = tc.Size
		}
		*all = append(*all, child)
		mine.walker -= child.walker
		mine.table -= child.table
		pairs(child.path, wc, tc, all, own)
	}
	if w != nil {
		for _, c := range w.Children {
			key := strings.ToLower(c.Name)
			visit(c.Name, c, children[key])
			delete(children, key)
		}
	}
	for _, c := range children {
		visit(c.Name, nil, c)
	}
	if mine.walker != mine.table {
		*own = append(*own, mine)
	}
}

// compareScanners scans each root both ways and writes the comparison to the report.
func compareScanners(ctx context.Context, env *detect.Env, roots string, out io.Writer) error {
	var errs []error
	for _, root := range strings.Split(roots, ",") {
		if len(root) == 2 && root[1] == ':' {
			root += `\` // "D:" alone means the current folder of D:
		}
		root, err := filepath.Abs(root)
		if err != nil {
			return err
		}
		var b strings.Builder
		p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

		start := time.Now()
		res, err := mft.ScanVolume(ctx, root, mft.Options{OnPanic: env.Report.Panic})
		mftTime := time.Since(start)
		if err != nil {
			err = fmt.Errorf("MFT %s: %w", root, err)
			env.Report.Error("so sánh", "error", err)
			fmt.Fprintln(out, err)
			errs = append(errs, err)
			continue
		}
		linked, err := mft.ScanVolume(ctx, root, mft.Options{OnPanic: env.Report.Panic, EveryName: true})
		if err != nil {
			return fmt.Errorf("MFT %s (mọi tên): %w", root, err)
		}
		stats := &scan.Stats{}
		start = time.Now()
		tree, err := (&scan.Walker{Stats: stats, OnPanic: env.Report.Panic}).Scan(ctx, root)
		walkTime := time.Since(start)
		if err != nil {
			return fmt.Errorf("duyệt %s: %w", root, err)
		}
		p("thời gian: mft %s (đọc %s), walker %s", mftTime.Round(time.Millisecond), res.Read.Round(time.Millisecond),
			walkTime.Round(time.Millisecond))
		p("\"mft\" là số chương trình hiển thị (tệp hardlink tính một lần); \"mft mọi tên\" tính mỗi tên như walker.")
		total := func(title string, w, t, l int64) {
			p("%-9s walker %-14d mft %-14d %-8s mft mọi tên %-14d %s", title, w, t, percentDiff(w, t), l, percentDiff(w, l))
		}
		total("byte", tree.Size, res.Tree.Size, linked.Tree.Size)
		total("tệp", tree.Files, res.Tree.Files, linked.Tree.Files)
		total("thư mục", countDirs(tree), countDirs(res.Tree), countDirs(linked.Tree))
		p("mft: %d bản ghi, hỏng %d, link bỏ qua %d, mồ côi %d (%s), metafile %s, tên hardlink thêm %d (%s)", res.Records,
			res.Corrupt, res.Links, res.Orphans, sys.HumanSize(res.OrphanBytes), sys.HumanSize(res.MetaBytes), res.HardlinkFiles,
			sys.HumanSize(res.HardlinkBytes))
		p("walker: link bỏ qua %d, bị từ chối quyền %d, lỗi đọc khác %d", stats.SkippedLinks.Load(), stats.PermDenied, stats.OtherErrors)
		for _, s := range append(append([]string(nil), stats.PermSamples...), stats.OtherSamples...) {
			p("  không đọc được: %s", s)
		}

		var all, own []folder
		pairs(root, tree, linked.Tree, &all, &own)
		once := map[string]int64{}
		sizes(root, res.Tree, once)
		sort.Slice(all, func(i, j int) bool { return all[i].walker > all[j].walker })
		p("\n30 thư mục lớn nhất\n%-11s %-11s %-9s %-13s %-9s thư mục", "walker", "mft", "chênh", "mft mọi tên", "chênh")
		for _, f := range all[:min(30, len(all))] {
			one := once[strings.ToLower(f.path)]
			p("%-11s %-11s %-9s %-13s %-9s %s", sys.HumanSize(f.walker), sys.HumanSize(one), percentDiff(f.walker, one),
				sys.HumanSize(f.table), percentDiff(f.walker, f.table), f.path)
		}
		abs := func(f folder) int64 { return max(f.walker-f.table, f.table-f.walker) }
		sort.Slice(own, func(i, j int) bool { return abs(own[i]) > abs(own[j]) })
		p("\n25 nơi walker và mft mọi tên chênh nhiều nhất (chỉ tính tệp nằm ngay trong thư mục)\n%-11s %-13s thư mục",
			"walker", "mft mọi tên")
		for _, f := range own[:min(25, len(own))] {
			p("%-11s %-13s %s", sys.HumanSize(f.walker), sys.HumanSize(f.table), f.path)
		}

		env.Report.Block("So sánh hai cách quét: "+root, b.String())
		fmt.Fprintf(out, "== %s ==\n%s\n", root, b.String())
	}
	return errors.Join(errs...)
}
