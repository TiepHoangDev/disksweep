package mft

import (
	"errors"
	"strings"
	"time"

	"disksweep/internal/scan"
)

// fileTime converts a Windows FILETIME (100 ns since 1601).
func fileTime(v int64) time.Time {
	const epoch = 116444736000000000
	if v <= 0 {
		return time.Time{}
	}
	return time.Unix((v-epoch)/1e7, (v-epoch)%1e7*100)
}

// note records what a folder directly contains, like the walker does.
func note(d *scan.Node, entry string, isDir bool, mtime int64) {
	if entry != "node_modules" {
		if t := fileTime(mtime); t.After(d.Newest) {
			d.Newest = t
		}
	}
	d.Flags |= scan.EntryFlags(entry, isDir)
}

// build links the records into the tree the walker would have made, except that
// a hard linked file is counted once, under its first usable name, unless
// everyName is set.
func (p *parser) build(rootName string, everyName bool) (*Result, error) {
	rs := p.records
	if len(rs) <= rootIndex || !rs[rootIndex].inUse || !rs[rootIndex].dir {
		return nil, errors.New("không đọc được thư mục gốc trong MFT")
	}
	res := &Result{}
	nodes := make([]*scan.Node, len(rs))
	root := &scan.Node{Name: rootName, Newest: fileTime(rs[rootIndex].mtime)}
	nodes[rootIndex] = root
	for i := firstUserRecord; i < len(rs); i++ {
		if r := &rs[i]; r.inUse && r.dir && !r.skip() && r.name.name != "" {
			// The clone lets the chunk's name buffer be freed.
			nodes[i] = &scan.Node{Name: strings.Clone(r.name.name), Newest: fileTime(r.mtime)}
		}
	}
	// metafile reports a name under $Extend or another metafile folder.
	metafile := func(n name) bool { return n.parent.index < firstUserRecord && n.parent.index != rootIndex }
	// parent returns the live folder a name hangs under, or nil.
	parent := func(n name) *scan.Node {
		i := n.parent.index
		if int64(i) >= int64(len(rs)) || nodes[i] == nil || (n.parent.seq != 0 && n.parent.seq != rs[i].seq) {
			return nil
		}
		return nodes[i]
	}
	bucket := &scan.Node{Name: Orphans, Parent: root, Flags: scan.Virtual}
	meta := &scan.Node{} // folders under $Extend and the like, kept out of the tree
	for i := range rs {
		r := &rs[i]
		switch {
		case !r.inUse || i == rootIndex:
			continue
		case i < firstUserRecord:
			res.MetaBytes += r.length()
			continue
		case r.name.name == "":
			continue
		case r.skip():
			res.Links++
			continue
		case metafile(r.name):
			if r.dir {
				meta.Children = append(meta.Children, nodes[i])
			} else {
				res.MetaBytes += r.length()
			}
			continue
		}
		if r.dir {
			n, up := nodes[i], parent(r.name)
			if up == nil {
				res.Orphans++
				continue
			}
			n.Parent = up
			up.Children = append(up.Children, n)
			note(up, n.Name, true, r.mtime)
			continue
		}
		size := r.length()
		names := 0
		for k := -1; k < len(r.links); k++ {
			n := r.name
			if k >= 0 {
				n = r.links[k]
			}
			d := parent(n)
			if d == nil {
				continue
			}
			note(d, n.name, false, r.mtime)
			if names++; names > 1 && !everyName {
				continue
			}
			d.Size += size
			d.Files++
			if size >= scan.BigFile {
				d.Big = append(d.Big, scan.File{Name: strings.Clone(n.name), Size: size, ModTime: fileTime(r.mtime)})
			}
		}
		if names == 0 {
			res.Orphans++
			res.OrphanBytes += size
			bucket.Size += size
			bucket.Files++
			continue
		}
		res.HardlinkFiles += names - 1
		res.HardlinkBytes += int64(names-1) * size
	}
	// Folders under a lost folder are not reachable from the root.
	reached := map[*scan.Node]bool{}
	var walk func(*scan.Node)
	walk = func(n *scan.Node) {
		reached[n] = true
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
	walk(meta)
	var inMeta func(*scan.Node)
	inMeta = func(n *scan.Node) {
		res.MetaBytes += n.Size
		for _, c := range n.Children {
			inMeta(c)
		}
	}
	inMeta(meta)
	for _, n := range nodes {
		if n != nil && !reached[n] {
			res.OrphanBytes += n.Size
			bucket.Size += n.Size
			bucket.Files += n.Files
		}
	}
	if bucket.Files > 0 {
		root.Children = append(root.Children, bucket)
	}
	scan.Aggregate(root)
	res.Tree = root
	return res, nil
}

// subtree cuts the folder root out of the volume tree.
func subtree(volume *scan.Node, root string) (*scan.Node, error) {
	n := scan.Find(volume, root)
	if n == nil {
		return nil, errors.New("không thấy " + root + " trong MFT (nằm sau link/junction?)")
	}
	n.Name, n.Parent = root, nil
	return n, nil
}
