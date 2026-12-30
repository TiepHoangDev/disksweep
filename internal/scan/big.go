package scan

import "sort"

// DominantShare: when one child holds at least this share of a folder, the
// folder is not listed and we look inside it instead.
const DominantShare = 0.6

// BigFolders picks up to top non-overlapping folders of at least minSize.
// descend reports folders that can never be listed themselves (home, drive
// containers, ...), so their children are considered instead.
func BigFolders(roots []*Node, minSize int64, top int, descend func(path string) bool) []*Node {
	var out []*Node
	var visit func(n *Node)
	visit = func(n *Node) {
		if n.Size < minSize || n.Flags&Virtual != 0 {
			return
		}
		open := descend != nil && descend(n.Path())
		for _, c := range n.Children {
			if float64(c.Size) >= DominantShare*float64(n.Size) {
				open = true
				break
			}
		}
		if !open {
			out = append(out, n)
			return
		}
		for _, c := range n.Children {
			visit(c)
		}
	}
	for _, r := range roots {
		for _, c := range r.Children {
			visit(c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Size > out[j].Size })
	if top > 0 && len(out) > top {
		out = out[:top]
	}
	return out
}
