package detect

import (
	"runtime"
	"sort"
	"strings"
	"time"

	"disksweep/internal/protect"
	"disksweep/internal/scan"
)

// PatternMinSize is the smallest pattern folder listed.
const PatternMinSize = 200 << 20

const staleAfter = 30 * 24 * time.Hour

// appFolders hold installed programs; their node_modules/venvs are not leftovers.
var appFolders = map[string]bool{"appdata": true, ".vscode": true, ".vscode-server": true, ".cursor": true, ".nvm": true}

func fold(p string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(strings.TrimRight(p, `\/`))
	}
	return strings.TrimRight(p, "/")
}

// Within reports whether path is one of dirs or inside one.
func Within(path string, dirs []string) bool {
	p := fold(path)
	for _, d := range dirs {
		f := fold(d)
		if p == f || strings.HasPrefix(p, f+"/") || strings.HasPrefix(p, f+`\`) {
			return true
		}
	}
	return false
}

// holds reports whether one of paths is dir or inside it.
func holds(dir string, paths []string) bool {
	for _, p := range paths {
		if Within(p, []string{dir}) {
			return true
		}
	}
	return false
}

// pattern is a rebuildable folder kind found by its name and surroundings.
type pattern struct {
	label, note string
	// active: the project around it changed within staleAfter, so it is
	// probably still used; listed only in the tree, never proposed.
	active bool
	// cache: a download cache; a .git inside is a fetched checkout, not source.
	cache bool
}

// projectNote describes the project around a node_modules/venv by its last change.
func projectNote(parent *scan.Node, now time.Time, rebuild string) (note string, active bool) {
	if now.Sub(parent.Newest) > staleAfter {
		return "dự án không đổi hơn 30 ngày; " + rebuild, false
	}
	return "dự án mới đổi trong 30 ngày qua, có thể đang dùng; " + rebuild, true
}

func patternOf(n *scan.Node, now time.Time) pattern {
	name := strings.ToLower(n.Name)
	parent := n.Parent
	// pyvenv.cfg proves a venv; names like .venv-ft are common too. The project's
	// last change includes the venv itself: a recent pip install also means in use.
	if (strings.HasPrefix(name, ".venv") || strings.HasPrefix(name, "venv")) && n.Flags&scan.HasPyvenv != 0 {
		note, active := projectNote(parent, now, "tạo lại môi trường khi cần")
		return pattern{label: "Python venv", note: note, active: active}
	}
	switch name {
	case "node_modules":
		if parent.Flags&scan.HasPackageJSON != 0 {
			note, active := projectNote(parent, now, "cài lại bằng npm/pnpm")
			return pattern{label: "node_modules", note: note, active: active}
		}
	case "hf-cache", "huggingface", "uv-cache", "pip-cache":
		return pattern{label: "cache " + name, note: "tải lại được", cache: true}
	case "hf":
		if n.Flags&scan.HasHub != 0 {
			return pattern{label: "cache HuggingFace", note: "tải lại được", cache: true}
		}
	case "target":
		if parent.Flags&scan.HasCargo != 0 {
			return pattern{label: "Rust target", note: "build lại được"}
		}
	case ".next":
		return pattern{label: "Next.js .next", note: "build lại được"}
	case "bin", "obj":
		if parent.Flags&scan.HasCsproj != 0 {
			return pattern{label: ".NET " + name, note: "build lại được"}
		}
	}
	return pattern{}
}

// matched folders are never searched further for other patterns.
func isPatternName(n *scan.Node) bool { return strings.ToLower(n.Name) == "node_modules" }

// Patterns finds rebuildable folders in the trees, skipping claimed paths.
func Patterns(roots []*scan.Node, claimed []string, p *protect.Protector, now time.Time) []Item {
	var out []Item
	var visit func(n *scan.Node, path string)
	visit = func(n *scan.Node, path string) {
		if n.Size < PatternMinSize {
			return
		}
		if n.Parent != nil {
			if appFolders[strings.ToLower(n.Name)] || Within(path, claimed) {
				return
			}
			v := p.Check(path)
			if v.Kind == protect.Subtree {
				return
			}
			// A folder that holds another candidate is not listed again as a whole:
			// that candidate may keep files (HuggingFace token) this one would delete.
			pt := patternOf(n, now)
			if pt.label != "" && !pt.active && !v.Protected() && !holds(path, claimed) {
				it := FolderItem(n, p, claimed, now)
				it.Section, it.Safety, it.Title, it.Note = Smart, Redownload, pt.label+": "+path, pt.note
				flagNotes(&it, n, pt.cache)
				out = append(out, it)
				return
			}
			if pt.active || isPatternName(n) {
				return // only the top-most node_modules counts; an active one is kept whole
			}
		}
		for _, c := range n.Children {
			visit(c, join(path, c.Name))
		}
	}
	for _, r := range roots {
		visit(r, r.Name)
	}
	return out
}

func join(dir, name string) string {
	sep := "/"
	if runtime.GOOS == "windows" {
		sep = `\`
	}
	return strings.TrimRight(dir, `/\`) + sep + name
}

// flagNotes marks what deleting n would also lose. In a cache (cache) a .git is
// a downloaded checkout (uv keeps git dependencies so), fetched again on demand.
func flagNotes(it *Item, n *scan.Node, cache bool) {
	add := func(s string) { it.Note = strings.TrimPrefix(it.Note+"; "+s, "; ") }
	if n.Flags&scan.HasGit != 0 && !cache {
		it.Safety = DataLoss
		add("chứa .git (mã nguồn)")
	}
	if n.Flags&scan.HasVHDX != 0 {
		add("có tệp .vhdx (được giữ lại)")
	}
}

const virtualReason = "mục tổng hợp, không phải thư mục thật trên ổ"

// folderLabel is how safe deleting folder n at path is and why, from its name and
// surroundings. Even an active node_modules/venv is labelled, with the project's
// real state so the note never claims it is stale. A folder holding one of
// claimed keeps the plain label: that candidate may keep files this one would delete.
func folderLabel(n *scan.Node, path string, claimed []string, now time.Time) (Safety, string) {
	it := Item{Safety: DataLoss}
	cache := false
	if n.Parent != nil {
		if pt := patternOf(n, now); pt.label != "" && !holds(path, claimed) {
			it.Safety, it.Note, cache = Redownload, pt.label+"; "+pt.note, pt.cache
		}
	}
	flagNotes(&it, n, cache)
	return it.Safety, it.Note
}

// FolderItem is the item of one folder of the tree, labelled like the tree does;
// claimed are the current candidates' paths. Whether it may be deleted is decided
// by p alone.
func FolderItem(n *scan.Node, p *protect.Protector, claimed []string, now time.Time) Item {
	path := n.Path()
	it := Item{ID: "dir:" + path, Title: path, Section: Big, Paths: []string{path}, Size: n.Size,
		Order: OrderFiles, Action: Action{Kind: ActDelete}}
	it.Safety, it.Note = folderLabel(n, path, claimed, now)
	if n.Flags&scan.Virtual != 0 {
		it.Protected, it.Note = virtualReason, virtualReason
	} else if v := p.Check(path); v.Protected() {
		it.Protected, it.Note = v.Reason, v.Reason
	}
	return it
}

// BigItems lists the biggest folders not already covered by a smart item.
func BigItems(roots []*scan.Node, minSize int64, top int, claimed []string, p *protect.Protector, now time.Time) []Item {
	descend := func(path string) bool { return p.Check(path).Kind == protect.Container }
	var out []Item
	for _, n := range scan.BigFolders(roots, minSize, 0, descend) {
		if top > 0 && len(out) == top {
			break
		}
		if !Within(n.Path(), claimed) {
			out = append(out, FolderItem(n, p, claimed, now))
		}
	}
	return out
}

// FileItem is the item of one big file of the tree.
func FileItem(path string, size int64, p *protect.Protector) Item {
	it := Item{ID: "file:" + path, Title: path, Section: Big, Paths: []string{path}, Size: size, Safety: DataLoss,
		Order: OrderFiles, Action: Action{Kind: ActDelete}}
	if v := p.CheckEntry(path); v.Protected() {
		it.Protected, it.Note = v.Reason, v.Reason
	}
	return it
}

// TreeLabel describes a folder shown in the tree: how safe deleting it is, why,
// and why it may not be deleted. known are the current candidates by path.
func TreeLabel(n *scan.Node, path string, known map[string]Item, p *protect.Protector, now time.Time) (safety Safety, note, protected string) {
	safety = DataLoss
	if n.Flags&scan.Virtual != 0 {
		return safety, "", virtualReason
	}
	if v := p.CheckEntry(path); v.Protected() {
		return safety, "", v.Reason
	}
	if it, ok := known[path]; ok {
		return it.Safety, it.Note, it.Protected
	}
	safety, note = folderLabel(n, path, keys(known), now)
	return safety, note, ""
}

func keys(m map[string]Item) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// SortBySize orders items, biggest first.
func SortBySize(items []Item) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].Size > items[j].Size })
}
