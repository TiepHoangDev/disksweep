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

func patternOf(n *scan.Node, now time.Time) (label, note string) {
	name := strings.ToLower(n.Name)
	parent := n.Parent
	// pyvenv.cfg proves a venv; names like .venv-ft are common too.
	if (strings.HasPrefix(name, ".venv") || strings.HasPrefix(name, "venv")) && n.Flags&scan.HasPyvenv != 0 {
		return "Python venv", "tạo lại môi trường khi cần"
	}
	switch name {
	case "node_modules":
		if parent.Flags&scan.HasPackageJSON != 0 && now.Sub(parent.Newest) > staleAfter {
			return "node_modules", "dự án không đổi hơn 30 ngày; cài lại bằng npm/pnpm"
		}
	case "hf-cache", "huggingface", "uv-cache", "pip-cache":
		return "cache " + name, "tải lại được"
	case "hf":
		if n.Flags&scan.HasHub != 0 {
			return "cache HuggingFace", "tải lại được"
		}
	case "target":
		if parent.Flags&scan.HasCargo != 0 {
			return "Rust target", "build lại được"
		}
	case ".next":
		return "Next.js .next", "build lại được"
	case "bin", "obj":
		if parent.Flags&scan.HasCsproj != 0 {
			return ".NET " + name, "build lại được"
		}
	}
	return "", ""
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
			if label, note := patternOf(n, now); label != "" && !v.Protected() && !holds(path, claimed) {
				it := FolderItem(n, p)
				it.Section, it.Safety, it.Title, it.Note = Smart, Redownload, label+": "+path, note
				flagNotes(&it, n)
				out = append(out, it)
				return
			}
			if isPatternName(n) {
				return // only the top-most node_modules counts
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

func flagNotes(it *Item, n *scan.Node) {
	add := func(s string) { it.Note = strings.TrimPrefix(it.Note+"; "+s, "; ") }
	if n.Flags&scan.HasGit != 0 {
		it.Safety = DataLoss
		add("chứa .git (mã nguồn)")
	}
	if n.Flags&scan.HasVHDX != 0 {
		add("có tệp .vhdx (được giữ lại)")
	}
}

const virtualReason = "mục tổng hợp, không phải thư mục thật trên ổ"

// FolderItem is the item of one folder of the tree.
func FolderItem(n *scan.Node, p *protect.Protector) Item {
	path := n.Path()
	it := Item{ID: "dir:" + path, Title: path, Section: Big, Paths: []string{path}, Size: n.Size, Safety: DataLoss,
		Order: OrderFiles, Action: Action{Kind: ActDelete}}
	flagNotes(&it, n)
	if n.Flags&scan.Virtual != 0 {
		it.Protected, it.Note = virtualReason, virtualReason
	} else if v := p.Check(path); v.Protected() {
		it.Protected, it.Note = v.Reason, v.Reason
	}
	return it
}

// BigItems lists the biggest folders not already covered by a smart item.
func BigItems(roots []*scan.Node, minSize int64, top int, claimed []string, p *protect.Protector) []Item {
	descend := func(path string) bool { return p.Check(path).Kind == protect.Container }
	var out []Item
	for _, n := range scan.BigFolders(roots, minSize, 0, descend) {
		if top > 0 && len(out) == top {
			break
		}
		if !Within(n.Path(), claimed) {
			out = append(out, FolderItem(n, p))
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
func TreeLabel(n *scan.Node, path string, known map[string]Item, p *protect.Protector) (safety Safety, note, protected string) {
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
	if n.Parent != nil {
		// Far future: in the tree even a fresh node_modules is labelled.
		if label, why := patternOf(n, time.Now().AddDate(100, 0, 0)); label != "" && !holds(path, keys(known)) {
			it := Item{Safety: Redownload, Note: label + "; " + why}
			flagNotes(&it, n)
			return it.Safety, it.Note, ""
		}
	}
	it := Item{Safety: DataLoss}
	flagNotes(&it, n)
	return it.Safety, it.Note, ""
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
