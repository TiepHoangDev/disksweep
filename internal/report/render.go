package report

// The report is written twice from the same content: Markdown for sending to an AI, HTML for the user to read
// (previewed in the web UI right after a run, user feedback 2026-12-30). render() describes the content once
// through the doc interface; mdDoc and htmlDoc only decide the syntax.

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"disksweep/internal/sys"
)

type doc interface {
	intro(md string) // first line: which file to send to an AI
	title(text string)
	h2(text string)
	h3(text string)
	h3code(text string) // heading that is a command line
	para(text string)
	item(level int, text string)
	table(head []string, rows [][]string)
	pre(text string)
	errPre(text string) // original error texts
}

/* ---------- markdown ---------- */

type mdDoc struct{ b strings.Builder }

func (d *mdDoc) p(format string, a ...any) { fmt.Fprintf(&d.b, format+"\n", a...) }
func (d *mdDoc) intro(string)              { d.p("Gửi file này cho AI để chẩn đoán lỗi") }
func (d *mdDoc) title(t string)            { d.p("\n# %s\n", t) }
func (d *mdDoc) h2(t string)               { d.p("\n## %s", t) }
func (d *mdDoc) h3(t string)               { d.p("\n### %s", t) }
func (d *mdDoc) h3code(t string)           { d.p("\n### `%s`", t) }
func (d *mdDoc) para(t string)             { d.p("%s", t) }
func (d *mdDoc) item(level int, t string)  { d.p("%s- %s", strings.Repeat("  ", level), t) }
func (d *mdDoc) errPre(t string)           { d.pre(t) }
func (d *mdDoc) pre(t string) {
	fmt.Fprintf(&d.b, "~~~~text\n%s\n~~~~\n", strings.ReplaceAll(t, "\r", ""))
}

func (d *mdDoc) table(head []string, rows [][]string) {
	d.p("\n| %s |\n|%s", strings.Join(head, " | "), strings.Repeat("---|", len(head)))
	for _, r := range rows {
		cells := make([]string, len(r))
		for i, c := range r {
			cells[i] = cell(c)
		}
		d.p("| %s |", strings.Join(cells, " | "))
	}
}

func cell(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "<br>")
	return strings.ReplaceAll(s, "|", `\|`)
}

/* ---------- html ---------- */

// htmlDoc escapes every text: paths and command output come from the disk.
type htmlDoc struct {
	b     strings.Builder
	depth int // open <ul> levels
}

// reportCSS is the only style of the HTML report. The web UI shows the report in an iframe that inherits the page's
// Content-Security-Policy, which allows this block by its hash (StyleHash) and nothing else inline.
const reportCSS = `body { font: 14px/1.45 "Segoe UI", system-ui, sans-serif; color: #1d232b; margin: 16px 20px; }
h1 { font-size: 20px; } h2 { font-size: 16px; margin-top: 22px; border-bottom: 1px solid #d9dde3; padding-bottom: 4px; }
h3 { font-size: 14px; margin: 14px 0 4px; }
.intro { color: #67707d; font-size: 12px; }
table { border-collapse: collapse; margin: 6px 0; }
th, td { border: 1px solid #d9dde3; padding: 3px 8px; text-align: left; vertical-align: top; word-break: break-all; }
th { background: #f4f6f8; }
pre { background: #f4f6f8; padding: 8px; white-space: pre-wrap; word-break: break-all; margin: 4px 0; }
pre.err { background: #fdecea; color: #c62828; }
ul { margin: 4px 0; padding-left: 22px; }
`

var htmlHead = `<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><title>Báo cáo disksweep</title>
<style>` + reportCSS + `</style></head><body>
`

// StyleHash is the CSP source that allows reportCSS, e.g. 'sha256-...'.
func StyleHash() string {
	sum := sha256.Sum256([]byte(reportCSS))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func esc(s string) string { return html.EscapeString(strings.ReplaceAll(s, "\r", "")) }

func (d *htmlDoc) closeLists(level int) {
	for ; d.depth > level; d.depth-- {
		d.b.WriteString("</ul>\n")
	}
}

func (d *htmlDoc) block(tag, cls, text string) {
	d.closeLists(0)
	if cls != "" {
		cls = ` class="` + cls + `"`
	}
	fmt.Fprintf(&d.b, "<%s%s>%s</%s>\n", tag, cls, text, tag)
}

func (d *htmlDoc) intro(md string) {
	d.b.WriteString(htmlHead)
	d.block("p", "intro", "Khi cần chẩn đoán lỗi, gửi tệp "+esc(md)+" (cùng thư mục) cho AI.")
}
func (d *htmlDoc) title(t string)  { d.block("h1", "", esc(t)) }
func (d *htmlDoc) h2(t string)     { d.block("h2", "", esc(t)) }
func (d *htmlDoc) h3(t string)     { d.block("h3", "", esc(t)) }
func (d *htmlDoc) h3code(t string) { d.block("h3", "", "<code>"+esc(t)+"</code>") }
func (d *htmlDoc) para(t string)   { d.block("p", "", esc(t)) }
func (d *htmlDoc) pre(t string)    { d.block("pre", "", esc(t)) }
func (d *htmlDoc) errPre(t string) { d.block("pre", "err", esc(t)) }

func (d *htmlDoc) item(level int, t string) {
	d.closeLists(level + 1)
	for ; d.depth < level+1; d.depth++ {
		d.b.WriteString("<ul>\n")
	}
	fmt.Fprintf(&d.b, "<li>%s</li>\n", esc(t))
}

func (d *htmlDoc) table(head []string, rows [][]string) {
	d.closeLists(0)
	d.b.WriteString("<table><tr>")
	for _, h := range head {
		fmt.Fprintf(&d.b, "<th>%s</th>", esc(h))
	}
	d.b.WriteString("</tr>\n")
	for _, r := range rows {
		d.b.WriteString("<tr>")
		for _, c := range r {
			fmt.Fprintf(&d.b, "<td>%s</td>", strings.ReplaceAll(esc(c), "\n", "<br>"))
		}
		d.b.WriteString("</tr>\n")
	}
	d.b.WriteString("</table>\n")
}

func (d *htmlDoc) String() string {
	d.closeLists(0)
	return d.b.String() + "</body></html>\n"
}

/* ---------- content ---------- */

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	if len(lines) > n {
		lines = append([]string{fmt.Sprintf("... (bỏ %d dòng đầu)", len(lines)-n)}, lines[len(lines)-n:]...)
	}
	return strings.Join(lines, "\n")
}

func human(n int64) string {
	if n < 0 {
		return "?"
	}
	return sys.HumanSize(n)
}

// render describes the whole report; the caller holds r.mu.
func (r *Report) render(d doc) {
	d.intro(filepath.Base(r.mdPath))
	d.title("Báo cáo disksweep " + r.start.Format("2006-01-02 15:04:05"))
	d.h2("Tổng quan")
	d.item(0, fmt.Sprintf("Phiên bản: %s (commit %s), Go %s", r.meta.Version, r.meta.Commit, runtime.Version()))
	d.item(0, fmt.Sprintf("Hệ điều hành: %s, %s/%s", sys.OSVersion(), runtime.GOOS, runtime.GOARCH))
	d.item(0, fmt.Sprintf("Quyền admin/root: %v", sys.IsElevated()))
	d.item(0, fmt.Sprintf("Tham số: %q", r.meta.Args))
	d.item(0, fmt.Sprintf("Gốc quét: %q", r.meta.Roots))
	d.item(0, fmt.Sprintf("Tổng thời gian: %s", time.Since(r.start).Round(time.Millisecond)))
	d.item(0, fmt.Sprintf("Số lỗi: %d, cảnh báo: %d, đường dẫn xoá lỗi: %d, bỏ qua: %d", len(r.errors), len(r.warnings), len(r.failures), len(r.skipped)))
	d.item(0, "Log chi tiết (JSON): "+filepath.Base(r.jsonl.Name()))
	d.item(0, "Nếu chương trình chết đột ngột, gửi kèm tệp "+filepath.Base(r.crashPath))
	d.h3("Dung lượng trống")
	var rows [][]string
	for _, dr := range r.drives {
		s := r.free[dr]
		freed := "?"
		if s.before >= 0 && s.after >= 0 {
			freed = sys.HumanSize(s.after - s.before)
		}
		rows = append(rows, []string{dr, human(s.before), human(s.after), freed})
	}
	d.table([]string{"Ổ", "Trước", "Sau", "Giải phóng"}, rows)
	if len(r.errors) > 0 {
		d.h2("Lỗi (nguyên văn)")
		d.errPre(strings.Join(r.errors, "\n"))
	}
	if len(r.warnings) > 0 {
		d.h2("Cảnh báo")
		d.pre(strings.Join(r.warnings, "\n"))
	}
	d.h2("Quét")
	if s := r.scan; s == nil {
		d.para("Không quét thư mục.")
	} else {
		d.item(0, fmt.Sprintf("Thời gian: %s, số tệp: %d, dung lượng: %s", s.Duration.Round(time.Millisecond), s.Files, sys.HumanSize(s.Bytes)))
		for _, x := range s.Roots {
			how := x.Scanner
			if x.Why != "" {
				how += " (không dùng MFT: " + x.Why + ")"
			}
			d.item(1, fmt.Sprintf("%s: %s, %d tệp, %s, cách quét: %s", x.Root, x.Duration.Round(time.Millisecond), x.Files, sys.HumanSize(x.Bytes), how))
		}
		d.item(0, fmt.Sprintf("Bỏ qua link/junction: %d, điểm mount khác: %d", s.Links, s.Mounts))
		d.item(0, fmt.Sprintf("Bị từ chối quyền: %d, lỗi đọc khác: %d", s.PermDenied, s.OtherErrors))
		if len(s.PermSamples)+len(s.OtherSamples) > 0 {
			d.pre(strings.Join(append(append([]string{}, s.PermSamples...), s.OtherSamples...), "\n"))
		}
	}
	d.h3("Bộ dò")
	rows = nil
	for _, x := range r.dets {
		rows = append(rows, []string{x.name, x.dur.Round(time.Millisecond).String(), fmt.Sprint(x.items), x.err})
	}
	d.table([]string{"Bộ dò", "Thời gian", "Số mục", "Lỗi"}, rows)
	d.h2("Các bước")
	rows = nil
	for _, s := range r.steps {
		rows = append(rows, []string{s.name, s.start.Format("15:04:05"), s.dur.Round(time.Millisecond).String(), s.outcome, s.err})
	}
	d.table([]string{"Bước", "Bắt đầu", "Thời gian", "Kết quả", "Lỗi"}, rows)
	if len(r.failures) > 0 {
		d.h2("Không xoá được")
		rows = nil
		for _, f := range r.failures[:min(500, len(r.failures))] {
			rows = append(rows, []string{f.step, f.path, f.err})
		}
		d.table([]string{"Bước", "Đường dẫn", "Lỗi"}, rows)
		if n := len(r.failures) - 500; n > 0 {
			d.para(fmt.Sprintf("... còn %d dòng, xem tệp .jsonl", n))
		}
	}
	if len(r.skipped) > 0 {
		d.h2("Bỏ qua (đang được dùng)")
		for i, f := range r.skipped {
			if i == 50 {
				d.item(0, fmt.Sprintf("... còn %d mục, xem tệp .jsonl", len(r.skipped)-i))
				break
			}
			d.item(0, f.path+": "+f.err)
		}
	}
	d.h2("Lệnh đã chạy")
	for _, c := range r.commands {
		d.h3code(c.Cmd)
		d.para(fmt.Sprintf("exit %d, %s", c.ExitCode, c.Duration.Round(time.Millisecond)))
		if c.Err != nil {
			d.para("lỗi: " + c.Err.Error())
		}
		if strings.TrimSpace(c.Stdout) != "" {
			d.para("stdout:")
			d.pre(tail(c.Stdout, 50))
		}
		if strings.TrimSpace(c.Stderr) != "" {
			d.para("stderr:")
			d.pre(tail(c.Stderr, 50))
		}
	}
	for _, blk := range r.blocks {
		d.h2(blk[0])
		d.pre(blk[1])
	}
}
