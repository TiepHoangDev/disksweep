package ui

import (
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"disksweep/internal/detect"
	"disksweep/internal/report"
	"disksweep/internal/sys"
)

var (
	bold    = lipgloss.NewStyle().Bold(true)
	dim     = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	red     = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	green   = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	yellow  = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	magenta = lipgloss.NewStyle().Foreground(lipgloss.Color("13"))
	section = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("14"))
	cursor  = lipgloss.NewStyle().Reverse(true)

	safetyStyle = map[detect.Safety]lipgloss.Style{
		detect.Safe: green, detect.Redownload: yellow, detect.DataLoss: red, detect.Disrupt: magenta,
	}
)

// cut truncates the end; pad fills to width.
func cut(s string, w int) string { return runewidth.Truncate(s, max(w, 1), "…") }

func pad(s string, w int) string { return runewidth.FillRight(cut(s, w), w) }

// cutStart keeps the end of long paths.
func cutStart(s string, w int) string {
	if runewidth.StringWidth(s) <= w {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && runewidth.StringWidth(string(r)) > w-1 {
		r = r[1:]
	}
	return "…" + string(r)
}

// View draws the current screen.
func (m *model) View() (out string) {
	defer func() {
		if v := recover(); v != nil {
			m.env.Report.Panic("giao diện (view)", v, debug.Stack())
			m.fatal = fmt.Sprint(v)
			out = "Lỗi giao diện, nhấn ctrl+c. Báo cáo: " + m.env.Report.Path()
		}
	}()
	switch m.state {
	case scanning:
		return m.viewScanning()
	case list:
		return m.viewList()
	case confirm:
		return m.viewConfirm()
	case executing:
		return m.viewExecuting()
	}
	return m.viewResult()
}

func (m *model) title(s string) string {
	if m.dryRun {
		s += " " + yellow.Render("[DRY-RUN: không xoá gì]")
	}
	return bold.Render("disksweep") + " - " + s
}

func (m *model) viewScanning() string {
	p := m.progress
	return fmt.Sprintf("%s\n\n%s Đang quét %s\n  Tệp: %d\n  Dung lượng: %s\n  Thời gian: %s\n  Đang đọc: %s\n\n%s",
		m.title("đang quét"), m.spin.View(), strings.Join(m.opts.Roots, " "), p.Files.Load(), sys.HumanSize(p.Bytes.Load()),
		time.Since(m.started).Round(time.Second), cutStart(p.Current(), m.width-14), dim.Render("q: thoát"))
}

func (m *model) pageSize() int { return max(m.height-9, 3) }

func (m *model) viewList() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", m.title(fmt.Sprintf("gốc: %s | quét %s | đã tick %d mục: %s",
		strings.Join(m.opts.Roots, " "), m.found.Duration.Round(time.Second), len(m.ticked), bold.Render(sys.HumanSize(m.total())))))
	if n := m.env.Report.Errors(); n > 0 {
		b.WriteString(red.Render(fmt.Sprintf("Có %d lỗi khi dò, xem báo cáo: %s", n, m.env.Report.Path())))
	}
	b.WriteString("\n")

	const sizeW, safetyW = 10, 13
	rest := max(m.width-4-sizeW-safetyW-4, 30)
	titleW := rest * 2 / 3
	noteW := rest - titleW
	b.WriteString(dim.Render("    "+pad("Mục / đường dẫn", titleW)+" "+pad("Dung lượng", sizeW)+" "+pad("Mức", safetyW)+" Ghi chú") + "\n")

	page := m.pageSize()
	if m.cursor < m.offset+1 {
		m.offset = max(m.cursor-1, 0) // keep the section header visible
	}
	if m.cursor >= m.offset+page {
		m.offset = m.cursor - page + 1
	}
	for i := m.offset; i < len(m.rows) && i < m.offset+page; i++ {
		r := m.rows[i]
		if r.item == nil {
			b.WriteString(section.Render(r.header) + "\n")
			continue
		}
		it := *r.item
		box := "[ ]"
		switch {
		case it.Protected != "":
			box = " - "
		case m.covered(it):
			box = "[·]"
		default:
			if _, on := m.ticked[it.ID]; on {
				box = "[x]"
			}
		}
		title := it.Title
		if it.NeedsAdmin {
			title += " (cần quyền admin)"
		}
		indent := strings.Repeat("  ", r.depth)
		if it.Section == detect.Big {
			mark := "+ "
			if m.expanded[it.ID] {
				mark = "- "
			}
			title = indent + mark + cutStart(it.Title, max(titleW-len(indent)-2, 10))
		}
		left := box + " " + pad(title, titleW) + " " + fmt.Sprintf("%*s", sizeW, it.SizeText()) + " "
		safety, note := pad(it.Safety.String(), safetyW), cut(it.Note, noteW)
		switch {
		case i == m.cursor:
			b.WriteString(cursor.Render(left+safety+" "+note) + "\n")
		case it.Protected != "":
			b.WriteString(dim.Render(left+safety+" "+note) + "\n")
		default:
			b.WriteString(left + safetyStyle[it.Safety].Render(safety) + " " + dim.Render(note) + "\n")
		}
	}

	if r, ok := m.currentRow(); ok {
		it := r.item
		fmt.Fprintf(&b, "\n%s\n", cutStart(it.Title, m.width))
		detail := it.Note
		if len(it.Commands) > 0 {
			detail = strings.TrimPrefix(detail+" | lệnh: "+strings.Join(it.Commands, " ; "), " | ")
		}
		b.WriteString(dim.Render(cut(detail, m.width)) + "\n")
	}
	if m.status != "" {
		b.WriteString(yellow.Render(m.status) + "\n")
	}
	b.WriteString(dim.Render("↑↓/jk: di chuyển  cách: tick  →: mở  ←: thu  enter: xác nhận  q: thoát"))
	return b.String()
}

func (m *model) viewConfirm() string {
	var b strings.Builder
	b.WriteString(m.title("xác nhận") + "\n\n")
	items := m.selected()
	limit := max(m.height-10, 3)
	for i, it := range items {
		if i == limit {
			fmt.Fprintf(&b, "  ... và %d mục nữa\n", len(items)-limit)
			break
		}
		admin := ""
		if it.NeedsAdmin {
			admin = " (cần quyền admin)"
		}
		fmt.Fprintf(&b, "  %10s  %s  %s%s\n", it.SizeText(), safetyStyle[it.Safety].Render(pad(it.Safety.String(), 13)),
			cutStart(it.Title, max(m.width-30-len(admin), 20)), admin)
	}
	// Risky items are named even when the list above is cut.
	var lose, stop int
	for _, it := range items {
		switch it.Safety {
		case detect.DataLoss:
			lose++
		case detect.Disrupt:
			stop++
		}
	}
	fmt.Fprintf(&b, "\nTổng: %s (%d mục)\n", bold.Render(sys.HumanSize(m.total())), len(items))
	if lose > 0 {
		b.WriteString(red.Render(fmt.Sprintf("%d mục MẤT DỮ LIỆU, không khôi phục được.", lose)) + "\n")
	}
	if stop > 0 {
		b.WriteString(magenta.Render("Có mục gián đoạn: WSL và container sẽ tắt trong lúc nén.") + "\n")
	}
	if m.needsWord() {
		fmt.Fprintf(&b, "\nGõ %s rồi enter để xoá:\n%s\n%s\n", confirmWord, m.input.View(), dim.Render("esc: quay lại"))
	} else {
		b.WriteString("\nNhấn y để xoá. " + dim.Render("n/esc: quay lại") + "\n")
	}
	if m.status != "" {
		b.WriteString(yellow.Render(m.status) + "\n")
	}
	return b.String()
}

func outcomeText(o string) string {
	switch o {
	case report.OK:
		return green.Render("xong  ")
	case report.Skipped:
		return yellow.Render("bỏ qua")
	}
	return red.Render("LỖI   ")
}

func (m *model) viewExecuting() string {
	var b strings.Builder
	b.WriteString(m.title("đang thực hiện") + "\n\n")
	from := max(len(m.finished)-(m.height-8), 0)
	for _, e := range m.finished[from:] {
		fmt.Fprintf(&b, "  %s %s\n", outcomeText(e.Outcome), cut(e.Title, m.width-10))
	}
	if c := m.current; !c.Done && c.Total > 0 {
		fmt.Fprintf(&b, "  %s [%d/%d] %s\n", m.spin.View(), c.Index, c.Total, cut(c.Title, m.width-14))
		if c.Sub != "" {
			b.WriteString(dim.Render("      "+cutStart(c.Sub, m.width-6)) + "\n")
		}
	}
	if m.status != "" {
		b.WriteString("\n" + yellow.Render(m.status) + "\n")
	}
	b.WriteString("\n" + dim.Render("ctrl+c: huỷ"))
	return b.String()
}

func (m *model) viewResult() string {
	var b strings.Builder
	b.WriteString(m.title("kết quả") + "\n\n")
	for _, d := range m.summary.Drives {
		if d.Before < 0 || d.After < 0 {
			fmt.Fprintf(&b, "  %s không đo được\n", d.Path)
			continue
		}
		fmt.Fprintf(&b, "  %s giải phóng %s (trống: %s -> %s)\n", d.Path, bold.Render(sys.HumanSize(d.After-d.Before)),
			sys.HumanSize(d.Before), sys.HumanSize(d.After))
	}
	fmt.Fprintf(&b, "\n  Bước lỗi: %d, đường dẫn không xoá được: %d\n", m.summary.Errors, m.summary.Failures)
	shown := 0
	for _, e := range m.summary.Steps {
		if e.Err != nil && shown < 8 {
			shown++
			b.WriteString(red.Render("  "+cut(e.Title+": "+strings.ReplaceAll(e.Err.Error(), "\n", " "), m.width-4)) + "\n")
		}
	}
	fmt.Fprintf(&b, "\nBáo cáo (gửi cho AI nếu có lỗi):\n  %s\n\n%s", m.env.Report.Path(), dim.Render("q: thoát"))
	return b.String()
}
