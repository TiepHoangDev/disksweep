// Package ui is the terminal interface.
package ui

import (
	"context"
	"fmt"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"disksweep/internal/clean"
	"disksweep/internal/detect"
	"disksweep/internal/scan"
)

type state int

const (
	scanning state = iota
	list
	confirm
	executing
	result
)

const confirmWord = "XOA"

type row struct {
	header string
	item   *detect.Item
	depth  int
}

type (
	foundMsg detect.Found
	tickMsg  time.Time
	eventMsg clean.Event
	doneMsg  clean.Summary
	panicMsg struct{ text string }
)

type model struct {
	ctx    context.Context
	cancel context.CancelFunc
	env    *detect.Env
	opts   detect.Options
	dryRun bool

	state    state
	started  time.Time
	progress *scan.Progress
	spin     spinner.Model
	input    textinput.Model

	found    detect.Found
	rows     []row
	expanded map[string]bool
	children map[string][]*detect.Item
	ticked   map[string]detect.Item
	cursor   int
	offset   int
	status   string
	width    int
	height   int

	events   chan tea.Msg
	bg       sync.WaitGroup
	finished []clean.Event
	current  clean.Event
	summary  clean.Summary
	fatal    string
}

// Run shows the interface until the user quits.
func Run(ctx context.Context, env *detect.Env, opts detect.Options, dryRun bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	opts.Progress = &scan.Progress{}
	in := textinput.New()
	in.Placeholder = confirmWord
	in.CharLimit = 10
	m := &model{
		ctx: ctx, cancel: cancel, env: env, opts: opts, dryRun: dryRun,
		started: time.Now(), progress: opts.Progress,
		spin: spinner.New(spinner.WithSpinner(spinner.Line)), input: in,
		expanded: map[string]bool{}, children: map[string][]*detect.Item{}, ticked: map[string]detect.Item{},
		width: 100, height: 30,
	}
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	// Stop background work before the report is closed.
	m.cancel()
	stopped := make(chan struct{})
	go func() { m.bg.Wait(); close(stopped) }()
	for waiting := true; waiting; {
		select {
		case <-m.events: // nil channel until the executor starts
		case <-stopped:
			waiting = false
		}
	}
	if err != nil {
		return fmt.Errorf("giao diện lỗi (chạy trong terminal thật, hoặc dùng --list/--select): %w", err)
	}
	if m.fatal != "" {
		return fmt.Errorf("chương trình lỗi: %s", m.fatal)
	}
	return nil
}

// guard turns a panic inside a command into a message and records its stack.
func (m *model) guard(where string, f func() tea.Msg) tea.Cmd {
	return func() (msg tea.Msg) {
		defer func() {
			if v := recover(); v != nil {
				m.env.Report.Panic(where, v, debug.Stack())
				msg = panicMsg{fmt.Sprint(v)}
			}
		}()
		return f()
	}
}

func tick() tea.Cmd {
	return tea.Tick(200*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m *model) Init() tea.Cmd {
	m.bg.Add(1)
	collect := m.guard("quét", func() tea.Msg {
		defer m.bg.Done()
		return foundMsg(detect.Collect(m.ctx, m.env, m.opts))
	})
	return tea.Batch(collect, tick(), m.spin.Tick)
}

func (m *model) Update(msg tea.Msg) (_ tea.Model, cmd tea.Cmd) {
	defer func() {
		if v := recover(); v != nil {
			m.env.Report.Panic("giao diện (update)", v, debug.Stack())
			m.fatal, cmd = fmt.Sprint(v), tea.Quit
		}
	}()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case panicMsg:
		m.fatal = msg.text
		return m, tea.Quit
	case spinner.TickMsg:
		var c tea.Cmd
		m.spin, c = m.spin.Update(msg)
		return m, c
	case tickMsg:
		if m.state == scanning || m.state == executing {
			return m, tick()
		}
	case foundMsg:
		m.found = detect.Found(msg)
		m.state = list
		m.rebuild()
		m.move(0)
	case eventMsg:
		ev := clean.Event(msg)
		if ev.Done {
			m.finished = append(m.finished, ev)
		}
		m.current = ev
		return m, m.wait()
	case doneMsg:
		m.summary = clean.Summary(msg)
		m.state = result
	case tea.KeyMsg:
		return m, m.key(msg)
	}
	return m, nil
}

func (m *model) wait() tea.Cmd {
	return func() tea.Msg { return <-m.events }
}

func (m *model) key(k tea.KeyMsg) tea.Cmd {
	s := k.String()
	m.env.Report.Info("phím", "key", s, "state", int(m.state))
	switch m.state {
	case scanning:
		if s == "q" || s == "ctrl+c" {
			m.env.Report.Warn("người dùng thoát khi đang quét")
			m.cancel()
			return tea.Quit
		}
	case list:
		m.status = ""
		switch s {
		case "q", "ctrl+c":
			return tea.Quit
		case "up", "k":
			m.move(-1)
		case "down", "j":
			m.move(1)
		case "pgup":
			m.move(-m.pageSize())
		case "pgdown":
			m.move(m.pageSize())
		case " ":
			m.toggle()
		case "right", "l":
			m.expand()
		case "left", "h":
			m.collapse()
		case "enter":
			if len(m.ticked) == 0 {
				m.status = "Chưa tick mục nào (phím cách để tick)"
				return nil
			}
			m.state = confirm
			m.input.Reset()
			if m.needsWord() {
				return m.input.Focus()
			}
		}
	case confirm:
		switch {
		case s == "ctrl+c":
			return tea.Quit
		case s == "esc":
			m.state = list
		case m.needsWord():
			if s == "enter" {
				if m.input.Value() == confirmWord {
					return m.execute()
				}
				m.status = "Phải gõ đúng " + confirmWord + " (chữ hoa)"
				return nil
			}
			var c tea.Cmd
			m.input, c = m.input.Update(k)
			return c
		case s == "y" || s == "Y":
			return m.execute()
		case s == "n" || s == "q":
			m.state = list
		}
	case executing:
		if s == "ctrl+c" {
			m.status = "Đang huỷ, chờ bước hiện tại dừng..."
			m.env.Report.Warn("người dùng huỷ khi đang thực hiện")
			m.cancel()
		}
	case result:
		if s == "q" || s == "enter" || s == "esc" || s == "ctrl+c" {
			return tea.Quit
		}
	}
	return nil
}

func (m *model) execute() tea.Cmd {
	m.state, m.status = executing, ""
	items := m.selected()
	m.events = make(chan tea.Msg, 64)
	// The program context must stay alive while the executor is cancelled.
	ctx, cancel := context.WithCancel(context.WithoutCancel(m.ctx))
	m.cancel = cancel
	x := &clean.Executor{Env: m.env, DryRun: m.dryRun, OnEvent: func(e clean.Event) { m.events <- eventMsg(e) }}
	m.bg.Add(1)
	go func() {
		defer m.bg.Done()
		defer cancel()
		m.events <- m.guard("thực hiện", func() tea.Msg { return doneMsg(x.Run(ctx, items)) })()
	}()
	return tea.Batch(m.wait(), tick())
}

func (m *model) rebuild() {
	m.rows = m.rows[:0]
	add := func(title string, items []detect.Item) {
		m.rows = append(m.rows, row{header: title})
		if len(items) == 0 {
			m.rows = append(m.rows, row{header: "  (không có)"})
		}
		for i := range items {
			m.addRow(&items[i], 0)
		}
	}
	add("Dọn thông minh", m.found.Smart)
	if !m.opts.NoScan {
		add("Thư mục lớn nhất", m.found.Big)
	}
}

func (m *model) addRow(it *detect.Item, depth int) {
	m.rows = append(m.rows, row{item: it, depth: depth})
	if m.expanded[it.ID] {
		for _, c := range m.childrenOf(it) {
			m.addRow(c, depth+1)
		}
	}
}

// childrenOf lists the sub folders (at least 1 MB) of a big folder.
func (m *model) childrenOf(it *detect.Item) []*detect.Item {
	if c, ok := m.children[it.ID]; ok {
		return c
	}
	var out []*detect.Item
	for _, t := range m.found.Trees {
		n := scan.Find(t, it.Paths[0])
		if n == nil {
			continue
		}
		subs := append([]*scan.Node(nil), n.Children...)
		sort.Slice(subs, func(i, j int) bool { return subs[i].Size > subs[j].Size })
		for _, c := range subs {
			if c.Size < 1<<20 || len(out) == 100 {
				break
			}
			child := detect.FolderItem(c, m.env.Protect)
			out = append(out, &child)
		}
		break
	}
	m.children[it.ID] = out
	return out
}

// move steps the cursor over item rows only.
func (m *model) move(d int) {
	step := 1
	if d < 0 {
		step, d = -1, -d
	}
	i := m.cursor
	if i < 0 || i >= len(m.rows) {
		i = 0
	}
	for ; d > 0; d-- {
		for j := i + step; j >= 0 && j < len(m.rows); j += step {
			if m.rows[j].item != nil {
				i = j
				break
			}
		}
	}
	if len(m.rows) > 0 && m.rows[i].item == nil {
		for j := range m.rows {
			if m.rows[j].item != nil {
				i = j
				break
			}
		}
	}
	m.cursor = i
}

func (m *model) currentRow() (row, bool) {
	if m.cursor < 0 || m.cursor >= len(m.rows) || m.rows[m.cursor].item == nil {
		return row{}, false
	}
	return m.rows[m.cursor], true
}

func (m *model) toggle() {
	r, ok := m.currentRow()
	if !ok {
		return
	}
	switch it := r.item; {
	case it.Protected != "":
		m.status = "Được bảo vệ: " + it.Protected
	default:
		if _, on := m.ticked[it.ID]; on {
			delete(m.ticked, it.ID)
		} else {
			m.ticked[it.ID] = *it
		}
	}
}

func (m *model) expand() {
	r, ok := m.currentRow()
	if !ok || r.item.Section != detect.Big {
		return
	}
	if len(m.childrenOf(r.item)) == 0 {
		m.status = "Không có thư mục con đáng kể"
		return
	}
	m.expanded[r.item.ID] = true
	m.rebuild()
}

func (m *model) collapse() {
	r, ok := m.currentRow()
	if !ok {
		return
	}
	if !m.expanded[r.item.ID] && r.depth > 0 {
		for i := m.cursor - 1; i >= 0; i-- {
			if m.rows[i].item != nil && m.rows[i].depth < r.depth {
				m.cursor, r = i, m.rows[i]
				break
			}
		}
	}
	delete(m.expanded, r.item.ID)
	m.rebuild()
}

// covered reports that a ticked folder already contains the item.
func (m *model) covered(it detect.Item) bool {
	if it.Action.Kind != detect.ActDelete || len(it.Paths) == 0 {
		return false
	}
	for id, o := range m.ticked {
		if id != it.ID && o.Action.Kind == detect.ActDelete && detect.Within(it.Paths[0], o.Paths) {
			return true
		}
	}
	return false
}

// selected returns the ticked items, biggest first.
func (m *model) selected() []detect.Item {
	out := make([]detect.Item, 0, len(m.ticked))
	for _, it := range m.ticked {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Size != out[j].Size {
			return out[i].Size > out[j].Size
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// total counts a folder inside another ticked folder only once.
func (m *model) total() int64 {
	var n int64
	for _, it := range m.ticked {
		if !m.covered(it) {
			n += it.Size
		}
	}
	return n
}

func (m *model) needsWord() bool {
	for _, it := range m.ticked {
		if it.Safety == detect.DataLoss || it.Safety == detect.Disrupt {
			return true
		}
	}
	return false
}
