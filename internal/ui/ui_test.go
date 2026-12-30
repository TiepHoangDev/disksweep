package ui

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"disksweep/internal/detect"
	"disksweep/internal/protect"
	"disksweep/internal/report"
	"disksweep/internal/scan"
)

func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case " ":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune(" ")}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func TestListTickExpandConfirm(t *testing.T) {
	rep, err := report.New(t.TempDir(), report.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := rep.Close(); err != nil {
			t.Error(err)
		}
	}()
	rootPath := t.TempDir()
	root := &scan.Node{Name: rootPath, Size: 3 << 30}
	work := &scan.Node{Name: "work", Parent: root, Size: 3 << 30}
	sub := &scan.Node{Name: "sub", Parent: work, Size: 1 << 30}
	root.Children, work.Children = []*scan.Node{work}, []*scan.Node{sub}
	p := &protect.Protector{OS: runtime.GOOS}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := &model{ctx: ctx, cancel: cancel, env: &detect.Env{Report: rep, Protect: p}, progress: &scan.Progress{},
		input: textinput.New(), expanded: map[string]bool{}, children: map[string][]*detect.Item{},
		ticked: map[string]detect.Item{}, width: 120, height: 30}
	send := func(keys ...string) {
		for _, k := range keys {
			m.Update(key(k))
		}
	}
	m.Update(foundMsg(detect.Found{
		Smart: []detect.Item{{ID: "cache:x", Title: "Cache thử", Section: detect.Smart, Size: 100, Safety: detect.Redownload},
			{ID: "cache:p", Title: "Cấm", Section: detect.Smart, Size: 5, Protected: "lý do cấm"}},
		Big:   []detect.Item{detect.FolderItem(work, p)},
		Trees: []*scan.Node{root},
	}))
	if len(m.ticked) != 0 || !strings.Contains(m.View(), "Dọn thông minh") {
		t.Fatal("nothing may be pre-ticked", m.View())
	}

	send("down", " ")
	if len(m.ticked) != 0 || !strings.Contains(m.View(), "lý do cấm") {
		t.Fatal("protected item ticked")
	}
	// A safe selection is confirmed with y.
	send("k", " ", "enter")
	if m.state != confirm || m.needsWord() || !strings.Contains(m.View(), "Nhấn y") {
		t.Fatal(m.View())
	}
	send("n", "down", "down", "right")
	if !strings.Contains(m.View(), "sub") {
		t.Fatal("not expanded", m.View())
	}
	send(" ", "down", " ")
	if m.total() != 100+3<<30 {
		t.Fatal("child must not be counted twice", m.total())
	}
	send("left")
	if len(m.rows) != 5 || m.expanded["dir:"+work.Path()] {
		t.Fatal("not collapsed", m.View())
	}
	send("enter", "y")
	if m.state != confirm || !strings.Contains(m.View(), "XOA") {
		t.Fatal("data loss needs XOA", m.state)
	}
	send("enter")
	if m.state != confirm {
		t.Fatal("wrong word must not execute")
	}
}
