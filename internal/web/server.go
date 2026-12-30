// Package web is the local web interface.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"disksweep/internal/detect"
	"disksweep/internal/report"
)

//go:embed static
var static embed.FS

const tokenHeader = "X-Disksweep-Token"

// Config of one run of the interface.
type Config struct {
	Env    *detect.Env
	Opts   detect.Options
	DryRun bool
	Addr   string // loopback host:port, port 0 picks a free one
	NoOpen bool
	// Elevate, when set, starts a copy running as administrator and returns its
	// URL. It is nil when this process needs no elevation or cannot elevate.
	Elevate func(context.Context) (string, error)
}

// Server owns the listener, the token and the session.
type Server struct {
	cfg   Config
	token string
	host  string // the bound address, the only accepted Host
	ln    net.Listener
	ctx   context.Context
	quit  context.CancelFunc
	s     *session

	elevating atomic.Bool
}

// New binds the address and starts the scan. The server stops when ctx ends.
func New(ctx context.Context, cfg Config) (*Server, error) {
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("--addr %q: %w", cfg.Addr, err)
	}
	// This API deletes files: it must not be reachable from the network.
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("--addr %q: chỉ cho phép địa chỉ loopback (127.0.0.1); máy khác hãy dùng ssh -L", cfg.Addr)
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("tạo token: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("mở cổng %s: %w", cfg.Addr, err)
	}
	ctx, cancel := context.WithCancel(ctx)
	sv := &Server{cfg: cfg, token: hex.EncodeToString(b), host: ln.Addr().String(), ln: ln, ctx: ctx, quit: cancel}
	sv.s = newSession(ctx, cfg)
	sv.s.rescan()
	return sv, nil
}

// URL opens the interface; it carries the token.
func (sv *Server) URL() string { return "http://" + sv.host + "/?t=" + sv.token }

// Serve blocks until Quit, the context or a listener error, then waits for background work.
func (sv *Server) Serve() error {
	rep := sv.cfg.Env.Report
	h := &http.Server{
		Handler:           sv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(logWriter{sv}, "", 0),
	}
	failed := make(chan error, 1)
	go func() {
		defer rep.Recover("máy chủ web")
		failed <- h.Serve(sv.ln)
	}()
	if !sv.cfg.NoOpen {
		if err := openTarget(sv, sv.URL()); err != nil {
			rep.Warn("không tự mở được trình duyệt, hãy mở địa chỉ đã in", "error", err)
		}
	}
	var err error
	select {
	case err = <-failed:
	case <-sv.ctx.Done():
		// Streams end with the context; give running requests a moment.
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if serr := h.Shutdown(sctx); serr != nil {
			rep.Warn("đóng máy chủ chưa gọn", "error", serr)
			err = h.Close()
		}
	}
	sv.quit()
	sv.s.wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type logWriter struct{ sv *Server }

func (w logWriter) Write(p []byte) (int, error) {
	w.sv.cfg.Env.Report.Warn("máy chủ web", "message", strings.TrimSpace(string(p)))
	return len(p), nil
}

// OpenBrowser opens url with the desktop's default browser.
func OpenBrowser(rep *report.Report, url string) error {
	return openTarget(&Server{cfg: Config{Env: &detect.Env{Report: rep}}}, url)
}

// openTarget opens a URL or folder with the desktop's default program.
func openTarget(sv *Server, target string) error {
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "windows" && strings.HasPrefix(target, "http"):
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	case runtime.GOOS == "windows":
		cmd = exec.Command("explorer.exe", target)
	case os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "":
		cmd = exec.Command("xdg-open", target)
	default:
		return errors.New("không có giao diện đồ hoạ (DISPLAY/WAYLAND)")
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		defer sv.cfg.Env.Report.Recover("mở trình duyệt")
		// explorer.exe exits 1 even when it worked, so this is only noted.
		if err := cmd.Wait(); err != nil {
			sv.cfg.Env.Report.Info("chương trình mở kết thúc với lỗi", "program", cmd.Path, "error", err)
		}
	}()
	return nil
}

// apiError carries the status of a refused request.
type apiError struct {
	status int
	err    error
}

func (e apiError) Error() string { return e.err.Error() }
func (e apiError) Unwrap() error { return e.err }

func refuse(status int, format string, a ...any) error {
	return apiError{status, fmt.Errorf(format, a...)}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Handler is the whole HTTP surface.
func (sv *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	files, err := fs.Sub(static, "static")
	if err != nil {
		panic(err) // the embedded folder is part of the binary
	}
	mux.Handle("GET /", http.FileServerFS(files))
	api := func(pattern string, f func(w http.ResponseWriter, r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { sv.call(w, r, f) })
	}
	api("GET /api/tree", func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return sv.s.tree(r.URL.Query().Get("path"))
	})
	api("GET /api/events", sv.events)
	api("POST /api/resolve", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var q execRequest
		if err := decode(w, r, &q); err != nil {
			return nil, err
		}
		return sv.s.preview(q.IDs)
	})
	api("POST /api/execute", func(w http.ResponseWriter, r *http.Request) (any, error) {
		var q execRequest
		if err := decode(w, r, &q); err != nil {
			return nil, err
		}
		sv.cfg.Env.Report.Info("yêu cầu thực hiện", "ids", q.IDs, "dryRun", q.DryRun || sv.cfg.DryRun)
		return sv.s.execute(q)
	})
	api("POST /api/rescan", func(http.ResponseWriter, *http.Request) (any, error) {
		return ok, sv.s.rescan()
	})
	// The page shows this in a sandboxed iframe after a run: a plain link cannot carry the token header.
	api("GET /api/report", func(http.ResponseWriter, *http.Request) (any, error) {
		rep := sv.cfg.Env.Report
		return map[string]string{"html": rep.HTML(), "path": rep.HTMLPath(), "md": rep.Path()}, nil
	})
	api("POST /api/open-report", func(http.ResponseWriter, *http.Request) (any, error) {
		return ok, openTarget(sv, filepath.Dir(sv.cfg.Env.Report.Path()))
	})
	api("POST /api/elevate", func(http.ResponseWriter, *http.Request) (any, error) {
		if sv.cfg.Elevate == nil {
			return nil, refuse(http.StatusConflict, "không cần hoặc không thể chạy lại bằng quyền admin")
		}
		if sv.s.executing() {
			return nil, refuse(http.StatusConflict, "đang xoá, chờ xong đã")
		}
		if !sv.elevating.CompareAndSwap(false, true) {
			return nil, refuse(http.StatusConflict, "đang chờ cấp quyền admin")
		}
		defer sv.elevating.Store(false)
		url, err := sv.cfg.Elevate(sv.ctx)
		if err != nil {
			return nil, refuse(http.StatusConflict, "không chạy lại được bằng quyền admin: %w", err)
		}
		// The page moves to the new server; this one stops after answering.
		time.AfterFunc(time.Second, sv.quit)
		return map[string]string{"url": url}, nil
	})
	api("POST /api/quit", func(w http.ResponseWriter, _ *http.Request) (any, error) {
		if sv.s.executing() {
			return nil, refuse(http.StatusConflict, "đang xoá, chờ xong rồi thoát")
		}
		// Answer first, then stop.
		time.AfterFunc(200*time.Millisecond, sv.quit)
		return ok, nil
	})
	return sv.guard(mux)
}

var ok = map[string]bool{"ok": true}

// guard rejects what another web page or machine could send: a delete API on
// localhost is reachable by any page open in the browser.
func (sv *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reason := ""
		switch origin := r.Header.Get("Origin"); {
		case r.Host != sv.host:
			reason = "Host không hợp lệ: " + r.Host
		case origin != "" && origin != "http://"+sv.host:
			reason = "Origin không hợp lệ: " + origin
		case strings.HasPrefix(r.URL.Path, "/api/") &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get(tokenHeader)), []byte(sv.token)) != 1:
			reason = "thiếu hoặc sai token"
		}
		if reason != "" {
			sv.cfg.Env.Report.Warn("từ chối yêu cầu", "method", r.Method, "path", r.URL.Path, "reason", reason)
			http.Error(w, reason, http.StatusForbidden)
			return
		}
		h := w.Header()
		// The report preview (iframe srcdoc) inherits this policy: only its own style block is allowed inline.
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' "+report.StyleHash()+"; img-src 'self' data:; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// call runs one API handler and records it in the log.
func (sv *Server) call(w http.ResponseWriter, r *http.Request, f func(http.ResponseWriter, *http.Request) (any, error)) {
	rep := sv.cfg.Env.Report
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	var err error
	defer func() {
		if v := recover(); v != nil {
			rep.Panic("api "+r.URL.Path, v, debug.Stack())
			err = fmt.Errorf("panic: %v", v)
			http.Error(sw, err.Error(), http.StatusInternalServerError)
		}
		text := ""
		if err != nil {
			text = err.Error()
		}
		rep.Info("api", "method", r.Method, "path", r.URL.Path, "query", r.URL.RawQuery, "status", sw.status,
			"duration", time.Since(start).String(), "error", text)
	}()
	var out any
	out, err = f(sw, r)
	if err != nil {
		status := http.StatusInternalServerError
		var ae apiError
		if errors.As(err, &ae) {
			status = ae.status
		} else {
			rep.Error("api lỗi", "path", r.URL.Path, "error", err)
		}
		writeJSON(sv, sw, status, map[string]string{"error": err.Error()})
		return
	}
	if out != nil {
		writeJSON(sv, sw, http.StatusOK, out)
	}
}

func writeJSON(sv *Server, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		sv.cfg.Env.Report.Warn("không gửi được phản hồi", "error", err)
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(v); err != nil {
		return refuse(http.StatusBadRequest, "dữ liệu gửi lên sai: %w", err)
	}
	return nil
}

// events streams what changed as server-sent events. The page reads it with
// fetch, because EventSource cannot send the token header.
func (sv *Server) events(w http.ResponseWriter, r *http.Request) (any, error) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	rc := http.NewResponseController(w)
	var cur cursor
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		for _, e := range sv.s.changes(&cur) {
			data, err := json.Marshal(e.data)
			if err != nil {
				return nil, fmt.Errorf("mã hoá sự kiện %s: %w", e.name, err)
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.name, data); err != nil {
				sv.cfg.Env.Report.Info("trình duyệt ngắt luồng sự kiện", "error", err)
				return nil, nil
			}
		}
		if err := rc.Flush(); err != nil {
			sv.cfg.Env.Report.Info("trình duyệt ngắt luồng sự kiện", "error", err)
			return nil, nil
		}
		select {
		case <-r.Context().Done():
			return nil, nil
		case <-sv.ctx.Done():
			return nil, nil
		case <-tick.C:
		}
	}
}
