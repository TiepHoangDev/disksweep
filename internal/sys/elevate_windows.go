package sys

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// shellExecuteInfo is SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	size       uint32
	mask       uint32
	hwnd       windows.Handle
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instApp    windows.Handle
	idList     uintptr
	class      *uint16
	keyClass   windows.Handle
	hotKey     uint32
	icon       windows.Handle
	process    windows.Handle
}

var procShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// RunElevated starts exe as administrator, asking the user through UAC.
func RunElevated(exe string, args []string, hidden bool) (Process, error) {
	const noCloseProcess, noAsync = 0x40, 0x100
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = windows.EscapeArg(a)
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return nil, err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	params, err := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	if err != nil {
		return nil, err
	}
	info := shellExecuteInfo{mask: noCloseProcess | noAsync, verb: verb, file: file, parameters: params, show: windows.SW_SHOWNORMAL}
	if hidden {
		info.show = windows.SW_HIDE
	}
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, callErr := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return nil, fmt.Errorf("%w: %w", ErrElevationDeclined, callErr)
		}
		return nil, fmt.Errorf("ShellExecuteEx runas: %w", callErr)
	}
	if info.process == 0 {
		return nil, errors.New("ShellExecuteEx không trả về tiến trình")
	}
	return &process{info.process}, nil
}

type process struct{ h windows.Handle }

func (p *process) Wait(d time.Duration) (int, bool, error) {
	ms := uint32(windows.INFINITE)
	if d >= 0 {
		ms = uint32(d.Milliseconds())
	}
	ev, err := windows.WaitForSingleObject(p.h, ms)
	if err != nil {
		return 0, false, fmt.Errorf("WaitForSingleObject: %w", err)
	}
	if ev == uint32(windows.WAIT_TIMEOUT) {
		return 0, false, nil
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.h, &code); err != nil {
		return 0, true, fmt.Errorf("GetExitCodeProcess: %w", err)
	}
	return int(int32(code)), true, nil
}

func (p *process) Close() error { return windows.CloseHandle(p.h) }
