package mft

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"golang.org/x/sys/windows"
)

type volume struct{ h windows.Handle }

func (v volume) ReadAt(b []byte, off int64) (int, error) {
	var done int
	for done < len(b) {
		at := off + int64(done)
		ov := windows.Overlapped{Offset: uint32(at), OffsetHigh: uint32(at >> 32)}
		var n uint32
		if err := windows.ReadFile(v.h, b[done:], &n, &ov); err != nil {
			return done, fmt.Errorf("ReadFile: %w", err)
		}
		if n == 0 {
			return done, io.ErrUnexpectedEOF
		}
		done += int(n)
	}
	return done, nil
}

// ScanVolume scans the volume holding root and returns the tree of root itself.
// It needs administrator rights; any error means the caller should walk instead.
func ScanVolume(ctx context.Context, root string, o Options) (res *Result, err error) {
	vol := filepath.VolumeName(root)
	if len(vol) != 2 || vol[1] != ':' {
		return nil, fmt.Errorf("%s không nằm trên ổ đĩa có ký tự (ổ mạng không đọc được MFT)", root)
	}
	top, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return nil, err
	}
	if t := windows.GetDriveType(top); t != windows.DRIVE_FIXED && t != windows.DRIVE_REMOVABLE {
		return nil, fmt.Errorf("%s không phải ổ cục bộ", vol)
	}
	var fs [32]uint16
	if err := windows.GetVolumeInformation(top, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil {
		return nil, fmt.Errorf("GetVolumeInformation %s: %w", vol, err)
	}
	if name := windows.UTF16ToString(fs[:]); name != "NTFS" {
		return nil, fmt.Errorf("%s dùng %s, không phải NTFS", vol, name)
	}
	dev, err := windows.UTF16PtrFromString(`\\.\` + vol)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(dev, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, fmt.Errorf(`mở \\.\%s: %w`, vol, err)
	}
	defer func() {
		if cerr := windows.CloseHandle(h); cerr != nil {
			err = errors.Join(err, fmt.Errorf("đóng ổ %s: %w", vol, cerr))
		}
	}()
	progress := o.Progress
	o.Name = vol + `\`
	res, err = Scan(ctx, volume{h}, o)
	if err != nil {
		return nil, err
	}
	if res.Tree, err = subtree(res.Tree, root); err != nil {
		return nil, err
	}
	if progress != nil {
		progress.Files.Store(res.Tree.Files)
		progress.Bytes.Store(res.Tree.Size)
	}
	return res, nil
}
