//go:build !windows

package mft

import (
	"context"
	"errors"
)

// ScanVolume is Windows only.
func ScanVolume(context.Context, string, Options) (*Result, error) {
	return nil, errors.New("chỉ đọc MFT trên Windows")
}
