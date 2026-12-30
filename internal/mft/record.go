// Package mft builds a folder tree from the raw NTFS master file table, which
// is read sequentially instead of opening every folder.
//
// The parser is our own: go-ntfs decodes records lazily one at a time with many
// allocations, and gomft allocates per attribute and does not join extension
// records; a whole volume (millions of records) needs neither.
package mft

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	attrStandard = 0x10
	attrList     = 0x20
	attrFileName = 0x30
	attrData     = 0x80
	attrReparse  = 0xC0
	attrEnd      = 0xFFFFFFFF

	flagInUse = 0x0001
	flagDir   = 0x0002

	nsDOS = 2

	dataCompressed = 0x0001
	dataSparse     = 0x8000

	fileAttrReparse = 0x400

	tagDedup = 0x80000013
	tagWOF   = 0x80000017
	tagUnix  = 0x80000023

	rootIndex = 5
	// Records below this are the volume's own metafiles ($MFT, $LogFile, $Extend, ...).
	firstUserRecord = 24
)

var le = binary.LittleEndian

// ref is a file reference: record number and the sequence number it had.
type ref struct {
	index uint32
	seq   uint16
}

func parseRef(b []byte) ref {
	v := le.Uint64(b)
	n := v & 0xFFFFFFFFFFFF
	if n > 0xFFFFFFFF {
		n = 0xFFFFFFFF // beyond any table this package loads
	}
	return ref{uint32(n), uint16(v >> 48)}
}

type attribute struct {
	kind        uint32
	nonResident bool
	named       bool
	flags       uint16
	value       []byte // resident value
	raw         []byte // the whole attribute, header included
}

// fixup checks and restores the last two bytes of every 512-byte stride.
func fixup(rec []byte) error {
	off, count := int(le.Uint16(rec[4:])), int(le.Uint16(rec[6:]))
	if count < 2 || off < 8 || off+2*count > len(rec) || (count-1)*512 > len(rec) {
		return fmt.Errorf("mảng fixup sai (offset %d, số %d)", off, count)
	}
	usn := rec[off : off+2]
	for i := 1; i < count; i++ {
		end := i*512 - 2
		if rec[end] != usn[0] || rec[end+1] != usn[1] {
			return fmt.Errorf("fixup không khớp ở sector %d (bản ghi đang được ghi hoặc hỏng)", i)
		}
		copy(rec[end:end+2], rec[off+2*i:])
	}
	return nil
}

// attributes calls f for every attribute of a fixed-up record.
func attributes(rec []byte, f func(attribute)) error {
	off := int(le.Uint16(rec[0x14:]))
	for {
		if off+4 > len(rec) {
			return errors.New("danh sách thuộc tính vượt quá bản ghi")
		}
		kind := le.Uint32(rec[off:])
		if kind == attrEnd {
			return nil
		}
		if off+24 > len(rec) {
			return errors.New("thuộc tính bị cắt")
		}
		n := int(le.Uint32(rec[off+4:]))
		if n < 24 || n > len(rec)-off {
			return fmt.Errorf("độ dài thuộc tính %#x sai: %d", kind, n)
		}
		raw := rec[off : off+n]
		a := attribute{kind: kind, nonResident: raw[8] != 0, named: raw[9] != 0, flags: le.Uint16(raw[12:]), raw: raw}
		if a.nonResident {
			if n < 64 {
				return fmt.Errorf("thuộc tính ngoài bản ghi %#x quá ngắn: %d", kind, n)
			}
		} else {
			vlen, voff := int(le.Uint32(raw[16:])), int(le.Uint16(raw[20:]))
			if voff > n || vlen < 0 || vlen > n-voff {
				return fmt.Errorf("giá trị thuộc tính %#x vượt quá bản ghi", kind)
			}
			a.value = raw[voff : voff+vlen]
		}
		f(a)
		off += n
	}
}

// appendName appends the UTF-16LE name b as UTF-8.
func appendName(dst, b []byte) []byte {
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(le.Uint16(b[i:]))
		if utf16.IsSurrogate(r) && i+3 < len(b) {
			if d := utf16.DecodeRune(r, rune(le.Uint16(b[i+2:]))); d != utf8.RuneError {
				r, i = d, i+2
			}
		}
		dst = utf8.AppendRune(dst, r)
	}
	return dst
}

// run is one extent of a non-resident attribute, in clusters. lcn < 0 is a hole.
type run struct{ lcn, length int64 }

func parseRuns(b []byte) ([]run, error) {
	var out []run
	var lcn int64
	for len(b) > 0 && b[0] != 0 {
		ls, os := int(b[0]&0x0F), int(b[0]>>4)
		if ls == 0 || ls > 8 || os > 8 || 1+ls+os > len(b) {
			return nil, fmt.Errorf("runlist sai ở byte %#x", b[0])
		}
		var length, delta int64
		for i := ls - 1; i >= 0; i-- {
			length = length<<8 | int64(b[1+i])
		}
		for i := os - 1; i >= 0; i-- {
			delta = delta<<8 | int64(b[1+ls+i])
		}
		if os > 0 && os < 8 && b[ls+os]&0x80 != 0 {
			delta -= 1 << (8 * os)
		}
		b = b[1+ls+os:]
		if length <= 0 || length > 1<<48 {
			return nil, fmt.Errorf("runlist có đoạn dài %d", length)
		}
		if os == 0 {
			out = append(out, run{-1, length})
			continue
		}
		lcn += delta
		if lcn < 0 {
			return nil, errors.New("runlist trỏ trước đầu ổ")
		}
		out = append(out, run{lcn, length})
	}
	return out, nil
}
