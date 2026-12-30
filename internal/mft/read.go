package mft

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
)

const chunkSize = 8 << 20

// table is where the MFT of a volume lies.
type table struct {
	r                   io.ReaderAt
	cluster, recordSize int64
	size                int64 // bytes of records
	runs                []run
}

// openTable reads the boot sector and record 0, which describes the MFT itself.
// Every read is aligned to 4096 bytes or to clusters, as a raw volume requires.
func openTable(r io.ReaderAt) (*table, error) {
	boot := make([]byte, 4096)
	if _, err := r.ReadAt(boot, 0); err != nil {
		return nil, fmt.Errorf("đọc boot sector: %w", err)
	}
	if !bytes.Equal(boot[3:11], []byte("NTFS    ")) {
		return nil, fmt.Errorf("boot sector không phải NTFS (%q)", boot[3:11])
	}
	sector, spc := int64(le.Uint16(boot[0x0B:])), int64(boot[0x0D])
	if spc > 0x80 {
		spc = 1 << (256 - spc)
	}
	t := &table{r: r, cluster: sector * spc}
	if v := int8(boot[0x40]); v < 0 {
		t.recordSize = 1 << min(-int(v), 30)
	} else {
		t.recordSize = int64(v) * t.cluster
	}
	if t.cluster < 512 || t.cluster > 2<<20 || t.cluster&(t.cluster-1) != 0 || t.recordSize < 512 || t.recordSize > 64<<10 ||
		t.recordSize&(t.recordSize-1) != 0 {
		return nil, fmt.Errorf("boot sector có cluster %d byte, bản ghi %d byte: không hợp lệ", t.cluster, t.recordSize)
	}
	start := int64(le.Uint64(boot[0x30:])) * t.cluster
	buf := make([]byte, max(t.cluster, t.recordSize, 4096))
	if _, err := r.ReadAt(buf, start); err != nil {
		return nil, fmt.Errorf("đọc bản ghi 0 của MFT: %w", err)
	}
	if err := t.load(buf[:t.recordSize]); err != nil {
		return nil, err
	}
	return t, nil
}

// parseRecord checks, fixes up and walks one record.
func parseRecord(rec []byte, f func(attribute)) error {
	if string(rec[:4]) != "FILE" {
		return fmt.Errorf("không có chữ ký FILE (%q)", rec[:4])
	}
	if err := fixup(rec); err != nil {
		return err
	}
	return attributes(rec, f)
}

// runsOf decodes a non-resident attribute: its first VCN and its runs.
func runsOf(a attribute) (int64, []run, error) {
	off := int(le.Uint16(a.raw[32:]))
	if off >= len(a.raw) {
		return 0, nil, errors.New("runlist nằm ngoài thuộc tính")
	}
	runs, err := parseRuns(a.raw[off:])
	return int64(le.Uint64(a.raw[16:])), runs, err
}

// load takes the runs of the MFT from record 0, following its attribute list
// when a fragmented MFT keeps more runs in extension records.
func (t *table) load(rec0 []byte) error {
	var list []byte
	var attrErr error
	err := parseRecord(rec0, func(a attribute) {
		switch {
		case a.kind == attrData && !a.named && a.nonResident:
			vcn, runs, err := runsOf(a)
			if err != nil {
				attrErr = err
			} else if vcn == 0 {
				t.runs, t.size = runs, int64(le.Uint64(a.raw[56:])) // initialized size
			}
		case a.kind == attrList && !a.nonResident:
			list = append([]byte(nil), a.value...)
		case a.kind == attrList:
			list, attrErr = t.readValue(a)
		}
	})
	if err := errors.Join(err, attrErr); err != nil {
		return fmt.Errorf("bản ghi 0 của MFT: %w", err)
	}
	if len(t.runs) == 0 {
		return errors.New("bản ghi 0 của MFT không có $DATA")
	}
	seen := map[uint32]bool{0: true}
	// Attribute list entries are sorted by VCN, so each extension record lies in
	// the part of the table already mapped.
	for len(list) >= 26 {
		n := int(le.Uint16(list[4:]))
		if n < 26 || n > len(list) {
			return fmt.Errorf("attribute list của $MFT sai (mục dài %d)", n)
		}
		kind, named, at := le.Uint32(list), list[6] != 0, parseRef(list[16:]).index
		list = list[n:]
		if kind != attrData || named || seen[at] {
			continue
		}
		seen[at] = true
		off := int64(at) * t.recordSize
		align := max(t.cluster, 4096)
		buf := make([]byte, max(t.recordSize, align))
		if err := t.readLogical(buf, off&^(align-1)); err != nil {
			return fmt.Errorf("đọc bản ghi mở rộng %d của $MFT: %w", at, err)
		}
		var perr error
		err := parseRecord(buf[off&(align-1):][:t.recordSize], func(a attribute) {
			if a.kind == attrData && !a.named && a.nonResident {
				_, runs, err := runsOf(a)
				perr = errors.Join(perr, err)
				t.runs = append(t.runs, runs...)
			}
		})
		if err := errors.Join(err, perr); err != nil {
			return fmt.Errorf("bản ghi mở rộng %d của $MFT: %w", at, err)
		}
	}
	var clusters int64
	for _, r := range t.runs {
		clusters += r.length
	}
	if clusters*t.cluster < t.size {
		return fmt.Errorf("runlist của $MFT chỉ phủ %d/%d byte", clusters*t.cluster, t.size)
	}
	return nil
}

// readValue reads a small non-resident attribute (the attribute list).
func (t *table) readValue(a attribute) ([]byte, error) {
	size := int64(le.Uint64(a.raw[48:]))
	if size < 0 || size > 16<<20 {
		return nil, fmt.Errorf("attribute list không hợp lệ (dài %d)", size)
	}
	_, runs, err := runsOf(a)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, r := range runs {
		if r.lcn < 0 || r.length > (32<<20)/t.cluster {
			return nil, errors.New("attribute list có đoạn không hợp lệ")
		}
		b := make([]byte, r.length*t.cluster)
		if _, err := t.r.ReadAt(b, r.lcn*t.cluster); err != nil {
			return nil, fmt.Errorf("đọc attribute list: %w", err)
		}
		out = append(out, b...)
	}
	if int64(len(out)) < size {
		return nil, errors.New("attribute list ngắn hơn khai báo")
	}
	return out[:size], nil
}

// readLogical fills buf from byte off of the MFT, across its runs. off and
// len(buf) are multiples of the cluster size. Bytes past the last run are zeroed.
func (t *table) readLogical(buf []byte, off int64) error {
	var at int64
	for _, r := range t.runs {
		n := r.length * t.cluster
		if off < at+n && len(buf) > 0 {
			skip := off - at
			take := min(n-skip, int64(len(buf)))
			if r.lcn < 0 {
				clear(buf[:take])
			} else if _, err := t.r.ReadAt(buf[:take], r.lcn*t.cluster+skip); err != nil {
				return fmt.Errorf("đọc %d byte ở vị trí %d của ổ: %w", take, r.lcn*t.cluster+skip, err)
			}
			buf, off = buf[take:], off+take
		}
		at += n
	}
	clear(buf)
	return nil
}

type chunk struct {
	first uint32 // record number of buf[0]
	buf   []byte
	n     int // records
}

// stream reads the whole table in order into chunks. free recycles the buffers.
func (t *table) stream(ctx context.Context, out chan<- chunk, free <-chan []byte) error {
	records := t.size / t.recordSize
	per := chunkSize / t.recordSize
	align := max(t.cluster, 4096)
	for first := int64(0); first < records; first += per {
		var buf []byte
		select {
		case buf = <-free:
		case <-ctx.Done():
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(per, records-first)
		length := (n*t.recordSize + align - 1) &^ (align - 1) // whole clusters only
		if int64(cap(buf)) < length {
			buf = make([]byte, max(length, chunkSize))
		}
		if err := t.readLogical(buf[:length], first*t.recordSize); err != nil {
			return err
		}
		out <- chunk{uint32(first), buf[:length], int(n)}
	}
	return nil
}
