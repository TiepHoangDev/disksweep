package mft

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"disksweep/internal/scan"
)

// Orphans is the name of the row that stands for files whose parent folder is gone.
const Orphans = "(không xác định thư mục cha)"

// Options of one scan.
type Options struct {
	Name     string         // name of the root node, e.g. `C:\`
	Progress *scan.Progress // may be nil
	// EveryName counts a hard linked file in each folder that names it, as the
	// walker does. It serves to check one scanner against the other.
	EveryName bool
	OnPanic   func(where string, v any, stack []byte)
}

// Result is the tree of a volume and what the table says beyond it.
type Result struct {
	Tree           *scan.Node
	Records        int
	Corrupt        int // records skipped because they could not be parsed
	CorruptSamples []string
	Links          int // reparse points left out, as the walker does
	Orphans        int
	OrphanBytes    int64
	MetaBytes      int64 // $MFT, $LogFile and the other metafiles, not in the tree
	HardlinkFiles  int   // extra names of hard linked files
	HardlinkBytes  int64 // what counting every name would add
	Read, Total    time.Duration
}

// name is one directory entry of a record.
type name struct {
	parent ref
	name   string
}

type record struct {
	name    name
	links   []name // further names of a hard linked file
	size    int64  // length of the unnamed stream
	onDisk  int64  // allocated bytes of a sparse or compressed stream, else -1
	mtime   int64  // FILETIME
	tag     uint32 // reparse tag
	seq     uint16
	inUse   bool
	dir     bool
	reparse bool
	hasData bool
}

// span is one name of a record, kept as offsets into the chunk's name buffer.
type span struct {
	parent   ref
	from, to int
}

// part is what one record contributes.
type part struct {
	index, base ref
	rec         record
	names       []span
}

type parser struct {
	recordSize int
	records    []record

	mu      sync.Mutex
	ext     []part // extension records, merged at the end
	corrupt int
	samples []string
}

func (p *parser) bad(index uint32, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.corrupt++
	if len(p.samples) < 10 {
		p.samples = append(p.samples, fmt.Sprintf("bản ghi %d: %v", index, err))
	}
}

// read takes what one in-use record says, appending its names to arena.
func read(b []byte, index uint32, arena *[]byte, spans *[]span) (part, error) {
	x := part{index: ref{index, le.Uint16(b[0x10:])}, base: parseRef(b[0x20:])}
	x.rec = record{seq: x.index.seq, inUse: true, dir: le.Uint16(b[0x16:])&flagDir != 0, onDisk: -1}
	from := len(*spans)
	var nameTag uint32
	err := attributes(b, func(a attribute) {
		switch a.kind {
		case attrStandard:
			if len(a.value) >= 36 {
				x.rec.mtime = int64(le.Uint64(a.value[8:]))
			}
		case attrFileName:
			v := a.value
			// The DOS 8.3 name is an alias of the Win32 one, not a second link.
			if len(v) < 66 || len(v) < 66+2*int(v[64]) || v[65] == nsDOS {
				return
			}
			if le.Uint32(v[0x38:])&fileAttrReparse != 0 {
				nameTag = le.Uint32(v[0x3C:])
			}
			start := len(*arena)
			*arena = appendName(*arena, v[66:66+2*int(v[64])])
			*spans = append(*spans, span{parseRef(v), start, len(*arena)})
		case attrData:
			if a.named {
				return
			}
			if !a.nonResident {
				x.rec.size, x.rec.hasData = int64(len(a.value)), true
				return
			}
			if le.Uint64(a.raw[16:]) != 0 {
				return // a later fragment: the sizes are in the first one
			}
			x.rec.size, x.rec.hasData = int64(le.Uint64(a.raw[48:])), true
			if a.flags&(dataCompressed|dataSparse) != 0 && len(a.raw) >= 72 {
				x.rec.onDisk = int64(le.Uint64(a.raw[64:]))
			}
		case attrReparse:
			x.rec.reparse = true
			if !a.nonResident && len(a.value) >= 4 {
				x.rec.tag = le.Uint32(a.value)
			}
		}
	})
	if err != nil {
		*spans = (*spans)[:from]
		return x, err
	}
	// The copy of the tag in the name is used when the reparse data is elsewhere.
	if x.rec.tag == 0 && nameTag != 0 {
		x.rec.reparse, x.rec.tag = true, nameTag
	}
	x.names = (*spans)[from:len(*spans):len(*spans)]
	return x, nil
}

func (x part) extension() bool { return x.base != (ref{}) }

// chunk parses one chunk. Each base record is written only by its own chunk.
func (p *parser) chunk(c chunk, progress *scan.Progress) {
	arena := make([]byte, 0, c.n*24)
	spans := make([]span, 0, c.n*2)
	parts := make([]part, 0, c.n)
	for i := range c.n {
		index := c.first + uint32(i)
		b := c.buf[i*p.recordSize : (i+1)*p.recordSize]
		if string(b[:4]) != "FILE" {
			if string(b[:4]) == "BAAD" {
				p.bad(index, errors.New("bản ghi BAAD"))
			}
			continue // never used
		}
		if le.Uint16(b[0x16:])&flagInUse == 0 {
			continue
		}
		if err := fixup(b); err != nil {
			p.bad(index, err)
			continue
		}
		x, err := read(b, index, &arena, &spans)
		if err != nil {
			p.bad(index, err)
			continue
		}
		parts = append(parts, x)
	}
	text := string(arena) // one allocation for all names of the chunk
	var ext []part
	var files, bytes int64
	for _, x := range parts {
		var r *record
		if x.extension() {
			r = &x.rec
		} else {
			r = &p.records[x.index.index]
			*r = x.rec
			if !r.dir {
				files++
				bytes += r.length()
			}
		}
		for _, s := range x.names {
			r.addName(name{s.parent, text[s.from:s.to]})
		}
		if x.extension() {
			x.names = nil
			ext = append(ext, x)
		}
	}
	if len(ext) > 0 {
		p.mu.Lock()
		p.ext = append(p.ext, ext...)
		p.mu.Unlock()
	}
	if progress != nil {
		progress.Files.Add(files)
		progress.Bytes.Add(bytes)
	}
}

func (r *record) addName(n name) {
	if r.name.name == "" {
		r.name = n
	} else {
		r.links = append(r.links, n)
	}
}

// length is what the walker would report for the file.
func (r *record) length() int64 {
	// WOF (CompactOS) files look like ordinary files to Windows.
	if r.onDisk >= 0 && !(r.reparse && r.tag == tagWOF) {
		return r.onDisk
	}
	return r.size
}

// skip reports the reparse points the walker does not follow or count.
func (r *record) skip() bool {
	return r.reparse && r.tag != tagWOF && r.tag != tagDedup && r.tag != tagUnix
}

// merge adds what extension records hold to their base records.
func (p *parser) merge() {
	for _, x := range p.ext {
		i := x.base.index
		if int64(i) >= int64(len(p.records)) || !p.records[i].inUse || (x.base.seq != 0 && p.records[i].seq != x.base.seq) {
			continue
		}
		r, e := &p.records[i], &x.rec
		if e.name.name != "" {
			r.addName(e.name)
			for _, n := range e.links {
				r.addName(n)
			}
		}
		if e.hasData {
			r.size, r.onDisk, r.hasData = e.size, e.onDisk, true
		}
		if e.reparse {
			r.reparse, r.tag = true, e.tag
		}
		if r.mtime == 0 {
			r.mtime = e.mtime
		}
	}
}

// Scan reads the MFT of the NTFS volume r.
func Scan(ctx context.Context, r io.ReaderAt, o Options) (*Result, error) {
	start := time.Now()
	t, err := openTable(r)
	if err != nil {
		return nil, err
	}
	count := t.size / t.recordSize
	if count <= firstUserRecord || count > 1<<27 {
		return nil, fmt.Errorf("số bản ghi MFT bất thường: %d", count)
	}
	p := &parser{recordSize: int(t.recordSize), records: make([]record, count)}

	workers := runtime.NumCPU()
	chunks := make(chan chunk, workers)
	free := make(chan []byte, workers+2)
	for range cap(free) {
		free <- nil
	}
	var wg sync.WaitGroup
	var panicked sync.Once
	var panicErr error
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range chunks {
				func() {
					defer func() {
						if v := recover(); v != nil {
							panicked.Do(func() { panicErr = fmt.Errorf("lỗi nội bộ khi đọc MFT: %v", v) })
							if o.OnPanic != nil {
								o.OnPanic("đọc MFT", v, debug.Stack())
							}
						}
						free <- c.buf
					}()
					p.chunk(c, o.Progress)
				}()
			}
		}()
	}
	err = t.stream(ctx, chunks, free)
	read := time.Since(start)
	close(chunks)
	wg.Wait()
	if err := errors.Join(err, panicErr); err != nil {
		return nil, err
	}
	p.merge()
	res, err := p.build(o.Name, o.EveryName)
	if err != nil {
		return nil, err
	}
	res.Records, res.Corrupt, res.CorruptSamples = int(count), p.corrupt, p.samples
	if res.Corrupt > 100 && res.Corrupt > res.Records/100 {
		return nil, fmt.Errorf("quá nhiều bản ghi MFT không đọc được (%d/%d), ví dụ %s", res.Corrupt, res.Records,
			strings.Join(res.CorruptSamples, "; "))
	}
	res.Read, res.Total = read, time.Since(start)
	if o.Progress != nil {
		o.Progress.Files.Store(res.Tree.Files)
		o.Progress.Bytes.Store(res.Tree.Size)
	}
	return res, nil
}
