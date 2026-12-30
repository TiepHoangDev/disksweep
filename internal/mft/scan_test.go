package mft

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"disksweep/internal/scan"
)

const (
	testCluster = 4096
	testRecord  = 1024
)

func refBytes(index uint32, seq uint16) uint64 { return uint64(index) | uint64(seq)<<48 }

func attr(kind uint32, header int, body []byte, fill func(a []byte)) []byte {
	a := make([]byte, (header+len(body)+7)&^7)
	le.PutUint32(a, kind)
	le.PutUint32(a[4:], uint32(len(a)))
	copy(a[header:], body)
	fill(a)
	return a
}

func resident(kind uint32, value []byte) []byte {
	return attr(kind, 24, value, func(a []byte) {
		le.PutUint32(a[16:], uint32(len(value)))
		le.PutUint16(a[20:], 24)
	})
}

// nonResident builds a $DATA attribute; onDisk >= 0 marks the stream sparse.
func nonResident(vcn int, runlist []byte, size, onDisk int64) []byte {
	return attr(attrData, 72, runlist, func(a []byte) {
		a[8] = 1
		le.PutUint64(a[16:], uint64(vcn))
		le.PutUint16(a[32:], 72)
		le.PutUint64(a[48:], uint64(size))
		le.PutUint64(a[56:], uint64(size))
		if onDisk >= 0 {
			le.PutUint16(a[12:], dataSparse)
			le.PutUint64(a[64:], uint64(onDisk))
		}
	})
}

func fileName(parent uint32, seq uint16, ns byte, text string) []byte {
	u := utf16.Encode([]rune(text))
	v := make([]byte, 66+2*len(u))
	le.PutUint64(v, refBytes(parent, seq))
	v[64], v[65] = byte(len(u)), ns
	for i, c := range u {
		le.PutUint16(v[66+2*i:], c)
	}
	return resident(attrFileName, v)
}

func reparse(tag uint32) []byte {
	v := make([]byte, 8)
	le.PutUint32(v, tag)
	return resident(attrReparse, v)
}

func build(flags uint16, seq uint16, base uint64, attrs ...[]byte) []byte {
	b := make([]byte, testRecord)
	copy(b, "FILE")
	le.PutUint16(b[4:], 0x30)
	le.PutUint16(b[6:], 3)
	le.PutUint16(b[0x10:], seq)
	le.PutUint16(b[0x14:], 0x38)
	le.PutUint16(b[0x16:], flags)
	le.PutUint64(b[0x20:], base)
	off := 0x38
	for _, a := range attrs {
		off += copy(b[off:], a)
	}
	le.PutUint32(b[off:], attrEnd)
	le.PutUint16(b[0x30:], 7) // update sequence number
	for i := 1; i <= 2; i++ {
		end := i*512 - 2
		copy(b[0x30+2*i:0x32+2*i], b[end:end+2])
		le.PutUint16(b[end:], 7)
	}
	return b
}

const dir, file = flagInUse | flagDir, flagInUse

// testVolume lays out a boot sector and a fragmented MFT of 64 records, whose second
// run is described by extension record 15 through record 0's attribute list.
func testVolume(records map[int][]byte) []byte {
	img := make([]byte, 32*testCluster)
	copy(img[3:], "NTFS    ")
	le.PutUint16(img[0x0B:], 512)
	img[0x0D] = 8
	le.PutUint64(img[0x30:], 4)
	img[0x40] = 0xF6 // 2^10 byte records

	list := make([]byte, 64)
	for i, at := range []uint32{0, 15} {
		e := list[32*i:]
		le.PutUint32(e, attrData)
		le.PutUint16(e[4:], 32)
		le.PutUint64(e[16:], refBytes(at, 1))
	}
	records[0] = build(file, 1, 0, resident(attrList, list), nonResident(0, []byte{0x11, 8, 4, 0}, 64*testRecord, -1))
	records[15] = build(file, 1, refBytes(0, 1), nonResident(8, []byte{0x11, 8, 20, 0}, 0, -1))
	for i, r := range records {
		start := 4*testCluster + i*testRecord
		if i >= 32 {
			start = 20*testCluster + (i-32)*testRecord
		}
		copy(img[start:], r)
	}
	return img
}

func sample() map[int][]byte {
	const big = 60 << 20
	std := make([]byte, 48)
	le.PutUint64(std[8:], 133000000000000000)
	gone := uint64(0)
	return map[int][]byte{
		rootIndex: build(dir, 5, gone, fileName(5, 5, 3, ".")),
		11:        build(dir, 11, gone, fileName(5, 5, 3, "$Extend")),
		24:        build(dir, 1, gone, fileName(5, 5, 1, "Thư mục")),
		// A DOS alias comes first and must lose to the Win32 name.
		25: build(file, 1, gone, resident(attrStandard, std), fileName(24, 1, nsDOS, "LONGNA~1.TXT"),
			fileName(24, 1, 1, "long name.txt"), resident(attrData, []byte("hello"))),
		26: build(file, 1, gone, fileName(24, 1, 1, "big.bin"), nonResident(0, []byte{0}, big, -1)),
		// Hard link: two names, one size.
		27: build(file, 1, gone, fileName(5, 5, 1, "linked"), fileName(24, 1, 1, "linked too"), nonResident(0, []byte{0}, 1000, -1)),
		// The data lives in extension record 40, in the second run of the MFT.
		28: build(file, 3, gone, resident(attrList, nil), fileName(5, 5, 1, "split.dat")),
		40: build(file, 1, refBytes(28, 3), nonResident(0, []byte{0}, 2000, -1)),
		29: build(file, 1, gone, fileName(5, 5, 1, "sparse.vhdx"), nonResident(0, []byte{0}, big, 4096)),
		// A junction and a file behind nothing: neither followed nor counted.
		30: build(dir, 1, gone, fileName(5, 5, 1, "junction"), reparse(0xA0000003)),
		31: build(file, 1, gone, fileName(5, 5, 1, "compact.exe"), reparse(tagWOF), nonResident(0, []byte{0}, 300, 100)),
		// Parent record 50 is not in use.
		32: build(file, 1, gone, fileName(50, 1, 1, "lost"), resident(attrData, make([]byte, 7))),
		// The parent's record was reused since (other sequence number).
		33: build(dir, 1, gone, fileName(24, 9, 1, "lost folder")),
		34: build(file, 1, gone, fileName(33, 1, 1, "inside"), resident(attrData, make([]byte, 3))),
		35: build(0, 1, gone, fileName(5, 5, 1, "deleted"), resident(attrData, make([]byte, 99))),
		36: build(file, 1, gone, fileName(11, 11, 1, "$UsnJrnl"), nonResident(0, []byte{0}, 500, -1)),
		37: build(dir, 1, gone, fileName(24, 1, 1, "node_modules")),
		// Transaction logs live in folders under $Extend: metadata, not lost files.
		38: build(dir, 1, gone, fileName(11, 11, 1, "$RmMetadata")),
		39: build(file, 1, gone, fileName(38, 1, 1, "$TxfLog"), nonResident(0, []byte{0}, 700, -1)),
	}
}

func TestScan(t *testing.T) {
	res, err := Scan(context.Background(), bytes.NewReader(testVolume(sample())), Options{Name: `X:\`})
	if err != nil {
		t.Fatal(err)
	}
	if res.Corrupt != 0 {
		t.Fatal(res.CorruptSamples)
	}
	root := res.Tree
	got := map[string][2]int64{}
	var walk func(string, *scan.Node)
	walk = func(path string, n *scan.Node) {
		got[path] = [2]int64{n.Size, n.Files}
		for _, c := range n.Children {
			walk(path+"/"+c.Name, c)
		}
	}
	walk("", root)
	const big = 60 << 20
	sub := int64(5 + big)                 // long name.txt and big.bin
	top := sub + 1000 + 2000 + 4096 + 300 // hard link once, split, sparse, WOF real size
	want := map[string][2]int64{
		"":                      {top + 10, 8},
		"/Thư mục":              {sub, 2},
		"/Thư mục/node_modules": {0, 0},
		"/" + Orphans:           {10, 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tree\n got %v\nwant %v", got, want)
	}
	if res.Links != 1 || res.HardlinkFiles != 1 || res.HardlinkBytes != 1000 || res.Orphans != 2 || res.OrphanBytes != 10 ||
		res.MetaBytes != 64*testRecord+500+700 {
		t.Errorf("result %+v", *res)
	}
	folder := child(root, "Thư mục")
	if folder == nil {
		t.Fatal("folder not found")
	}
	if len(folder.Big) != 1 || folder.Big[0].Name != "big.bin" || folder.Newest.IsZero() {
		t.Errorf("big %+v newest %v", folder.Big, folder.Newest)
	}
	for _, c := range root.Children {
		if virtual := c.Flags&scan.Virtual != 0; virtual != (c.Name == Orphans) {
			t.Errorf("%s: virtual=%v", c.Name, virtual)
		}
	}
}

func TestEveryName(t *testing.T) {
	res, err := Scan(context.Background(), bytes.NewReader(testVolume(sample())), Options{Name: `X:\`, EveryName: true})
	if err != nil {
		t.Fatal(err)
	}
	folder := child(res.Tree, "Thư mục")
	if folder == nil || folder.Files != 3 || folder.Size != 5+60<<20+1000 || res.Tree.Files != 9 || res.HardlinkFiles != 1 {
		t.Fatalf("folder %+v, root files %d", folder, res.Tree.Files)
	}
}

func TestCorruptRecord(t *testing.T) {
	records := sample()
	records[25][510] ^= 0xFF // a torn write
	res, err := Scan(context.Background(), bytes.NewReader(testVolume(records)), Options{Name: `X:\`})
	if err != nil {
		t.Fatal(err)
	}
	if res.Corrupt != 1 || !strings.Contains(res.CorruptSamples[0], "25") {
		t.Fatal(res.Corrupt, res.CorruptSamples)
	}
}

func TestNotNTFS(t *testing.T) {
	if _, err := Scan(context.Background(), bytes.NewReader(make([]byte, 8192)), Options{}); err == nil ||
		!strings.Contains(err.Error(), "NTFS") {
		t.Fatal(err)
	}
}

func TestParseRuns(t *testing.T) {
	// 8 clusters at 100, a hole of 4, then 2 clusters 50 before the first run.
	got, err := parseRuns([]byte{0x11, 8, 100, 0x01, 4, 0x11, 2, 0xCE, 0})
	want := []run{{100, 8}, {-1, 4}, {50, 2}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal(got, err)
	}
	for _, bad := range [][]byte{{0x10, 1}, {0x11, 8}, {0x11, 1, 0xF0}, {0x11, 0, 1}} {
		if _, err := parseRuns(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

// child is scan.Find for one level, without the host's path separator.
func child(n *scan.Node, name string) *scan.Node {
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}
