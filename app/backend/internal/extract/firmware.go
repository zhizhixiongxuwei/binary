package extract

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"os"
)

func walkAndroidBoot(ctx context.Context, filename string, maxEntries int, visit Visitor) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var header [1660]byte
	n, err := f.ReadAt(header[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if n < 44 || string(header[:8]) != "ANDROID!" {
		return errors.New("invalid Android boot image header")
	}
	le := binary.LittleEndian
	version := le.Uint32(header[40:44])
	type segment struct {
		name string
		size int64
	}
	sections := []segment{}
	var page, headerSize int64
	switch version {
	case 0, 1, 2:
		page = int64(le.Uint32(header[36:40]))
		headerSize = [...]int64{1632, 1648, 1660}[version]
		sections = append(sections, segment{"kernel", int64(le.Uint32(header[8:12]))},
			segment{"ramdisk", int64(le.Uint32(header[16:20]))}, segment{"second", int64(le.Uint32(header[24:28]))})
		if version >= 1 {
			sections = append(sections, segment{"recovery-dtbo", int64(le.Uint32(header[1632:1636]))})
		}
		if version == 2 {
			sections = append(sections, segment{"dtb", int64(le.Uint32(header[1648:1652]))})
		}
	case 3, 4:
		page = 4096
		headerSize = int64(le.Uint32(header[20:24]))
		minHeader := int64(1580)
		if version == 4 {
			minHeader = 1584
		}
		if headerSize < minHeader {
			return errors.New("invalid Android boot image header size")
		}
		sections = append(sections, segment{"kernel", int64(le.Uint32(header[8:12]))},
			segment{"ramdisk", int64(le.Uint32(header[12:16]))})
		if version == 4 {
			sections = append(sections, segment{"boot-signature", int64(le.Uint32(header[1580:1584]))})
		}
	default:
		return errors.New("unsupported Android boot image version")
	}
	if page < headerSize || int64(n) < headerSize || page > 65536 || page&(page-1) != 0 {
		return errors.New("invalid Android boot image page or header size")
	}
	offset := page
	id := 0
	for _, part := range sections {
		if part.size == 0 {
			continue
		}
		id++
		if id > maxEntries || offset > info.Size() || part.size > info.Size()-offset {
			return errors.New("Android boot image component exceeds file or entry limit")
		}
		if part.name == "recovery-dtbo" && le.Uint64(header[1636:1644]) != uint64(offset) {
			return errors.New("inconsistent Android recovery DTBO offset")
		}
		if err := call(ctx, visit, Entry{Ordinal: id, Name: part.name, Size: part.size, Regular: true},
			io.NewSectionReader(f, offset, part.size)); err != nil {
			return err
		}
		offset += (part.size + page - 1) &^ (page - 1)
	}
	if id == 0 {
		return errors.New("Android boot image contains no components")
	}
	return nil
}

func walkLinuxKernel(ctx context.Context, filename string, visit Visitor) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var header [0x250]byte
	n, err := f.ReadAt(header[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	le := binary.LittleEndian
	if n == len(header) && string(header[0x202:0x206]) == "HdrS" && le.Uint16(header[0x206:0x208]) >= 0x208 {
		setup := int64(header[0x1f1])
		if setup == 0 {
			setup = 4
		}
		offset := (setup+1)*512 + int64(le.Uint32(header[0x248:0x24c]))
		length := int64(le.Uint32(header[0x24c:0x250]))
		if length < 1 || offset > info.Size() || length > info.Size()-offset {
			return errors.New("invalid Linux boot payload region")
		}
		return call(ctx, visit, Entry{Ordinal: 1, Name: "kernel-payload", Size: length, Regular: true},
			io.NewSectionReader(f, offset, length))
	}
	return errors.New("this Linux kernel image has no supported embedded payload descriptor")
}

func walkAndroidSparse(ctx context.Context, filename string, visit Visitor) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	var header [28]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return err
	}
	le := binary.LittleEndian
	fileHeader := int64(le.Uint16(header[8:10]))
	chunkHeader := int(le.Uint16(header[10:12]))
	blockSize := uint64(le.Uint32(header[12:16]))
	blocks := uint64(le.Uint32(header[16:20]))
	chunks := le.Uint32(header[20:24])
	if le.Uint32(header[:4]) != 0xed26ff3a || le.Uint16(header[4:6]) != 1 ||
		fileHeader < 28 || fileHeader > 4096 || chunkHeader < 12 || chunkHeader > 4096 ||
		blockSize == 0 || blockSize%4 != 0 || blocks == 0 || blocks > math.MaxInt64/blockSize ||
		chunks == 0 || chunks > 1_000_000 {
		return errors.New("invalid Android sparse image header")
	}
	if _, err := f.Seek(fileHeader, io.SeekStart); err != nil {
		return err
	}
	size := int64(blocks * blockSize)
	r := &sparseReader{source: bufio.NewReader(f), header: make([]byte, chunkHeader), blockSize: int64(blockSize),
		chunks: chunks, total: size, expectedCRC: le.Uint32(header[24:28]), checksum: crc32.NewIEEE()}
	return call(ctx, visit, Entry{Ordinal: 1, Name: "partition.img", Size: size, Regular: true}, r)
}

type sparseReader struct {
	source      *bufio.Reader
	header      []byte
	blockSize   int64
	chunks      uint32
	total       int64
	remaining   int64
	chunkType   uint16
	fill        [4]byte
	fillOffset  int
	checksum    hash.Hash32
	expectedCRC uint32
}

func (s *sparseReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	for s.remaining == 0 {
		if s.chunks == 0 {
			if s.total != 0 || s.expectedCRC != 0 && s.expectedCRC != s.checksum.Sum32() {
				return 0, errors.New("Android sparse image size or checksum mismatch")
			}
			if _, err := s.source.Peek(1); !errors.Is(err, io.EOF) {
				return 0, errors.New("Android sparse image has trailing data")
			}
			return 0, io.EOF
		}
		if err := s.nextChunk(); err != nil {
			return 0, err
		}
	}
	dst = dst[:min(int64(len(dst)), s.remaining)]
	n := len(dst)
	if s.chunkType == 0xcac1 {
		count, err := io.ReadFull(s.source, dst)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return count, err
		}
	} else {
		for i := range dst {
			dst[i] = s.fill[(s.fillOffset+i)%4]
		}
		s.fillOffset = (s.fillOffset + n) % 4
	}
	_, _ = s.checksum.Write(dst)
	s.remaining -= int64(n)
	s.total -= int64(n)
	return n, nil
}

func (s *sparseReader) nextChunk() error {
	if _, err := io.ReadFull(s.source, s.header); err != nil {
		return fmt.Errorf("read Android sparse chunk header: %w", err)
	}
	s.chunks--
	le := binary.LittleEndian
	s.chunkType = le.Uint16(s.header[:2])
	blocks := int64(le.Uint32(s.header[4:8]))
	size := int64(le.Uint32(s.header[8:12])) - int64(len(s.header))
	if blocks > s.total/s.blockSize {
		return errors.New("Android sparse chunk exceeds image boundary")
	}
	s.remaining = blocks * s.blockSize
	s.fill = [4]byte{}
	s.fillOffset = 0
	switch s.chunkType {
	case 0xcac1:
		if size == s.remaining {
			return nil
		}
	case 0xcac2:
		if size == 4 {
			_, err := io.ReadFull(s.source, s.fill[:])
			if err != nil {
				return fmt.Errorf("read Android sparse fill: %w", err)
			}
			return nil
		}
	case 0xcac3:
		if size == 0 {
			return nil
		}
	case 0xcac4:
		if s.remaining == 0 && size == 4 {
			if _, err := io.ReadFull(s.source, s.fill[:]); err != nil {
				return fmt.Errorf("read Android sparse CRC: %w", err)
			}
			if le.Uint32(s.fill[:]) == s.checksum.Sum32() {
				return nil
			}
		}
	}
	return errors.New("invalid Android sparse chunk")
}

func walkAndroidVendorBoot(ctx context.Context, filename string, maxEntries int, visit Visitor) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var header [2128]byte
	n, readErr := f.ReadAt(header[:], 0)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return readErr
	}
	if n < 2112 || string(header[:8]) != "VNDRBOOT" {
		return errors.New("invalid Android vendor boot header")
	}
	le := binary.LittleEndian
	version := le.Uint32(header[8:12])
	page := int64(le.Uint32(header[12:16]))
	headerSize := int64(le.Uint32(header[2096:2100]))
	if (version != 3 && version != 4) || headerSize < 2112 || (version == 4 && headerSize < 2128) ||
		page < headerSize || page > 65536 || page&(page-1) != 0 || int64(n) < headerSize {
		return errors.New("unsupported Android vendor boot header or page size")
	}
	ramdiskSize := int64(le.Uint32(header[24:28]))
	dtbSize := int64(le.Uint32(header[2100:2104]))
	rounded := func(size int64) int64 { return (size + page - 1) &^ (page - 1) }
	dtbOffset := page + rounded(ramdiskSize)
	ordinal := 0
	publish := func(name string, off, length int64) error {
		if length == 0 {
			return nil
		}
		ordinal++
		if off > info.Size() || length > info.Size()-off || ordinal > maxEntries {
			return errors.New("Android vendor boot component exceeds file or entry limit")
		}
		return call(ctx, visit, Entry{Ordinal: ordinal, Name: name, Size: length, Regular: true}, io.NewSectionReader(f, off, length))
	}
	if version == 3 {
		if err := publish("vendor-ramdisk", page, ramdiskSize); err != nil {
			return err
		}
		return publish("dtb", dtbOffset, dtbSize)
	}
	tableOffset := dtbOffset + rounded(dtbSize)
	tableSize := int64(le.Uint32(header[2112:2116]))
	items := int64(le.Uint32(header[2116:2120]))
	entrySize := int64(le.Uint32(header[2120:2124]))
	if items > int64(maxEntries) || items != 0 && (entrySize < 108 || tableSize < items*entrySize) ||
		tableSize > 0 && (tableOffset > info.Size() || tableSize > info.Size()-tableOffset) {
		return errors.New("invalid Android vendor ramdisk table")
	}
	if items == 0 {
		if err := publish("vendor-ramdisk", page, ramdiskSize); err != nil {
			return err
		}
	}
	for number := int64(0); number < items; number++ {
		var item [8]byte
		if _, err := f.ReadAt(item[:], tableOffset+number*entrySize); err != nil {
			return err
		}
		size, offset := int64(le.Uint32(item[:4])), int64(le.Uint32(item[4:]))
		if offset > ramdiskSize || size > ramdiskSize-offset {
			return errors.New("Android vendor ramdisk exceeds its data region")
		}
		if err := publish(fmt.Sprintf("vendor-ramdisk-%d", number), page+offset, size); err != nil {
			return err
		}
	}
	if err := publish("dtb", dtbOffset, dtbSize); err != nil {
		return err
	}
	return publish("bootconfig", tableOffset+rounded(tableSize), int64(le.Uint32(header[2124:2128])))
}
