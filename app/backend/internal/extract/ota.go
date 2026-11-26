package extract

import (
	"bytes"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"regexp"
	"sort"

	"github.com/ulikunitz/xz"
	"google.golang.org/protobuf/encoding/protowire"
)

var ErrOTABaselineRequired = errors.New("incremental OTA requires the original partition baseline")
var otaPartitionName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

type otaExtent struct{ start, blocks uint64 }

type otaOperation struct {
	kind, offset, length uint64
	segments             []otaExtent
}

type otaPartition struct {
	name       string
	size       uint64
	digest     []byte
	operations []otaOperation
}

func walkOTAPayload(ctx context.Context, filename string, maxEntries int, visit Visitor) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	var header [24]byte
	if _, err := io.ReadFull(f, header[:]); err != nil {
		return err
	}
	be := binary.BigEndian
	length := be.Uint64(header[12:20])
	signature := uint64(be.Uint32(header[20:24]))
	if string(header[:4]) != "CrAU" || be.Uint64(header[4:12]) != 2 || length < 1 || length > 16<<20 ||
		length+signature+24 > uint64(info.Size()) {
		return errors.New("unsupported or invalid Android OTA payload header")
	}
	manifest := make([]byte, length)
	if _, err := io.ReadFull(f, manifest); err != nil {
		return err
	}
	blockSize := uint64(4096)
	base := int64(24 + length + signature)
	dataSize := uint64(info.Size() - base)
	partitions := []otaPartition{}
	if err := protoFields(manifest, func(field protowire.Number, number uint64, body []byte) error {
		switch field {
		case 3:
			blockSize = number
		case 4:
			if number > dataSize {
				return errors.New("invalid OTA data signature offset")
			}
			dataSize = number
		case 12:
			if number != 0 {
				return ErrOTABaselineRequired
			}
		case 13:
			if len(partitions) >= maxEntries {
				return errors.New("OTA partition limit")
			}
			partition, err := parseOTAPartition(body)
			if err != nil {
				return err
			}
			partitions = append(partitions, partition)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(partitions) == 0 || blockSize < 512 || blockSize > 64<<10 || blockSize&(blockSize-1) != 0 {
		return errors.New("invalid OTA partitions or block size")
	}
	seen := make(map[string]bool)
	for i, partition := range partitions {
		if seen[partition.name] {
			return errors.New("duplicate OTA partition")
		}
		seen[partition.name] = true
		reader, err := partition.reader(f, base, dataSize, blockSize)
		if err != nil {
			return err
		}
		if err := call(ctx, visit, Entry{Ordinal: i + 1, Name: partition.name + ".img", Size: int64(partition.size), Regular: true}, reader); err != nil {
			return err
		}
	}
	return nil
}

func parseOTAPartition(raw []byte) (otaPartition, error) {
	var p otaPartition
	err := protoFields(raw, func(field protowire.Number, number uint64, body []byte) error {
		switch field {
		case 1:
			p.name = string(body)
		case 6:
			return ErrOTABaselineRequired
		case 7:
			return protoFields(body, func(field protowire.Number, number uint64, body []byte) error {
				switch field {
				case 1:
					p.size = number
				case 2:
					p.digest = body
				}
				return nil
			})
		case 8:
			if len(p.operations) >= 30000 {
				return errors.New("OTA operation count exceeds limit")
			}
			op := otaOperation{kind: ^uint64(0)}
			err := protoFields(body, func(field protowire.Number, number uint64, body []byte) error {
				switch field {
				case 1:
					op.kind = number
				case 2:
					op.offset = number
				case 3:
					op.length = number
				case 4:
					return ErrOTABaselineRequired
				case 6:
					if len(op.segments) >= 256 {
						return errors.New("OTA extents exceed limit")
					}
					var extent otaExtent
					if err := protoFields(body, func(field protowire.Number, number uint64, _ []byte) error {
						switch field {
						case 1:
							extent.start = number
						case 2:
							extent.blocks = number
						}
						return nil
					}); err != nil {
						return err
					}
					op.segments = append(op.segments, extent)
				}
				return nil
			})
			if err != nil {
				return err
			}
			if len(op.segments) == 0 {
				return errors.New("OTA operation has no destination")
			}
			p.operations = append(p.operations, op)
		}
		return nil
	})
	if err != nil {
		return p, err
	}
	if !otaPartitionName.MatchString(p.name) || p.size == 0 || p.size > 16<<30 ||
		len(p.digest) != 0 && len(p.digest) != sha256.Size || len(p.operations) == 0 {
		return p, errors.New("invalid OTA partition descriptor")
	}
	return p, nil
}

func (p otaPartition) reader(f *os.File, base int64, dataSize, blockSize uint64) (io.Reader, error) {
	sort.Slice(p.operations, func(i, j int) bool { return p.operations[i].segments[0].start < p.operations[j].segments[0].start })
	var readers []io.Reader
	var cursor uint64
	for _, op := range p.operations {
		first := op.segments[0].start
		next := first
		for _, segment := range op.segments {
			if segment.start != next || segment.blocks == 0 || segment.blocks > p.size/blockSize || next > p.size/blockSize-segment.blocks {
				return nil, errors.New("unsupported disjoint or invalid OTA operation extents")
			}
			next += segment.blocks
		}
		start, end := first*blockSize, next*blockSize
		if start < cursor || end > p.size || op.offset > dataSize || op.length > dataSize-op.offset {
			return nil, errors.New("OTA operation exceeds partition or data bounds")
		}
		if start > cursor {
			readers = append(readers, io.LimitReader(zeroes{}, int64(start-cursor)))
		}
		section := io.NewSectionReader(f, base+int64(op.offset), int64(op.length))
		readers = append(readers, &otaOperationReader{typeID: op.kind, source: section, expected: int64(end - start), blockSize: int64(blockSize)})
		cursor = end
	}
	if cursor < p.size {
		readers = append(readers, io.LimitReader(zeroes{}, int64(p.size-cursor)))
	}
	return &otaHashReader{source: io.MultiReader(readers...), digest: p.digest, hash: sha256.New()}, nil
}

type zeroes struct{}

func (zeroes) Read(dst []byte) (int, error) { clear(dst); return len(dst), nil }

type otaOperationReader struct {
	typeID    uint64
	source    *io.SectionReader
	expected  int64
	blockSize int64
	reader    io.Reader
	produced  int64
}

func (r *otaOperationReader) Read(dst []byte) (int, error) {
	if r.reader == nil {
		switch r.typeID {
		case 0:
			r.reader = r.source
		case 1:
			r.reader = bzip2.NewReader(r.source)
		case 6, 7:
			if r.source.Size() != 0 {
				return 0, errors.New("OTA zero/discard operation has data")
			}
			r.reader = io.LimitReader(zeroes{}, r.expected)
		case 8:
			config := xz.ReaderConfig{DictCap: 64 << 20}
			reader, err := config.NewReader(r.source)
			if err != nil {
				return 0, err
			}
			r.reader = reader
		default:
			return 0, ErrOTABaselineRequired
		}
	}
	remaining := r.expected - r.produced
	if remaining == 0 {
		var extra [1]byte
		if n, err := r.reader.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
			return 0, errors.New("OTA operation output exceeds declared extent")
		}
		return 0, io.EOF
	}
	dst = dst[:min(int64(len(dst)), remaining)]
	n, err := r.reader.Read(dst)
	r.produced += int64(n)
	if errors.Is(err, io.EOF) && r.produced < r.expected {
		// The AOSP replacement operation permits up to one block of padding.
		if r.expected-r.produced >= r.blockSize {
			return n, errors.New("OTA operation data is shorter than the declared extent")
		}
		r.reader = io.LimitReader(zeroes{}, r.expected-r.produced)
		return n, nil
	}
	return n, err
}

type otaHashReader struct {
	source io.Reader
	hash   hash.Hash
	digest []byte
}

func (r *otaHashReader) Read(dst []byte) (int, error) {
	n, err := r.source.Read(dst)
	_, _ = r.hash.Write(dst[:n])
	if errors.Is(err, io.EOF) && len(r.digest) > 0 && !bytes.Equal(r.hash.Sum(nil), r.digest) {
		return n, errors.New("OTA partition digest mismatch")
	}
	return n, err
}

func protoFields(raw []byte, visit func(protowire.Number, uint64, []byte) error) error {
	for len(raw) != 0 {
		field, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return protowire.ParseError(n)
		}
		raw = raw[n:]
		var number uint64
		var body []byte
		switch kind {
		case protowire.VarintType:
			number, n = protowire.ConsumeVarint(raw)
		case protowire.BytesType:
			body, n = protowire.ConsumeBytes(raw)
		case protowire.Fixed32Type, protowire.Fixed64Type:
			n = protowire.ConsumeFieldValue(field, kind, raw)
		default:
			return fmt.Errorf("unsupported OTA protobuf field")
		}
		if n < 0 {
			return protowire.ParseError(n)
		}
		if err := visit(field, number, body); err != nil {
			return err
		}
		raw = raw[n:]
	}
	return nil
}
