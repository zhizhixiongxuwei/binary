package extract

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"
)

type ubiBlock struct {
	offset, size int64
	sequence     uint64
}

func walkUBI(ctx context.Context, filename string, maxEntries int, visit Visitor) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	eraseBlock := ubiEraseBlock(f, size)
	if eraseBlock == 0 || size/eraseBlock > 65536 {
		return errors.New("unsupported UBI erase block geometry")
	}
	volumes := make(map[uint32]map[uint32]ubiBlock)
	var ec, vid [64]byte
	be := binary.BigEndian
	for pos := int64(0); pos+eraseBlock <= size; pos += eraseBlock {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := f.ReadAt(ec[:], pos); err != nil {
			return err
		}
		if ubiErased(ec[:]) {
			continue
		}
		if !ubiHeader(ec[:], "UBI#") {
			return errors.New("invalid UBI erase-counter header")
		}
		vidOffset, dataOffset := int64(be.Uint32(ec[16:20])), int64(be.Uint32(ec[20:24]))
		if vidOffset < 64 || vidOffset+64 > dataOffset || dataOffset >= eraseBlock {
			return errors.New("invalid UBI header offsets")
		}
		if _, err := f.ReadAt(vid[:], pos+vidOffset); err != nil {
			return err
		}
		if ubiErased(vid[:]) {
			continue
		}
		if !ubiHeader(vid[:], "UBI!") {
			return errors.New("invalid UBI volume header")
		}
		id, logical := be.Uint32(vid[8:12]), be.Uint32(vid[12:16])
		if id >= 0x7fffefff { // reserved internal volumes
			continue
		}
		dataSize := eraseBlock - dataOffset - int64(be.Uint32(vid[28:32]))
		switch vid[5] {
		case 1: // dynamic volume
		case 2: // static volume stores its actual data length
			size := int64(be.Uint32(vid[20:24]))
			if size > dataSize {
				return errors.New("invalid UBI static volume data size")
			}
			dataSize = size
		default:
			return errors.New("unsupported UBI volume type")
		}
		if dataSize <= 0 {
			return errors.New("invalid UBI volume padding")
		}
		if volumes[id] == nil {
			if len(volumes) >= maxEntries {
				return errors.New("UBI volume limit exceeded")
			}
			volumes[id] = make(map[uint32]ubiBlock)
		}
		sequence := be.Uint64(vid[40:48])
		if old, present := volumes[id][logical]; present && old.sequence >= sequence {
			continue
		}
		volumes[id][logical] = ubiBlock{offset: pos + dataOffset, size: dataSize, sequence: sequence}
	}

	ids := make([]uint32, 0, len(volumes))
	for id := range volumes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for i, id := range ids {
		blocks := volumes[id]
		var total int64
		readers := make([]io.Reader, 0, len(blocks))
		for logical := uint32(0); logical < uint32(len(blocks)); logical++ {
			block, ok := blocks[logical]
			if !ok {
				return errors.New("UBI volume has missing logical blocks")
			}
			total += block.size
			readers = append(readers, io.NewSectionReader(f, block.offset, block.size))
		}
		entry := Entry{Ordinal: i + 1, Name: fmt.Sprintf("volume-%d.img", id), Size: total, Regular: true}
		if err := call(ctx, visit, entry, io.MultiReader(readers...)); err != nil {
			return err
		}
	}
	if len(ids) == 0 {
		return errors.New("UBI image contains no usable volumes")
	}
	return nil
}

func ubiEraseBlock(file *os.File, size int64) int64 {
	var header [64]byte
	for block := int64(32 << 10); block <= 4<<20; block *= 2 {
		if size == block {
			return block
		}
		if size%block != 0 || size < 2*block {
			continue
		}
		if _, err := file.ReadAt(header[:], block); err == nil && ubiHeader(header[:], "UBI#") {
			return block
		}
	}
	return 0
}

func ubiHeader(header []byte, magic string) bool {
	return string(header[:4]) == magic && header[4] == 1 &&
		^crc32.ChecksumIEEE(header[:60]) == binary.BigEndian.Uint32(header[60:64])
}

func ubiErased(header []byte) bool {
	for _, value := range header {
		if value != 0xff {
			return false
		}
	}
	return true
}
