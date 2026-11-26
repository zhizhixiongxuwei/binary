package filetype

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
)

const (
	intelHEXEncodedHeaderSize = 8 // byte count, two-byte record offset, record type
	intelHEXRecordMaxBytes    = 255 + 5
	intelHEXLineMaxBytes      = 1 + 2*intelHEXRecordMaxBytes
)

func HasIntelHEXRecordPrefix(header []byte) bool {
	header = bytes.TrimPrefix(header, []byte("\xef\xbb\xbf"))
	if len(header) < 1+intelHEXEncodedHeaderSize || header[0] != ':' {
		return false
	}
	var decoded [intelHEXEncodedHeaderSize / 2]byte
	_, err := hex.Decode(decoded[:], header[1:1+intelHEXEncodedHeaderSize])
	return err == nil
}

func inspectIntelHEX(input io.Reader) error {
	return WalkIntelHEX(input, nil)
}

// WalkIntelHEX validates the file and visits decoded bytes at their load
// addresses. Data slices are reused between callbacks. A record can cross
// either the 16-bit segment offset or the 32-bit linear address boundary.
func WalkIntelHEX(input io.Reader, visit func(uint32, []byte) error) error {
	lines := bufio.NewScanner(input)
	// Allow room for a UTF-8 BOM and CRLF. Record validation uses the format's
	// own limit, and the scanner does not grow with the size of the image.
	const scanLimit = intelHEXLineMaxBytes + 5
	lines.Buffer(make([]byte, scanLimit), scanLimit)
	ended := false
	var base uint32
	var linear bool
	var decoded [intelHEXRecordMaxBytes]byte
	for lineNumber := 1; lines.Scan(); lineNumber++ {
		line := lines.Bytes()
		if lineNumber == 1 {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		if ended {
			if len(line) == 0 {
				continue
			}
			return fmt.Errorf("Intel HEX line %d: data after end-of-file record", lineNumber)
		}
		recordType, err := validateIntelHEXRecord(line, &decoded)
		if err != nil {
			return fmt.Errorf("Intel HEX line %d: %w", lineNumber, err)
		}
		ended = recordType == 1
		if visit != nil {
			switch recordType {
			case 0:
				offset := uint32(binary.BigEndian.Uint16(decoded[1:3]))
				payload := decoded[4 : 4+int(decoded[0])]
				address := base + offset
				boundary := (uint64(1) << 32) - uint64(address)
				if !linear {
					boundary = (1 << 16) - uint64(offset)
				}
				first := int(min(uint64(len(payload)), boundary))
				if first > 0 {
					if err := visit(address, payload[:first]); err != nil {
						return err
					}
				}
				if first < len(payload) {
					next := base
					if linear {
						next = 0
					}
					if err := visit(next, payload[first:]); err != nil {
						return err
					}
				}
			case 2, 4:
				linear = recordType == 4
				base = uint32(binary.BigEndian.Uint16(decoded[4:6]))
				if linear {
					base <<= 16
				} else {
					base <<= 4
				}
			}
		}
	}
	if err := lines.Err(); err != nil {
		return fmt.Errorf("read Intel HEX records: %w", err)
	}
	if !ended {
		return fmt.Errorf("Intel HEX end-of-file record is missing")
	}
	return nil
}

func validateIntelHEXRecord(line []byte, record *[intelHEXRecordMaxBytes]byte) (byte, error) {
	const minSize = 1 + 2*5
	if len(line) < minSize || len(line) > intelHEXLineMaxBytes || line[0] != ':' {
		return 0, fmt.Errorf("invalid record length or marker")
	}
	size, err := hex.Decode(record[:], line[1:])
	if err != nil {
		return 0, fmt.Errorf("invalid hexadecimal record: %w", err)
	}
	dataSize := record[0]
	if size != int(dataSize)+5 {
		return 0, fmt.Errorf("record length does not match byte count")
	}
	var checksum byte
	for _, value := range record[:size] {
		checksum += value
	}
	if checksum != 0 {
		return 0, fmt.Errorf("record checksum does not match")
	}
	recordType := record[3]
	if recordType == 0 {
		// Data records may wrap at the address boundary for their active addressing
		// mode. Detection validates their encoded offsets without flattening them.
		return recordType, nil
	}
	if recordType > 5 {
		return 0, fmt.Errorf("unknown record type %02X", recordType)
	}
	if record[1] != 0 || record[2] != 0 {
		return 0, fmt.Errorf("record type %02X requires a zero offset", recordType)
	}
	controlRecordSizes := [...]byte{0, 0, 2, 4, 2, 4}
	if dataSize != controlRecordSizes[recordType] {
		return 0, fmt.Errorf("invalid data length for record type %02X", recordType)
	}
	return recordType, nil
}
