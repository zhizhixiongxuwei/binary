package filetype

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func detectExpanded(file *os.File, data []byte, logicalPath string) (string, error) {
	le, be := binary.LittleEndian, binary.BigEndian
	switch {
	case bytes.HasPrefix(data, []byte("ANDROID!")):
		if len(data) < 44 || le.Uint32(data[40:44]) > 4 {
			return "", fmt.Errorf("%w: unsupported Android boot header", ErrInvalidInput)
		}
		return "android-boot-image", nil
	case bytes.HasPrefix(data, []byte("VNDRBOOT")):
		if len(data) < 16 || (le.Uint32(data[8:12]) != 3 && le.Uint32(data[8:12]) != 4) {
			return "", fmt.Errorf("%w: unsupported Android vendor boot header", ErrInvalidInput)
		}
		return "android-vendor-boot-image", nil
	case len(data) >= 4 && le.Uint32(data[:4]) == 0xed26ff3a:
		if len(data) < 28 || le.Uint16(data[4:6]) != 1 || le.Uint16(data[8:10]) < 28 ||
			le.Uint16(data[10:12]) < 12 || le.Uint32(data[12:16]) == 0 || le.Uint32(data[12:16])%4 != 0 {
			return "", fmt.Errorf("%w: invalid Android sparse header", ErrInvalidInput)
		}
		return "android-sparse-image", nil
	case bytes.HasPrefix(data, []byte("CrAU")):
		if len(data) < 24 || (be.Uint64(data[4:12]) != 1 && be.Uint64(data[4:12]) != 2) || be.Uint64(data[12:20]) == 0 {
			return "", fmt.Errorf("%w: invalid Android OTA payload header", ErrInvalidInput)
		}
		return "android-ota-payload", nil
	case bytes.HasPrefix(data, []byte("UBI#")):
		if len(data) < 64 || data[4] != 1 || be.Uint32(data[16:20]) < 64 ||
			be.Uint32(data[20:24]) <= be.Uint32(data[16:20]) || ^crc32.ChecksumIEEE(data[:60]) != be.Uint32(data[60:64]) {
			return "", fmt.Errorf("%w: invalid UBI erase-counter header", ErrInvalidInput)
		}
		return "ubi-image", nil
	case len(data) >= 32 && le.Uint32(data[:4]) == 0x06101831 && data[20] == 6:
		return "ubifs", nil
	case bytes.HasPrefix(data, []byte{0x89, 'L', 'Z', 'O', 0, 0x0d, 0x0a, 0x1a, 0x0a}):
		return "lzop", nil
	case len(data) >= 24 && bytes.HasPrefix(data, []byte("ITSF")) &&
		(le.Uint32(data[4:8]) == 2 || le.Uint32(data[4:8]) == 3) && le.Uint32(data[8:12]) >= 0x58:
		return "chm", nil
	case len(data) >= 8 && data[2] == '-' && data[3] == 'l' &&
		(data[4] == 'h' || data[4] == 'z') && data[6] == '-' &&
		(data[5] >= '0' && data[5] <= '9' || data[5] == 'd' || data[5] == 's'):
		return "lha", nil
	case bytes.HasPrefix(data, []byte{0x37, 0x6b, 0x53, 0x74, 0xa0, 0x31, 0x83, 0xd3, 0x8c, 0xb2, 0x28, 0xb0, 0xd3, 'z', 'P', 'Q'}):
		return "zpaq", nil
	case len(data) >= 7 && bytes.HasPrefix(data, []byte("zPQ")) && (data[3] == 1 || data[3] == 2) && data[4] == 1:
		return "zpaq", nil
	case len(data) >= 30 && data[4] == 0 && data[5] == 0 &&
		(bytes.HasPrefix(data, []byte("IDA0")) || bytes.HasPrefix(data, []byte("IDA1")) || bytes.HasPrefix(data, []byte("IDA2"))) &&
		(le.Uint32(data[0x16:0x1a]) == 0xaabbccdd || le.Uint32(data[0x1a:0x1e]) == 0xaabbccdd):
		return "idb", nil
	case bytes.HasPrefix(data, []byte("xar!")):
		if len(data) < 28 || be.Uint16(data[4:6]) < 28 || be.Uint16(data[6:8]) != 1 || be.Uint64(data[8:16]) == 0 {
			return "", fmt.Errorf("%w: invalid XAR header", ErrInvalidInput)
		}
		if strings.EqualFold(filepath.Ext(logicalPath), ".pkg") {
			return "pkg", nil
		}
		return "xar", nil
	case bytes.HasPrefix(data, []byte("MSCF")):
		if len(data) < 36 || le.Uint32(data[8:12]) < 36 {
			return "", fmt.Errorf("%w: invalid CAB header", ErrInvalidInput)
		}
		return "cab", nil
	case len(data) >= 76 && (bytes.HasPrefix(data, []byte("070701")) || bytes.HasPrefix(data, []byte("070702")) || bytes.HasPrefix(data, []byte("070707"))):
		return "cpio", nil
	case len(data) >= 1028 && (be.Uint32(data[1024:1028]) == 0x482b0004 || be.Uint32(data[1024:1028]) == 0x48580005):
		return "hfs", nil
	case len(data) >= 40 && string(data[32:36]) == "NXSB" && le.Uint32(data[36:40]) == 4096:
		return "apfs", nil
	}
	if len(data) >= 512 && bytes.HasPrefix(data, []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}) {
		shift := le.Uint16(data[30:32])
		if shift == 9 || shift == 12 {
			directorySector := int64(le.Uint32(data[48:52]))
			var directory [128]byte
			_, err := file.ReadAt(directory[:], (directorySector+1)<<shift)
			if err != nil && err != io.EOF {
				return "", err
			}
			msiClassID := []byte{0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}
			if err == nil && directory[66] == 5 && bytes.Equal(directory[80:96], msiClassID) {
				return "msi", nil
			}
		}
	}
	if len(data) >= 512 {
		info, err := file.Stat()
		if err != nil {
			return "", err
		}
		var trailer [512]byte
		if _, err := file.ReadAt(trailer[:], info.Size()-512); err != nil {
			return "", err
		}
		if bytes.HasPrefix(trailer[:], []byte("koly")) {
			if be.Uint32(trailer[4:8]) != 4 || be.Uint32(trailer[8:12]) != 512 {
				return "", fmt.Errorf("%w: invalid DMG trailer", ErrInvalidInput)
			}
			return "dmg", nil
		}
	}
	if looksLikeCortexM(data) {
		return "cortex-m-candidate", nil
	}
	return "", nil
}

func isLinuxKernelHeader(data []byte) bool {
	le := binary.LittleEndian
	return len(data) >= 0x250 && string(data[0x202:0x206]) == "HdrS" && le.Uint16(data[0x1fe:0x200]) == 0xaa55 ||
		len(data) >= 64 && string(data[0x38:0x3c]) == "ARM\x64" ||
		len(data) >= 48 && le.Uint32(data[0x24:0x28]) == 0x016f2818 && le.Uint32(data[0x2c:0x30]) > le.Uint32(data[0x28:0x2c])
}

func looksLikeCortexM(data []byte) bool {
	if len(data) < 64 {
		return false
	}
	le := binary.LittleEndian
	stack, reset := le.Uint32(data[:4]), le.Uint32(data[4:8])
	if stack%8 != 0 || stack <= 0x20000000 || stack > 0x21000000 || reset&1 == 0 {
		return false
	}
	// A candidate requires several exception vectors within one recognized
	// flash window. This heuristic does not identify a specific processor.
	mapped := reset &^ 1
	flashBase := mapped & 0xff000000
	if flashBase != 0 && flashBase != 0x08000000 && flashBase != 0x10000000 {
		return false
	}
	validVectors := 0
	for offset := 8; offset < 32; offset += 4 {
		vector := le.Uint32(data[offset : offset+4])
		if vector&1 == 1 && vector&0xff000000 == flashBase {
			validVectors++
		}
	}
	return validVectors >= 2
}
