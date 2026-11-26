package filetype

import (
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func TestDetectExpandedFormatsByStructure(t *testing.T) {
	t.Parallel()
	le, be := binary.LittleEndian, binary.BigEndian
	makeHeader := func(size int, magic string) []byte {
		data := make([]byte, size)
		copy(data, magic)
		return data
	}
	msi := makeHeader(1024, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
	le.PutUint16(msi[30:], 9)
	msi[512+66] = 5
	copy(msi[512+80:], []byte{0x84, 0x10, 0x0c, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46})
	dmg := makeHeader(1024, "")
	copy(dmg[512:], "koly")
	be.PutUint32(dmg[516:], 4)
	be.PutUint32(dmg[520:], 512)
	pkg := makeHeader(36, "xar!")
	be.PutUint16(pkg[4:], 28)
	be.PutUint16(pkg[6:], 1)
	be.PutUint64(pkg[8:], 8)
	ida := makeHeader(128, "IDA2")
	le.PutUint32(ida[0x16:], 0xaabbccdd)
	chm := makeHeader(0x60, "ITSF")
	le.PutUint32(chm[4:], 3)
	le.PutUint32(chm[8:], 0x60)
	boot := makeHeader(44, "ANDROID!")
	le.PutUint32(boot[40:], 4)
	sparse := makeHeader(28, "")
	le.PutUint32(sparse, 0xed26ff3a)
	le.PutUint16(sparse[4:], 1)
	le.PutUint16(sparse[8:], 28)
	le.PutUint16(sparse[10:], 12)
	le.PutUint32(sparse[12:], 4096)
	ubi := makeHeader(64, "UBI#")
	ubi[4] = 1
	be.PutUint32(ubi[16:], 512)
	be.PutUint32(ubi[20:], 1024)
	be.PutUint32(ubi[60:], ^crc32.ChecksumIEEE(ubi[:60]))
	cortex := makeHeader(64, "")
	for index, address := range []uint32{0x20001000, 0x08000101, 0x08000109, 0x08000111} {
		le.PutUint32(cortex[index*4:], address)
	}
	kernel := makeHeader(0x250, "")
	le.PutUint16(kernel[0x1fe:], 0xaa55)
	copy(kernel[0x202:], "HdrS")
	ota := zipBody(t, map[string]string{"META-INF/com/android/metadata": "ota-type=AB", "payload.bin": "payload"})
	for _, test := range []struct {
		format, name string
		category     Category
		body         []byte
	}{
		{"msi", "renamed", CategoryArchive, msi}, {"dmg", "renamed", CategoryArchive, dmg},
		{"pkg", "test.PkG", CategoryArchive, pkg}, {"xar", "renamed", CategoryArchive, pkg},
		{"idb", "renamed", CategoryBinary, ida},
		{"lzop", "renamed", CategoryArchive, []byte("\x89LZO\x00\r\n\x1a\n")},
		{"lha", "renamed", CategoryArchive, []byte("\x20\x00-lh5-\x00")},
		{"zpaq", "renamed", CategoryArchive, []byte("zPQ\x01\x01\x01\x01")},
		{"chm", "renamed", CategoryArchive, chm},
		{"cortex-m-candidate", "renamed", CategoryBinary, cortex},
		{"android-boot-image", "renamed", CategoryArchive, boot},
		{"android-sparse-image", "renamed", CategoryArchive, sparse},
		{"android-ota", "renamed", CategoryArchive, ota},
		{"ubi-image", "renamed", CategoryArchive, ubi},
		{"linux-kernel-image", "renamed", CategoryArchive, kernel},
	} {
		t.Run(test.format, func(t *testing.T) {
			assertDetected(t, test.name, test.body, test.format, test.category)
		})
	}
}
