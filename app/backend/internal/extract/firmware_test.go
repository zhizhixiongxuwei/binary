package extract

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func TestAndroidBootAndSparseMembers(t *testing.T) {
	t.Parallel()
	boot := make([]byte, 8192+4)
	copy(boot, "ANDROID!")
	le := binary.LittleEndian
	le.PutUint32(boot[8:], 4)
	le.PutUint32(boot[12:], 4)
	le.PutUint32(boot[20:], 1580)
	le.PutUint32(boot[40:], 3)
	copy(boot[4096:], "code")
	copy(boot[8192:], "data")
	got, err := walkFixture(t, boot, "android-boot-image")
	if err != nil || string(got["kernel"]) != "code" || string(got["ramdisk"]) != "data" {
		t.Fatalf("Android boot components = %v, %v", got, err)
	}

	sparse := make([]byte, 28)
	le.PutUint32(sparse, 0xed26ff3a)
	le.PutUint16(sparse[4:], 1)
	le.PutUint16(sparse[8:], 28)
	le.PutUint16(sparse[10:], 12)
	le.PutUint32(sparse[12:], 4)
	le.PutUint32(sparse[16:], 4)
	le.PutUint32(sparse[20:], 4)
	copyWanted := append([]byte("dataffffffff"), 0, 0, 0, 0)
	le.PutUint32(sparse[24:], crc32.ChecksumIEEE(copyWanted))
	chunk := func(kind uint16, blocks uint32, data []byte) {
		header := make([]byte, 12)
		le.PutUint16(header, kind)
		le.PutUint32(header[4:], blocks)
		le.PutUint32(header[8:], uint32(len(header)+len(data)))
		sparse = append(sparse, header...)
		sparse = append(sparse, data...)
	}
	chunk(0xcac1, 1, []byte("data"))
	chunk(0xcac2, 2, []byte("ffff"))
	chunk(0xcac3, 1, nil)
	crc := make([]byte, 4)
	le.PutUint32(crc, crc32.ChecksumIEEE(copyWanted))
	chunk(0xcac4, 0, crc)
	got, err = walkFixture(t, sparse, "android-sparse-image")
	if err != nil || !bytes.Equal(got["partition.img"], copyWanted) {
		t.Fatalf("sparse partition = %v, %v", got, err)
	}
	if _, err := walkFixture(t, sparse[:len(sparse)-4], "android-sparse-image"); err == nil {
		t.Fatal("truncated sparse checksum was accepted")
	}
}

func TestAndroidVendorBootComponents(t *testing.T) {
	t.Parallel()
	image := make([]byte, 4096*4+4)
	copy(image, "VNDRBOOT")
	le := binary.LittleEndian
	le.PutUint32(image[8:], 4)
	le.PutUint32(image[12:], 4096)
	le.PutUint32(image[24:], 4)
	le.PutUint32(image[2096:], 2128)
	le.PutUint32(image[2100:], 4)
	le.PutUint32(image[2112:], 108)
	le.PutUint32(image[2116:], 1)
	le.PutUint32(image[2120:], 108)
	le.PutUint32(image[2124:], 4)
	copy(image[4096:], "data")
	copy(image[8192:], "tree")
	le.PutUint32(image[12288:], 4)
	copy(image[16384:], "conf")
	got, err := walkFixture(t, image, "android-vendor-boot-image")
	if err != nil || string(got["vendor-ramdisk-0"]) != "data" || string(got["dtb"]) != "tree" || string(got["bootconfig"]) != "conf" {
		t.Fatalf("vendor boot sections = %v, %v", got, err)
	}
}

func TestKernelAndUBIVolume(t *testing.T) {
	t.Parallel()
	kernel := make([]byte, 1024+4)
	kernel[0x1f1] = 1
	copy(kernel[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(kernel[0x206:], 0x208)
	binary.LittleEndian.PutUint32(kernel[0x24c:], 4)
	copy(kernel[1024:], "code")
	got, err := walkFixture(t, kernel, "linux-kernel-image")
	if err != nil || string(got["kernel-payload"]) != "code" {
		t.Fatalf("kernel payload = %v, %v", got, err)
	}

	ubi := make([]byte, 128<<10)
	be := binary.BigEndian
	copy(ubi, "UBI#")
	ubi[4] = 1
	be.PutUint32(ubi[16:], 512)
	be.PutUint32(ubi[20:], 1024)
	be.PutUint32(ubi[60:], ^crc32.ChecksumIEEE(ubi[:60]))
	vid := ubi[512:576]
	copy(vid, "UBI!")
	vid[4], vid[5] = 1, 2
	be.PutUint32(vid[8:], 7)
	be.PutUint32(vid[20:], 4)
	be.PutUint32(vid[60:], ^crc32.ChecksumIEEE(vid[:60]))
	copy(ubi[1024:], "data")
	got, err = walkFixture(t, ubi, "ubi-image")
	if err != nil || string(got["volume-7.img"]) != "data" {
		t.Fatalf("UBI volume = %v, %v", got, err)
	}
}

func TestFullAndIncrementalOTAPayload(t *testing.T) {
	t.Parallel()
	number := func(field protowire.Number, value uint64) []byte {
		return protowire.AppendVarint(protowire.AppendTag(nil, field, protowire.VarintType), value)
	}
	blob := func(field protowire.Number, value []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), value)
	}
	data := bytes.Repeat([]byte{0x30}, 512)
	digest := sha256.Sum256(data)
	header := make([]byte, 24)
	copy(header, "CrAU")
	binary.BigEndian.PutUint64(header[4:], 2)
	extent := append(number(1, 0), number(2, 1)...)
	op := append(number(1, 0), number(3, uint64(len(data)))...)
	op = append(op, blob(6, extent)...)
	partitionInfo := append(number(1, uint64(len(data))), blob(2, digest[:])...)
	partition := append(blob(1, []byte("system")), blob(7, partitionInfo)...)
	partition = append(partition, blob(8, op)...)
	manifest := append(number(3, 512), blob(13, partition)...)
	binary.BigEndian.PutUint64(header[12:], uint64(len(manifest)))
	got, err := walkFixture(t, append(append(bytes.Clone(header), manifest...), data...), "android-ota-payload")
	if err != nil || !bytes.Equal(got["system.img"], data) {
		t.Fatalf("OTA image = %v, %v", len(got["system.img"]), err)
	}
	manifest = append(manifest, number(12, 1)...)
	binary.BigEndian.PutUint64(header[12:], uint64(len(manifest)))
	_, err = walkFixture(t, append(append(bytes.Clone(header), manifest...), data...), "android-ota-payload")
	if !errors.Is(err, ErrOTABaselineRequired) {
		t.Fatalf("incremental payload error = %v", err)
	}
}

func TestToolArchiveListingRejectsAmbiguousMembers(t *testing.T) {
	t.Parallel()
	input := "Path = data/file.txt\nSize = 8\nAttributes = A -rw-r--r--\n\nPath = dir\\r\nSize = \nFolder = +\n"
	result, err := toolArchiveEntries(strings.NewReader(input), 8)
	if err != nil || len(result) != 1 || !result[0].Regular {
		t.Fatalf("tool listing = %+v, %v", result, err)
	}
	for _, invalid := range []string{"Path = @config\nSize = 1\n", "Path = bad\nSize = 1\nEncrypted = +\n", input + input} {
		if _, err := toolArchiveEntries(strings.NewReader(invalid), 8); err == nil {
			t.Fatal("accepted ambiguous or encrypted archive listing")
		}
	}
}

func walkFixture(t *testing.T, data []byte, format string) (map[string][]byte, error) {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "fixture")
	if err := os.WriteFile(filename, data, 0o600); err != nil {
		t.Fatal(err)
	}
	members := make(map[string][]byte)
	err := Walk(context.Background(), filename, "fixture", format, 8, func(entry Entry, reader io.Reader) error {
		body, err := io.ReadAll(reader)
		members[entry.Name] = body
		return err
	})
	return members, err
}

func TestMacToolArchiveFixtures(t *testing.T) {
	root := os.Getenv("BINARYSCAN_TEST_MAC_ARCHIVES")
	if root == "" {
		t.Skip("set BINARYSCAN_TEST_MAC_ARCHIVES to generated fixture.pkg and fixture.dmg directory")
	}
	for _, item := range []struct{ path, format, expected string }{
		{"fixture.dmg", "dmg", "payload/sample.txt"},
		{"fixture.pkg", "pkg", "Payload~"},
	} {
		t.Run(item.format, func(t *testing.T) {
			found := false
			err := Walk(t.Context(), filepath.Join(root, item.path), item.path, item.format, 40,
				func(entry Entry, reader io.Reader) error {
					body, err := io.ReadAll(io.LimitReader(reader, 1<<20))
					if entry.Name == item.expected && len(body) != 0 {
						found = true
					}
					return err
				})
			if err != nil || !found {
				t.Fatalf("fixture member %q found=%t: %v", item.expected, found, err)
			}
		})
	}
}
