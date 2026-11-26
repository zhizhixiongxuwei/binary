package deepscan

import (
	"bytes"
	"crypto/sha1"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"unicode"
	"unicode/utf8"
)

const (
	clrDataDirectory = 14
	maxCLRBytes      = 16 << 20
	maxCLRReferences = 128
)

type CLRAssemblyIdentity struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Culture        string `json:"culture,omitempty"`
	PublicKeyToken string `json:"publicKeyToken,omitempty"`
}

func readCLRMetadata(f *pe.File, dir pe.DataDirectory, member *Member) {
	member.Managed = true
	var cli [72]byte
	if dir.Size < uint32(len(cli)) || !readPERva(f, dir.VirtualAddress, cli[:]) ||
		binary.LittleEndian.Uint32(cli[:4]) < uint32(len(cli)) {
		member.CLRMetadataPartial = true
		return
	}
	rva, size := binary.LittleEndian.Uint32(cli[8:12]), binary.LittleEndian.Uint32(cli[12:16])
	if rva == 0 || size < 24 || size > maxCLRBytes {
		member.CLRMetadataPartial = true
		return
	}
	body := make([]byte, size)
	if !readPERva(f, rva, body) {
		member.CLRMetadataPartial = true
		return
	}
	member.CLRAssembly, member.CLRAssemblyRefs, member.CLRMetadataPartial = parseCLRMetadata(body)
}

type clrStreams struct{ tables, strings, blobs []byte }

func readCLRStreams(body []byte) (clrStreams, bool) {
	le := binary.LittleEndian
	if len(body) < 20 || le.Uint32(body[:4]) != 0x424a5342 {
		return clrStreams{}, false
	}
	versionLen := le.Uint32(body[12:16])
	if versionLen == 0 || versionLen > 256 {
		return clrStreams{}, false
	}
	offset := 16 + int((versionLen+3)&^3)
	if offset+4 > len(body) {
		return clrStreams{}, false
	}
	count := int(le.Uint16(body[offset+2 : offset+4]))
	if count == 0 || count > 16 {
		return clrStreams{}, false
	}
	offset += 4
	type stream struct{ start, end uint64 }
	streams := make(map[string]stream, count)
	for range count {
		if offset+9 > len(body) {
			return clrStreams{}, false
		}
		begin, size := uint64(le.Uint32(body[offset:])), uint64(le.Uint32(body[offset+4:]))
		name := body[offset+8 : min(offset+40, len(body))]
		nameLen := bytes.IndexByte(name, 0)
		if nameLen < 1 || begin+size > uint64(len(body)) {
			return clrStreams{}, false
		}
		key := string(name[:nameLen])
		if _, exists := streams[key]; exists {
			return clrStreams{}, false
		}
		for _, existing := range streams {
			if size != 0 && existing.end > existing.start && begin < existing.end && existing.start < begin+size {
				return clrStreams{}, false
			}
		}
		streams[key] = stream{begin, begin + size}
		offset += 8 + ((nameLen + 4) &^ 3)
	}
	for _, item := range streams {
		if item.start < uint64(offset) {
			return clrStreams{}, false
		}
	}
	tables, compressed := streams["#~"]
	uncompressed, hasUncompressed := streams["#-"]
	_, isDelta := streams["#JTD"]
	if compressed == hasUncompressed || isDelta {
		return clrStreams{}, false
	}
	if hasUncompressed {
		tables = uncompressed
	}
	strings, hasStrings := streams["#Strings"]
	if !hasStrings {
		return clrStreams{}, false
	}
	blobs := streams["#Blob"]
	return clrStreams{body[tables.start:tables.end], body[strings.start:strings.end], body[blobs.start:blobs.end]}, true
}

func parseCLRMetadata(body []byte) (*CLRAssemblyIdentity, []CLRAssemblyIdentity, bool) {
	data, ok := readCLRStreams(body)
	if !ok || len(data.tables) < 24 {
		return nil, nil, true
	}
	le := binary.LittleEndian
	valid := le.Uint64(data.tables[8:16])
	const supportedTables uint64 = (1 << 45) - 1 | 0xff<<48
	if valid & ^supportedTables != 0 {
		return nil, nil, true
	}
	flags := data.tables[6]
	rows := [64]uint32{}
	cursor := uint64(24)
	for table := range rows {
		if valid&(uint64(1)<<table) == 0 {
			continue
		}
		if cursor+4 > uint64(len(data.tables)) {
			return nil, nil, true
		}
		rows[table] = le.Uint32(data.tables[cursor:])
		if rows[table] > 0xffffff {
			return nil, nil, true
		}
		cursor += 4
	}
	if flags&0x40 != 0 { // CLR metadata readers recognize the ExtraData flag.
		cursor += 4
	}
	rowSizes := clrRowSizes(rows, flags)
	stringSize, blobSize := clrHeapIndexSize(flags, 1), clrHeapIndexSize(flags, 4)
	for table := range 32 {
		cursor += uint64(rows[table]) * rowSizes[table]
	}
	if cursor > uint64(len(data.tables)) || rows[32] > 1 {
		return nil, nil, true
	}
	var assembly *CLRAssemblyIdentity
	partial := rows[32] != 1
	if rows[32] == 1 {
		end := cursor + rowSizes[32]
		if end > uint64(len(data.tables)) {
			return nil, nil, true
		}
		identity, ok := readCLRAssembly(data.tables[cursor+4:end], data, stringSize, blobSize, false)
		if identity.Name != "" {
			assembly = &identity
		}
		partial = !ok
		cursor = end
	}
	cursor += uint64(rows[33])*rowSizes[33] + uint64(rows[34])*rowSizes[34]
	refSize := rowSizes[35]
	if cursor+uint64(rows[35])*refSize > uint64(len(data.tables)) {
		return assembly, nil, true
	}
	count := min(rows[35], maxCLRReferences)
	partial = partial || count < rows[35]
	refs := make([]CLRAssemblyIdentity, 0, count)
	for range count {
		identity, ok := readCLRAssembly(data.tables[cursor:cursor+refSize], data, stringSize, blobSize, true)
		if identity.Name != "" {
			refs = append(refs, identity)
		}
		partial = partial || !ok
		cursor += refSize
	}
	return assembly, refs, partial
}

func clrHeapIndexSize(flags, mask byte) uint64 {
	if flags&mask != 0 {
		return 4
	}
	return 2
}

func clrRowSizes(rows [64]uint32, flags byte) [36]uint64 {
	str, guid, blob := clrHeapIndexSize(flags, 1), clrHeapIndexSize(flags, 2), clrHeapIndexSize(flags, 4)
	table := func(index int) uint64 {
		if rows[index] >= 1<<16 {
			return 4
		}
		return 2
	}
	coded := func(tagBits uint, indexes ...int) uint64 {
		for _, index := range indexes {
			if rows[index] >= 1<<(16-tagBits) {
				return 4
			}
		}
		return 2
	}
	typeDefOrRef := coded(2, 2, 1, 27)
	methodDefOrRef := coded(1, 6, 10)
	return [36]uint64{
		0x00: 2 + str + 3*guid,                                                             // Module
		0x01: coded(2, 0, 26, 35, 1) + 2*str,                                               // TypeRef
		0x02: 4 + 2*str + typeDefOrRef + max(table(3), table(4)) + max(table(5), table(6)), // TypeDef
		0x03: table(4),                                                                     // FieldPtr
		0x04: 2 + str + blob,                                                               // Field
		0x05: table(6),                                                                     // MethodPtr
		0x06: 8 + str + blob + max(table(7), table(8)),                                     // MethodDef
		0x07: table(8),                                                                     // ParamPtr
		0x08: 4 + str,                                                                      // Param
		0x09: table(2) + typeDefOrRef,                                                      // InterfaceImpl
		0x0a: coded(3, 2, 1, 26, 6, 27) + str + blob,                                       // MemberRef
		0x0b: 2 + coded(2, 4, 8, 23) + blob,                                                // Constant
		0x0c: coded(5, 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35,
			38, 39, 40, 42, 44, 43) + coded(3, 6, 10) + blob, // CustomAttribute
		0x0d: coded(1, 4, 8) + blob,                // FieldMarshal
		0x0e: 2 + coded(2, 2, 6, 32) + blob,        // DeclSecurity
		0x0f: 6 + table(2),                         // ClassLayout
		0x10: 4 + table(4),                         // FieldLayout
		0x11: blob,                                 // StandAloneSig
		0x12: table(2) + max(table(19), table(20)), // EventMap
		0x13: table(20),                            // EventPtr
		0x14: 2 + str + typeDefOrRef,               // Event
		0x15: table(2) + max(table(22), table(23)), // PropertyMap
		0x16: table(23),                            // PropertyPtr
		0x17: 2 + str + blob,                       // Property
		0x18: 2 + table(6) + coded(1, 20, 23),      // MethodSemantics
		0x19: table(2) + 2*methodDefOrRef,          // MethodImpl
		0x1a: str,                                  // ModuleRef
		0x1b: blob,                                 // TypeSpec
		0x1c: 2 + coded(1, 4, 6) + str + table(26), // ImplMap
		0x1d: 4 + table(4),                         // FieldRVA
		0x1e: 8,                                    // ENCLog
		0x1f: 4,                                    // ENCMap
		0x20: 16 + blob + 2*str,                    // Assembly
		0x21: 4,                                    // AssemblyProcessor
		0x22: 12,                                   // AssemblyOS
		0x23: 12 + 2*blob + 2*str,                  // AssemblyRef
	}
}

func readCLRAssembly(row []byte, data clrStreams, stringSize, blobSize uint64, reference bool) (CLRAssemblyIdentity, bool) {
	le := binary.LittleEndian
	index := func(field []byte, size uint64) uint32 {
		if size == 4 {
			return le.Uint32(field)
		}
		return uint32(le.Uint16(field))
	}
	name, nameOK := readCLRString(data.strings, index(row[12+blobSize:], stringSize))
	if !nameOK || name == "" {
		return CLRAssemblyIdentity{}, false
	}
	culture, cultureOK := readCLRString(data.strings, index(row[12+blobSize+stringSize:], stringSize))
	result := CLRAssemblyIdentity{
		Name: name, Version: fmt.Sprintf("%d.%d.%d.%d", le.Uint16(row[0:2]),
			le.Uint16(row[2:4]), le.Uint16(row[4:6]), le.Uint16(row[6:8])), Culture: culture,
	}
	keyIndex := index(row[12:], blobSize)
	if keyIndex == 0 {
		return result, cultureOK
	}
	key, ok := readCLRBlob(data.blobs, keyIndex)
	if !ok || len(key) == 0 {
		return result, false
	}
	if !reference || le.Uint32(row[8:12])&1 != 0 {
		// The public key token is defined by CLR as the last eight bytes
		// of the SHA-1 public-key digest in reverse order.
		digest := sha1.Sum(key)
		var token [8]byte
		for i := range token {
			token[i] = digest[len(digest)-1-i]
		}
		key = token[:]
	} else if len(key) != 8 {
		return result, false
	}
	result.PublicKeyToken = hex.EncodeToString(key)
	return result, cultureOK
}

func readCLRString(heap []byte, offset uint32) (string, bool) {
	if offset == 0 {
		return "", true
	}
	if uint64(offset) >= uint64(len(heap)) {
		return "", false
	}
	field := heap[offset:min(int(offset)+513, len(heap))]
	end := bytes.IndexByte(field, 0)
	if end < 0 || !utf8.Valid(field[:end]) || bytes.IndexFunc(field[:end], unicode.IsControl) >= 0 {
		return "", false
	}
	return string(field[:end]), true
}

func readCLRBlob(heap []byte, offset uint32) ([]byte, bool) {
	if uint64(offset) >= uint64(len(heap)) {
		return nil, false
	}
	field := heap[offset:]
	width, length := 1, uint32(field[0])
	switch {
	case field[0]&0x80 == 0:
	case field[0]&0xc0 == 0x80 && len(field) >= 2:
		width, length = 2, uint32(field[0]&0x3f)<<8|uint32(field[1])
	case field[0]&0xe0 == 0xc0 && len(field) >= 4:
		width, length = 4, binary.BigEndian.Uint32(field[:4])&0x1fffffff
	default:
		return nil, false
	}
	if length > 64<<10 || uint64(length)+uint64(width) > uint64(len(field)) {
		return nil, false
	}
	return field[width : width+int(length)], true
}
