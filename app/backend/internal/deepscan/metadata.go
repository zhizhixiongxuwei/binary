package deepscan

import (
	"archive/zip"
	"bufio"
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"sort"
	"strings"
)

func scanNative(filename string, member *Member) ([]Component, error) {
	if member.SizeBytes > 256<<20 {
		return nil, errors.New("native metadata byte limit")
	}
	var dependencies []string
	var err error
	if strings.HasPrefix(member.Format, "elf") {
		dependencies, err = elfMetadata(filename, member)
	} else {
		dependencies, err = peMetadata(filename, member)
	}
	if err != nil {
		return nil, err
	}
	if len(dependencies) > 128 {
		dependencies = dependencies[:128]
		member.DependenciesPartial = true
	}
	member.Dependencies = dependencies
	goInfo, err := buildinfo.ReadFile(filename)
	if err != nil {
		return nil, nil
	}
	var components []Component
	for _, entry := range append(goInfo.Deps, &goInfo.Main) {
		dep := entry
		if entry.Replace != nil {
			dep = entry.Replace
		}
		if !validCoordinate(dep.Path, true) || !validCoordinate(dep.Version, false) || dep.Version == "(devel)" {
			continue
		}
		components = append(components, Component{
			Path: member.Path, Name: dep.Path, Version: dep.Version,
			PURL:     "pkg:golang/" + escapePath(dep.Path) + "@" + url.PathEscape(dep.Version),
			Evidence: "go-buildinfo",
		})
	}
	return components, nil
}

func elfMetadata(filename string, member *Member) ([]string, error) {
	f, err := elf.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	member.NativeType = "executable"
	if f.Type == elf.ET_DYN {
		member.NativeType = "shared-object"
		for _, program := range f.Progs {
			if program.Type == elf.PT_INTERP {
				member.NativeType = "position-independent-executable"
				break
			}
		}
	}
	for _, section := range f.Sections {
		if (section.Type == elf.SHT_DYNAMIC || section.Type == elf.SHT_STRTAB) && section.Size > 16<<20 {
			return nil, errors.New("ELF metadata section limit")
		}
	}
	names, err := f.DynString(elf.DT_SONAME)
	if len(names) > 0 && len(names[0]) <= 512 {
		member.Soname = names[0]
	}
	if err != nil {
		return nil, err
	}
	libs, err := f.ImportedLibraries()
	if err == nil {
		if section := f.SectionByType(elf.SHT_DYNSYM); section != nil && section.Size <= 8<<20 {
			symbols, symbolErr := f.DynamicSymbols()
			if symbolErr != nil {
				member.DependenciesPartial = true
			} else {
				var names []string
				for _, symbol := range symbols {
					if symbol.Section != elf.SHN_UNDEF && (elf.ST_BIND(symbol.Info) == elf.STB_GLOBAL || elf.ST_BIND(symbol.Info) == elf.STB_WEAK) {
						names = append(names, symbol.Name)
					}
				}
				member.Exports, member.DependenciesPartial = boundedExports(names)
			}
		} else if section != nil {
			member.DependenciesPartial = true
		}
	}
	return boundedNames(libs), err
}

func peMetadata(filename string, member *Member) ([]string, error) {
	f, err := pe.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	member.NativeType = "executable"
	if f.FileHeader.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		member.NativeType = "dll"
	}
	if len(f.Sections) > 256 {
		return nil, errors.New("PE section count limit")
	}
	var exportDirectory, clrDirectory pe.DataDirectory
	switch header := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		exportDirectory = header.DataDirectory[0]
		if header.NumberOfRvaAndSizes > clrDataDirectory {
			clrDirectory = header.DataDirectory[clrDataDirectory]
		}
	case *pe.OptionalHeader64:
		exportDirectory = header.DataDirectory[0]
		if header.NumberOfRvaAndSizes > clrDataDirectory {
			clrDirectory = header.DataDirectory[clrDataDirectory]
		}
	}
	for _, section := range f.Sections {
		if section.Size > 32<<20 {
			return nil, errors.New("PE metadata section limit")
		}
	}
	if exportDirectory.VirtualAddress != 0 && exportDirectory.Size >= 40 {
		member.Exports, member.DependenciesPartial = peExportNames(f, exportDirectory.VirtualAddress)
	}
	if clrDirectory.VirtualAddress != 0 {
		readCLRMetadata(f, clrDirectory, member)
	}
	symbols, err := f.ImportedSymbols()
	libs := make([]string, 0)
	for _, symbol := range symbols {
		if _, library, ok := strings.Cut(symbol, ":"); ok {
			libs = append(libs, library)
		}
	}
	return boundedNames(libs), err
}

func peExportNames(f *pe.File, directory uint32) ([]string, bool) {
	var header [40]byte
	if !readPERva(f, directory, header[:]) {
		return nil, true
	}
	le := binary.LittleEndian
	count, addresses := le.Uint32(header[24:28]), le.Uint32(header[32:36])
	if count > 8192 {
		return nil, true
	}
	names := make([]string, 0, min(count, 128))
	for index := uint32(0); index < count; index++ {
		var pointer [4]byte
		if addresses+index*4 < addresses || !readPERva(f, addresses+index*4, pointer[:]) {
			return names, true
		}
		section, offset, ok := peSection(f, le.Uint32(pointer[:]))
		if !ok {
			return names, true
		}
		var name [128]byte
		length := min(uint64(len(name)), uint64(section.Size)-offset)
		if _, err := section.ReadAt(name[:length], int64(offset)); err != nil {
			return names, true
		}
		end := bytes.IndexByte(name[:length], 0)
		if end < 0 {
			return names, true
		}
		names = append(names, string(name[:end]))
		if len(names) >= 128 && index+1 < count {
			return boundedNames(names), true
		}
	}
	return boundedExports(names)
}

func readPERva(f *pe.File, address uint32, output []byte) bool {
	section, offset, ok := peSection(f, address)
	if ok && offset+uint64(len(output)) <= uint64(section.Size) {
		_, err := section.ReadAt(output, int64(offset))
		return err == nil
	}
	return false
}

func peSection(f *pe.File, address uint32) (*pe.Section, uint64, bool) {
	for _, section := range f.Sections {
		if address < section.VirtualAddress {
			continue
		}
		offset := uint64(address - section.VirtualAddress)
		if offset < uint64(section.Size) {
			return section, offset, true
		}
	}
	return nil, 0, false
}

func boundedExports(names []string) ([]string, bool) {
	values := boundedNames(names)
	return values[:min(len(values), 128)], len(values) > 128
}

func boundedNames(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0)
	for _, input := range values {
		if input != "" && len(input) <= 512 && !seen[input] {
			seen[input] = true
			result = append(result, input)
		}
	}
	sort.Strings(result)
	return result
}

func scanJVM(filename, logicalPath string) ([]Component, error) {
	f, err := zip.OpenReader(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if len(f.File) > 20000 {
		return nil, errors.New("JVM archive metadata entry limit")
	}
	paths := make(map[string]*zip.File)
	var licenseFiles []*zip.File
	declaredPOM := false
	seen := make(map[string]bool)
	components := []Component{}
	for _, entry := range f.File {
		if isJVMLicenseFile(entry.Name) && entry.Mode().IsRegular() {
			licenseFiles = append(licenseFiles, entry)
		}
		if strings.HasPrefix(entry.Name, "META-INF/maven/") && entry.Mode().IsRegular() {
			if paths[entry.Name] != nil {
				return nil, errors.New("duplicate Maven metadata entry")
			}
			paths[entry.Name] = entry
		}
	}
	for _, entry := range f.File {
		if !strings.HasPrefix(entry.Name, "META-INF/maven/") || !strings.HasSuffix(entry.Name, "/pom.properties") {
			continue
		}
		parts := strings.Split(entry.Name, "/")
		if len(parts) != 5 || !entry.Mode().IsRegular() {
			continue
		}
		if len(components) >= 2000 {
			return components, errors.New("JVM metadata component limit")
		}
		props, err := readProperties(entry)
		if err != nil {
			return components, err
		}
		group, artifact, version := props["groupId"], props["artifactId"], props["version"]
		if group != parts[2] || artifact != parts[3] || !validCoordinate(group, false) || !validCoordinate(artifact, false) || !validCoordinate(version, false) {
			continue
		}
		purl := "pkg:maven/" + url.PathEscape(group) + "/" + url.PathEscape(artifact) + "@" + url.PathEscape(version)
		if seen[purl] {
			continue
		}
		seen[purl] = true
		component := Component{Path: logicalPath, Name: group + ":" + artifact, Version: version, PURL: purl, Evidence: entry.Name}
		pom := paths[strings.TrimSuffix(entry.Name, ".properties")+".xml"]
		if pom != nil {
			declaredPOM = true
			component.Licenses, component.LicensesComplete = readLicenses(pom)
			if len(component.Licenses) > 0 {
				component.LicenseEvidence = []string{pom.Name}
			}
		}
		components = append(components, component)
	}
	if len(components) == 1 && !components[0].LicensesComplete {
		component := &components[0]
		complete := !declaredPOM && len(licenseFiles) != 0
		for index, entry := range licenseFiles {
			if index >= 8 {
				return components, errors.New("JVM license evidence entry limit")
			}
			ids, err := readDeclaredLicenseFile(entry)
			if err != nil {
				return components, err
			}
			if len(ids) != 0 {
				component.Licenses = append(component.Licenses, ids...)
				component.LicenseEvidence = append(component.LicenseEvidence, entry.Name)
			} else {
				complete = false
			}
		}
		component.Licenses = boundedNames(component.Licenses)
		component.LicenseEvidence = boundedNames(component.LicenseEvidence)
		component.LicensesComplete = complete && len(component.Licenses) == 1
	}
	return components, nil
}

func isJVMLicenseFile(name string) bool {
	name = strings.TrimPrefix(strings.ToUpper(name), "META-INF/")
	switch name {
	case "LICENSE", "LICENSE.TXT", "LICENSE.MD", "LICENCE", "LICENCE.TXT", "LICENCE.MD":
		return true
	default:
		return false
	}
}

func readDeclaredLicenseFile(entry *zip.File) ([]string, error) {
	body, err := readMember(entry, 128<<10)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.TrimLeft(line, " \t#/*"))
		const prefix = "SPDX-License-Identifier:"
		value, found := strings.CutPrefix(line, prefix)
		if !found {
			continue
		}
		id := licenseID(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), "*/")), "")
		if id != "" {
			ids = append(ids, id)
		}
	}
	return boundedNames(ids), nil
}

func readProperties(entry *zip.File) (map[string]string, error) {
	data, err := readMember(entry, 64<<10)
	if err != nil {
		return nil, err
	}
	lines := bufio.NewScanner(strings.NewReader(string(data)))
	result := make(map[string]string)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if name, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			result[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	return result, lines.Err()
}

func readMember(entry *zip.File, limit int64) ([]byte, error) {
	if entry.UncompressedSize64 > uint64(limit) {
		return nil, errors.New("archive member metadata limit")
	}
	source, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer source.Close()
	body, err := io.ReadAll(io.LimitReader(source, limit+1))
	if int64(len(body)) > limit {
		return nil, errors.New("archive member metadata limit")
	}
	return body, err
}

func readLicenses(entry *zip.File) ([]string, bool) {
	body, err := readMember(entry, 1<<20)
	if err != nil {
		return nil, false
	}
	var pom struct {
		Licenses []struct {
			Name string `xml:"name"`
			URL  string `xml:"url"`
		} `xml:"licenses>license"`
	}
	if xml.Unmarshal(body, &pom) != nil || len(pom.Licenses) == 0 {
		return nil, false
	}
	var licenses []string
	complete := true
	for _, license := range pom.Licenses {
		spdx := licenseID(license.Name, license.URL)
		if spdx == "" {
			complete = false
			continue
		}
		licenses = append(licenses, spdx)
	}
	return boundedNames(licenses), complete
}

func licenseID(name, link string) string {
	normalized := strings.ToLower(strings.TrimSpace(name))
	switch normalized {
	case "mit", "mit license", "the mit license":
		return "MIT"
	case "apache-2.0", "apache license, version 2.0", "the apache software license, version 2.0", "apache 2.0", "apache license 2.0":
		return "Apache-2.0"
	case "bsd-2-clause", "bsd 2-clause license":
		return "BSD-2-Clause"
	case "bsd-3-clause", "bsd 3-clause license":
		return "BSD-3-Clause"
	case "mpl-2.0", "mozilla public license 2.0":
		return "MPL-2.0"
	case "epl-1.0":
		return "EPL-1.0"
	case "epl-2.0":
		return "EPL-2.0"
	case "isc":
		return "ISC"
	case "cc0-1.0":
		return "CC0-1.0"
	case "unlicense":
		return "Unlicense"
	case "gpl-2.0-only", "gpl-2.0-or-later", "gpl-3.0-only", "gpl-3.0-or-later",
		"lgpl-2.1-only", "lgpl-2.1-or-later", "lgpl-3.0-only", "lgpl-3.0-or-later", "agpl-3.0-only", "agpl-3.0-or-later":
		kind, version, _ := strings.Cut(normalized, "-")
		return strings.ToUpper(kind) + "-" + version
	}
	switch strings.TrimSuffix(link, ".html") {
	case "http://www.apache.org/licenses/LICENSE-2.0", "https://www.apache.org/licenses/LICENSE-2.0":
		return "Apache-2.0"
	}
	return ""
}

func validCoordinate(value string, paths bool) bool {
	if len(value) < 1 || len(value) > 240 || strings.Contains(value, "..") {
		return false
	}
	for _, c := range value {
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
			strings.ContainsRune("._+-", c) || paths && c == '/' {
			continue
		}
		return false
	}
	return true
}

func escapePath(value string) string {
	parts := strings.Split(value, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}
