package deepscan

import (
	"encoding/json"
	"io"
	"sort"
	"strings"
)

type bomComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	Ref     string `json:"bom-ref"`
}

func (r *Result) WriteSBOM(w io.Writer) error {
	document := struct {
		Format      string         `json:"bomFormat"`
		SpecVersion string         `json:"specVersion"`
		Version     int            `json:"version"`
		Components  []bomComponent `json:"components"`
	}{Format: "CycloneDX", SpecVersion: "1.5", Version: 1}
	seen := make(map[string]bool)
	for _, component := range r.Components {
		if component.PURL != "" && !seen[component.PURL] {
			seen[component.PURL] = true
			document.Components = append(document.Components, bomComponent{
				Type: "library", Name: component.Name, Version: component.Version,
				PURL: component.PURL, Ref: component.PURL,
			})
		}
	}
	return json.NewEncoder(w).Encode(document)
}

type advisoryIdentity struct {
	ID               string
	Name             string
	PkgName          string
	Version          string
	InstalledVersion string
	PkgIdentifier    struct {
		PURL string
	}
	Identifier struct {
		PURL string
	}
}

func (r *Result) ApplyAdvisories(reader io.Reader) error {
	var report struct {
		Results []struct {
			Type            string
			Packages        []advisoryIdentity
			Vulnerabilities []struct {
				advisoryIdentity
				VulnerabilityID string
				Severity        string
				Title           string
				FixedVersion    string
			}
		}
	}
	if err := json.NewDecoder(reader).Decode(&report); err != nil {
		return err
	}
	byPURL := make(map[string][]int)
	byCoordinate := make(map[string][]int)
	for index, c := range r.Components {
		byPURL[c.PURL] = append(byPURL[c.PURL], index)
		kind, _, _ := strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "/")
		key := kind + "\x00" + c.Name + "\x00" + c.Version
		byCoordinate[key] = append(byCoordinate[key], index)
	}
	for _, group := range report.Results {
		kind := group.Type
		switch kind {
		case "jar", "pom":
			kind = "maven"
		case "gomod", "gobinary":
			kind = "golang"
		}
		find := func(purl, name, version string) []int {
			if purl != "" {
				return byPURL[purl]
			}
			return byCoordinate[kind+"\x00"+name+"\x00"+version]
		}
		for _, pkg := range group.Packages {
			for _, index := range find(pkg.Identifier.PURL, pkg.Name, pkg.Version) {
				r.Components[index].VulnerabilitiesComplete = true
			}
		}
		for _, entry := range group.Vulnerabilities {
			for _, index := range find(entry.PkgIdentifier.PURL, entry.PkgName, entry.InstalledVersion) {
				component := &r.Components[index]
				if len(component.Vulnerabilities) >= 64 {
					component.VulnerabilitiesComplete = false
					continue
				}
				if entry.VulnerabilityID == "" || len(entry.VulnerabilityID) > 128 {
					component.VulnerabilitiesComplete = false
					continue
				}
				found := Vulnerability{ID: entry.VulnerabilityID, Severity: strings.ToUpper(trim(entry.Severity, 16)),
					FixedVersion: trim(entry.FixedVersion, 128), Title: trim(entry.Title, 180)}
				exists := false
				for _, v := range component.Vulnerabilities {
					exists = exists || v.ID == found.ID
				}
				if !exists {
					component.Vulnerabilities = append(component.Vulnerabilities, found)
				}
			}
		}
	}
	for i := range r.Components {
		component := &r.Components[i]
		sort.Slice(component.Vulnerabilities, func(i, j int) bool {
			return component.Vulnerabilities[i].ID < component.Vulnerabilities[j].ID
		})
		if !component.VulnerabilitiesComplete {
			r.Partial = true
		}
	}
	return nil
}

func trim(value string, limit int) string {
	i := 0
	for index := range value {
		if i == limit {
			return value[:index]
		}
		i++
	}
	return value
}
