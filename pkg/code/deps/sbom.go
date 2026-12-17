package deps

// OZ-013: CycloneDX 1.5 style component list.

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/atg06/vigil/pkg/core"
)

// PURL builds a package URL for a dependency.
func PURL(p Package) string {
	typ := map[string]string{EcoGo: "golang", EcoNPM: "npm", EcoPyPI: "pypi", EcoCrates: "cargo", EcoPackagist: "composer"}[p.Ecosystem]
	if typ == "" {
		typ = "generic"
	}
	name := p.Name
	if p.Ecosystem == EcoPyPI {
		name = strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	}
	segs := strings.Split(name, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return fmt.Sprintf("pkg:%s/%s@%s", typ, strings.Join(segs, "/"), url.PathEscape(strings.TrimPrefix(p.Version, "v")))
}

type bomComponent struct {
	Type    string `json:"type"`
	BomRef  string `json:"bom-ref"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	Props   []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties,omitempty"`
}

// WriteSBOM writes a CycloneDX 1.5 JSON document for pkgs.
func WriteSBOM(w io.Writer, pkgs []Package) error {
	uuid := make([]byte, 16)
	_, _ = rand.Read(uuid)
	uuid[6] = uuid[6]&0x0f | 0x40
	uuid[8] = uuid[8]&0x3f | 0x80
	comps := make([]bomComponent, 0, len(pkgs))
	seen := map[string]bool{}
	for _, p := range pkgs {
		ref := PURL(p)
		if seen[ref] {
			continue
		}
		seen[ref] = true
		c := bomComponent{Type: "library", BomRef: ref, Name: p.Name, Version: strings.TrimPrefix(p.Version, "v"), PURL: ref}
		c.Props = append(c.Props, struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}{"vigil:ecosystem", p.Ecosystem})
		if p.File != "" {
			c.Props = append(c.Props, struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			}{"vigil:file", p.File})
		}
		comps = append(comps, c)
	}
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:]),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "vigil", "version": core.Version}}},
		},
		"components": comps,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
