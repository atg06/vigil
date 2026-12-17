// OZ-006: yamlcheck, templates/ kütüphanesini internal/yaml ile ayrıştırıp
// temel şema kurallarını doğrulayan geliştirici aracı.
// Kullanım: go run ./internal/tools/yamlcheck [dizin]   (varsayılan: templates)
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/atg06/vigil/internal/yaml"
)

var severities = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
var matcherTypes = map[string]bool{"word": true, "regex": true, "status": true, "size": true, "dsl": true, "binary": true}
var protocols = []string{"http", "dns", "tcp", "network", "ssl"}
var safeMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func strList(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, t)
	}
	return out
}

func checkRegexes(list any, where string, errs *[]string) {
	for _, rx := range strList(list) {
		if _, err := regexp.Compile(rx); err != nil {
			*errs = append(*errs, fmt.Sprintf("%s: regex derlenmiyor %q: %v", where, rx, err))
		}
	}
}

func checkBlock(proto string, blk map[string]any, errs *[]string) {
	if proto == "http" {
		if m, ok := blk["method"].(string); ok && !safeMethods[strings.ToUpper(m)] {
			*errs = append(*errs, "http: yalnız GET/HEAD/OPTIONS izinli, bulundu "+m)
		}
	}
	ms, _ := blk["matchers"].([]any)
	if len(ms) == 0 {
		*errs = append(*errs, proto+": matchers yok")
	}
	if len(ms) > 1 && str(blk, "matchers-condition") == "" {
		*errs = append(*errs, proto+": birden çok matcher için matchers-condition gerekli")
	}
	for i, e := range ms {
		m, _ := e.(map[string]any)
		t := str(m, "type")
		if !matcherTypes[t] {
			*errs = append(*errs, fmt.Sprintf("%s matcher[%d]: geçersiz type %q", proto, i, t))
			continue
		}
		if t == "regex" {
			checkRegexes(m["regex"], fmt.Sprintf("%s matcher[%d]", proto, i), errs)
		}
		if t != "regex" && m[map[string]string{"word": "words", "status": "status", "size": "size", "dsl": "dsl", "binary": "binary"}[t]] == nil {
			*errs = append(*errs, fmt.Sprintf("%s matcher[%d]: %s alanı yok", proto, i, t))
		}
	}
	xs, _ := blk["extractors"].([]any)
	for i, e := range xs {
		x, _ := e.(map[string]any)
		if str(x, "type") == "regex" {
			checkRegexes(x["regex"], fmt.Sprintf("%s extractor[%d]", proto, i), errs)
		}
	}
}

func checkFile(path string, ids map[string]string) []string {
	var errs []string
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{err.Error()}
	}
	v, err := yaml.Unmarshal(data)
	if err != nil {
		return []string{"ayrıştırma hatası: " + err.Error()}
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return []string{"kök bir map değil"}
	}
	id := str(doc, "id")
	if id == "" {
		errs = append(errs, "id boş")
	} else {
		if !regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString(id) {
			errs = append(errs, "id biçimi geçersiz: "+id)
		}
		if strings.TrimSuffix(filepath.Base(path), ".yaml") != id {
			errs = append(errs, "dosya adı id ile aynı değil")
		}
		if prev, dup := ids[id]; dup {
			errs = append(errs, "id tekil değil, ayrıca: "+prev)
		}
		ids[id] = path
	}
	info, _ := doc["info"].(map[string]any)
	for _, k := range []string{"name", "author", "severity", "description", "remediation"} {
		if str(info, k) == "" {
			errs = append(errs, "info."+k+" boş")
		}
	}
	if !severities[str(info, "severity")] {
		errs = append(errs, "info.severity geçersiz: "+str(info, "severity"))
	}
	if len(strList(info["reference"])) == 0 {
		errs = append(errs, "info.reference boş")
	}
	if str(info, "tags") == "" {
		errs = append(errs, "info.tags boş")
	}
	found := 0
	for _, p := range protocols {
		if list, ok := doc[p].([]any); ok && len(list) > 0 {
			found++
			for _, e := range list {
				if blk, ok := e.(map[string]any); ok {
					checkBlock(p, blk, &errs)
				} else {
					errs = append(errs, p+": blok bir map değil")
				}
			}
		}
	}
	if found == 0 {
		errs = append(errs, "hiç protokol bloğu yok (http/dns/tcp/network/ssl)")
	}
	return errs
}

func main() {
	dir := "templates"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	var files []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".yaml") {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	ids := map[string]string{}
	perDir := map[string]int{}
	bad := 0
	for _, f := range files {
		perDir[filepath.Base(filepath.Dir(f))]++
		if errs := checkFile(f, ids); len(errs) > 0 {
			bad++
			for _, e := range errs {
				fmt.Printf("HATA %s: %s\n", f, e)
			}
		}
	}
	var dirs []string
	for d := range perDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		fmt.Printf("%-18s %d\n", d, perDir[d])
	}
	fmt.Printf("TOPLAM: %d şablon, %d benzersiz id, %d hatalı dosya\n", len(files), len(ids), bad)
	if bad > 0 || len(files) == 0 {
		fmt.Println("HATA SAYISI: >0")
		os.Exit(1)
	}
	fmt.Println("HATA SAYISI: 0")
}
