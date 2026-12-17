// Package i18n provides en/tr message catalogs. OZ-015
package i18n

import (
	"fmt"
	"sort"
	"sync"
)

var (
	mu   sync.RWMutex
	lang = "en"
)

// SetLang selects "en" or "tr"; unknown values fall back to "en".
func SetLang(l string) {
	mu.Lock()
	defer mu.Unlock()
	if _, ok := catalogs[l]; ok {
		lang = l
	} else {
		lang = "en"
	}
}

// Lang returns the active language.
func Lang() string { mu.RLock(); defer mu.RUnlock(); return lang }

// T translates key using the active language (fallback: en, then key).
func T(key string, args ...any) string {
	mu.RLock()
	l := lang
	mu.RUnlock()
	msg, ok := catalogs[l][key]
	if !ok {
		msg, ok = catalogs["en"][key]
	}
	if !ok {
		msg = key
	}
	if len(args) == 0 {
		return msg
	}
	return fmt.Sprintf(msg, args...)
}

// Keys returns the sorted keys of a language catalog.
func Keys(l string) []string {
	var ks []string
	for k := range catalogs[l] {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

var catalogs = map[string]map[string]string{"en": en, "tr": tr}

var en = map[string]string{
	"scope.empty":          "no scope defined: pass --scope <file> or --authorized to confirm you are allowed to test this target",
	"scope.out":            "target %q is outside the defined scope",
	"scope.invalid_target": "invalid target %q",
	"scope.excluded":       "target %q is explicitly excluded by scope",
	"scope.private_warn":   "warning: target %q is a private/internal address",
	"cli.usage":            "Usage: vigil <command> [flags]",
	"cli.commands":         "Commands:",
	"cli.unknown":          "unknown command %q",
	"cli.help_hint":        "run 'vigil help' for usage",
	"cli.version":          "vigil version %s",
	"cli.no_findings":      "no findings",
	"cli.findings":         "%d finding(s)",
	"cli.error":            "error: %v",
	"cli.help.summary":     "show help",
	"cli.version.summary":  "print version",
	"cli.flag.scope":       "scope file (domains, *.wildcards, CIDRs, IPs; '!' excludes)",
	"cli.flag.authorized":  "confirm you are authorized to test the target (when no scope file)",
	"cli.flag.lang":        "interface language: en|tr",
	"cli.flag.c":           "concurrency",
	"cli.flag.rl":          "max requests per second",
	"cli.flag.timeout":     "per-request timeout",
	"cli.flag.o":           "output file",
	"cli.flag.format":      "output format: json|jsonl|sarif|md|html",
	"cli.flag.silent":      "hide banner and progress",
	"cli.flag.fail_on":     "exit 1 when a finding at or above this severity exists (info|low|medium|high|critical|none)",
	"cli.bad_severity":     "invalid --fail-on value %q",
	"sev.info":             "Info",
	"sev.low":              "Low",
	"sev.medium":           "Medium",
	"sev.high":             "High",
	"sev.critical":         "Critical",
	"mod.template":         "Templates",
	"mod.ports":            "Port scan",
	"mod.tls":              "TLS audit",
	"mod.posture":          "Web posture",
	"mod.secrets":          "Secrets",
	"mod.deps":             "Dependencies",
	"mod.probe":            "HTTP probe",
	"mod.subdomain":        "Subdomains",
}

var tr = map[string]string{
	"scope.empty":          "kapsam tanımlı değil: --scope <dosya> verin veya bu hedefi test etme yetkiniz olduğunu --authorized ile onaylayın",
	"scope.out":            "hedef %q tanımlı kapsamın dışında",
	"scope.invalid_target": "geçersiz hedef %q",
	"scope.excluded":       "hedef %q kapsam tarafından açıkça hariç tutulmuş",
	"scope.private_warn":   "uyarı: hedef %q özel/iç ağ adresi",
	"cli.usage":            "Kullanım: vigil <komut> [bayraklar]",
	"cli.commands":         "Komutlar:",
	"cli.unknown":          "bilinmeyen komut %q",
	"cli.help_hint":        "kullanım için 'vigil help' çalıştırın",
	"cli.version":          "vigil sürüm %s",
	"cli.no_findings":      "bulgu yok",
	"cli.findings":         "%d bulgu",
	"cli.error":            "hata: %v",
	"cli.help.summary":     "yardımı göster",
	"cli.version.summary":  "sürümü yazdır",
	"cli.flag.scope":       "kapsam dosyası (alan adı, *.joker, CIDR, IP; '!' hariç tutar)",
	"cli.flag.authorized":  "kapsam dosyası yoksa hedefi test etme yetkinizi onaylayın",
	"cli.flag.lang":        "arayüz dili: en|tr",
	"cli.flag.c":           "eşzamanlılık",
	"cli.flag.rl":          "saniyedeki en fazla istek",
	"cli.flag.timeout":     "istek başına zaman aşımı",
	"cli.flag.o":           "çıktı dosyası",
	"cli.flag.format":      "çıktı biçimi: json|jsonl|sarif|md|html",
	"cli.flag.silent":      "banner ve ilerlemeyi gizle",
	"cli.flag.fail_on":     "bu seviye veya üstünde bulgu varsa 1 ile çık (info|low|medium|high|critical|none)",
	"cli.bad_severity":     "geçersiz --fail-on değeri %q",
	"sev.info":             "Bilgi",
	"sev.low":              "Düşük",
	"sev.medium":           "Orta",
	"sev.high":             "Yüksek",
	"sev.critical":         "Kritik",
	"mod.template":         "Şablonlar",
	"mod.ports":            "Port taraması",
	"mod.tls":              "TLS denetimi",
	"mod.posture":          "Web duruşu",
	"mod.secrets":          "Gizli anahtarlar",
	"mod.deps":             "Bağımlılıklar",
	"mod.probe":            "HTTP probe",
	"mod.subdomain":        "Alt alan adları",
}
