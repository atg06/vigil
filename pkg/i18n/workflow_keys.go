package i18n

// OZ-016: catalog keys for `vigil scan` (en/tr kept equal).
func init() {
	add := func(k, e, t string) { en[k] = e; tr[k] = t }
	add("scan.summary", "full pipeline: probe, ports, TLS, web posture and templates with a score", "tam boru hattı: probe, port, TLS, web duruşu ve şablonlar; skorlu özet")
	add("scan.flag.u", "target URL or host (comma separated for several)", "hedef URL veya sunucu (birden fazlası için virgülle)")
	add("scan.flag.l", "file with one target per line", "satır başına bir hedef içeren dosya")
	add("scan.flag.modules", "modules to run: probe,ports,tls,posture,templates (default: all)", "çalışacak modüller: probe,ports,tls,posture,templates (varsayılan: hepsi)")
	add("scan.flag.ports", "ports for the port scan: top100, top1000, 1-1024, 22,80", "port taraması için portlar: top100, top1000, 1-1024, 22,80")
	add("scan.flag.t", "template file or directory (repeatable; default: auto-detect, then built-in library)", "şablon dosyası veya dizini (tekrarlanabilir; varsayılan: otomatik bul, yoksa gömülü kütüphane)")
	add("scan.flag.intrusive", "also run intrusive templates", "müdahaleci şablonları da çalıştır")
	add("scan.missing", "no target: use -u <url|host> or -l <file>", "hedef yok: -u <url|host> veya -l <dosya> kullanın")
	add("scan.bad_module", "unknown module %q (want probe, ports, tls, posture, templates)", "bilinmeyen modül %q (probe, ports, tls, posture, templates olmalı)")
	add("scan.module_error", "module %s failed: %v", "%s modülü başarısız: %v")
	add("scan.templates_source", "templates: %d loaded from %s", "şablonlar: %s kaynağından %d adet yüklendi")
	add("scan.title", "Scan summary", "Tarama özeti")
	add("scan.grade", "Grade", "Not")
	add("scan.col.module", "MODULE", "MODÜL")
	add("scan.col.findings", "FINDINGS", "BULGU")
	add("scan.col.time", "TIME", "SÜRE")
	add("scan.col.status", "STATUS", "DURUM")
	add("scan.status.ok", "ok", "tamam")
	add("scan.status.failed", "failed", "hata")
	add("scan.status.skipped", "skipped", "atlandı")
	add("scan.all_failed", "every module failed", "tüm modüller başarısız oldu")
}
