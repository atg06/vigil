package i18n

// OZ-004 OZ-005 OZ-017: catalog keys for the `templates` and `validate` commands.
func init() {
	add := func(k, e, t string) { en[k] = e; tr[k] = t }
	add("templates.summary", "run detection templates (http, dns, tcp, ssl) against targets", "tespit şablonlarını (http, dns, tcp, ssl) hedeflere karşı çalıştır")
	add("templates.flag.t", "template file or directory (repeatable, comma separated)", "şablon dosyası veya dizini (tekrarlanabilir, virgülle ayrılmış)")
	add("templates.flag.u", "target URL or host (comma separated for several)", "hedef URL veya sunucu (birden fazlası için virgülle)")
	add("templates.flag.l", "file with one target per line", "satır başına bir hedef içeren dosya")
	add("templates.flag.severity", "only run templates with these severities (info,low,medium,high,critical)", "yalnız bu önem seviyelerindeki şablonları çalıştır (info,low,medium,high,critical)")
	add("templates.flag.tags", "only run templates with any of these tags", "yalnız bu etiketlerden herhangi birini taşıyan şablonları çalıştır")
	add("templates.flag.etags", "exclude templates with any of these tags", "bu etiketlerden herhangi birini taşıyan şablonları hariç tut")
	add("templates.flag.id", "only run templates with these ids", "yalnız bu kimliklere sahip şablonları çalıştır")
	add("templates.flag.stats", "print run statistics", "çalıştırma istatistiklerini yazdır")
	add("templates.flag.intrusive", "also run destructive/intrusive templates (off by default)", "yıkıcı/müdahaleci şablonları da çalıştır (varsayılan kapalı)")
	add("templates.missing_t", "no template path: pass -t <dir|file> (or create ./templates)", "şablon yolu yok: -t <dizin|dosya> verin (veya ./templates oluşturun)")
	add("templates.missing_target", "no target: pass -u <url> or -l <file>", "hedef yok: -u <url> veya -l <dosya> verin")
	add("templates.none_loaded", "no templates to run after loading and filtering", "yükleme ve filtreleme sonrası çalıştırılacak şablon yok")
	add("templates.loaded", "templates loaded: %d (files: %d, filtered out: %d, intrusive skipped: %d)", "yüklenen şablon: %d (dosya: %d, filtrelenen: %d, atlanan müdahaleci: %d)")
	add("templates.load_error", "warning: %v", "uyarı: %v")
	add("templates.bad_format", "unsupported format %q for this command (use json or jsonl)", "bu komut için desteklenmeyen biçim %q (json veya jsonl kullanın)")
	add("templates.written", "results written to %s", "sonuçlar %s dosyasına yazıldı")
	add("templates.stats", "stats: %d template(s) x %d target(s) = %d job(s), %d request(s), %d cache hit(s), %d match(es), %d error(s), %s", "istatistik: %d şablon x %d hedef = %d iş, %d istek, %d önbellek isabeti, %d eşleşme, %d hata, %s")
	add("templates.interrupted", "interrupted: %v", "kesildi: %v")
	add("validate.summary", "validate template files (schema, matchers, regexes, DSL)", "şablon dosyalarını doğrula (şema, matcher, regex, DSL)")
	add("validate.flag.t", "template file or directory (repeatable)", "şablon dosyası veya dizini (tekrarlanabilir)")
	add("validate.flag.strict", "treat warnings as errors", "uyarıları hata say")
	add("validate.flag.json", "print issues as JSON", "sorunları JSON olarak yazdır")
	add("validate.ok", "%d template file(s) validated, no issues", "%d şablon dosyası doğrulandı, sorun yok")
	add("validate.summary_line", "%d file(s): %d error(s), %d warning(s)", "%d dosya: %d hata, %d uyarı")
	add("validate.missing_t", "no path: pass -t <dir|file>", "yol yok: -t <dizin|dosya> verin")
}
