package i18n

// OZ-012 OZ-013: message keys for the secrets and deps commands.

func init() {
	add := func(key, enMsg, trMsg string) {
		en[key] = enMsg
		tr[key] = trMsg
	}
	add("code.secrets.summary", "scan a directory/git repo for hard-coded secrets", "dizinde/git deposunda gömülü gizli anahtarları tara")
	add("code.deps.summary", "match project dependencies against a local OSV database", "proje bağımlılıklarını yerel OSV veritabanıyla eşleştir")
	add("code.flag.path", "directory or file to scan", "taranacak dizin veya dosya")
	add("code.flag.git_history", "also scan git history (git log -p)", "git geçmişini de tara (git log -p)")
	add("code.flag.ignore", "extra ignore pattern (repeatable, comma separated)", "ek yok sayma deseni (virgülle ayrılmış)")
	add("code.flag.max_size", "skip files larger than this many bytes", "bu bayttan büyük dosyaları atla")
	add("code.flag.db", "OSV database: JSON file or directory of .json files", "OSV veritabanı: JSON dosyası veya .json dosyaları içeren dizin")
	add("code.flag.sbom", "print a CycloneDX 1.5 component list instead of scanning", "tarama yerine CycloneDX 1.5 bileşen listesi yazdır")
	add("code.secrets.desc", "Possible hard-coded credential detected: %s.", "Olası gömülü kimlik bilgisi tespit edildi: %s.")
	add("code.secrets.fix", "Revoke and rotate the credential, load it from the environment or a secret manager, and purge it from git history.", "Anahtarı iptal edip yenileyin, ortam değişkeninden veya gizli yöneticisinden okuyun ve git geçmişinden temizleyin.")
	add("code.secrets.stats", "scanned %d file(s), skipped %d, %d rule(s)", "%d dosya tarandı, %d atlandı, %d kural")
	add("code.secrets.git_skip", "git history skipped (git not found or not a repository)", "git geçmişi atlandı (git yok veya depo değil)")
	add("code.secrets.git_stats", "git history: %d commit(s) scanned", "git geçmişi: %d commit tarandı")
	add("code.col.severity", "SEVERITY", "ÖNEM")
	add("code.col.rule", "RULE", "KURAL")
	add("code.col.location", "LOCATION", "KONUM")
	add("code.col.secret", "SECRET", "GİZLİ DEĞER")
	add("code.col.id", "ID", "KİMLİK")
	add("code.col.package", "PACKAGE", "PAKET")
	add("code.col.version", "VERSION", "SÜRÜM")
	add("code.col.fixed", "FIXED IN", "DÜZELTME")
	add("code.deps.stats", "parsed %d package(s) from %d file(s), %d vulnerable", "%d dosyadan %d paket okundu, %d zafiyetli")
	add("code.deps.nodb", "no -db given: listing packages only (use -sbom for a component list)", "-db verilmedi: yalnız paketler listeleniyor (bileşen listesi için -sbom)")
	add("code.deps.desc", "%s %s is affected by %s.", "%s %s sürümü %s kaydından etkileniyor.")
	add("code.deps.fix", "Upgrade %s to %s or later.", "%s paketini %s veya üstüne yükseltin.")
	add("code.deps.nofix", "No fixed version is listed; check the advisory for mitigations.", "Düzeltilmiş sürüm yok; önlemler için tavsiye metnine bakın.")
	add("code.err.path", "cannot read path %q: %v", "%q yolu okunamadı: %v")
	add("code.err.db", "cannot load OSV database: %v", "OSV veritabanı yüklenemedi: %v")
	add("code.err.output", "cannot write output: %v", "çıktı yazılamadı: %v")
	add("code.no_findings", "no findings", "bulgu yok")
}
