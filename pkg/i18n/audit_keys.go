package i18n

// OZ-010 / OZ-011: CLI messages of the tls and posture commands.
func init() {
	add := func(en0, tr0 map[string]string) {
		for k, v := range en0 {
			en[k] = v
		}
		for k, v := range tr0 {
			tr[k] = v
		}
	}
	add(map[string]string{
		"tls.summary":      "audit TLS versions, cipher suites and certificate",
		"tls.flag.host":    "target host[:port] (default port 443)",
		"tls.flag.nochain": "skip system trust-store chain verification",
		"tls.missing_host": "missing -host",
		"tls.versions":     "Supported versions",
		"tls.ciphers":      "Weak cipher suites accepted",
		"tls.cert":         "Certificate",
		"tls.grade":        "Grade",
		"posture.summary":  "audit security headers, cookies and CORS of a web page",
		"posture.flag.url": "target URL",
		"posture.missing":  "missing -u",
		"posture.score":    "Posture score",
		"audit.none":       "none",
		"audit.wrote":      "report written to %s",
	}, map[string]string{
		"tls.summary":      "TLS sürümlerini, şifre takımlarını ve sertifikayı denetle",
		"tls.flag.host":    "hedef host[:port] (varsayılan port 443)",
		"tls.flag.nochain": "sistem güven deposuyla zincir doğrulamasını atla",
		"tls.missing_host": "-host eksik",
		"tls.versions":     "Desteklenen sürümler",
		"tls.ciphers":      "Kabul edilen zayıf şifre takımları",
		"tls.cert":         "Sertifika",
		"tls.grade":        "Not",
		"posture.summary":  "bir web sayfasının güvenlik başlıklarını, çerezlerini ve CORS'unu denetle",
		"posture.flag.url": "hedef URL",
		"posture.missing":  "-u eksik",
		"posture.score":    "Duruş skoru",
		"audit.none":       "yok",
		"audit.wrote":      "rapor %s dosyasına yazıldı",
	})
}
