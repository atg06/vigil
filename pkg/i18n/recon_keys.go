package i18n

// OZ-007 OZ-008 OZ-009: catalog keys for the recon commands (ports, subdomain, probe).
func init() {
	add := func(k, e, t string) { en[k] = e; tr[k] = t }
	add("ports.summary", "TCP connect port scan with banner grabbing and service guess", "Banner okuma ve servis tahmini ile TCP connect port taraması")
	add("ports.flag.host", "target host or IP", "hedef sunucu veya IP")
	add("ports.flag.p", "ports: top100, top1000, 1-1024, 22,80,443 or a mix", "portlar: top100, top1000, 1-1024, 22,80,443 veya karışık")
	add("ports.none", "no open ports found on %s", "%s üzerinde açık port bulunamadı")
	add("ports.open", "%d open port(s) on %s", "%s üzerinde %d açık port")
	add("subdomain.summary", "subdomain enumeration (wordlist DNS brute force + crt.sh passive source)", "alt alan adı keşfi (wordlist DNS brute force + crt.sh pasif kaynak)")
	add("subdomain.flag.d", "target domain (example.com)", "hedef alan adı (example.com)")
	add("subdomain.flag.w", "wordlist file (default: built-in list)", "wordlist dosyası (varsayılan: gömülü liste)")
	add("subdomain.flag.passive", "also query the crt.sh certificate transparency log", "crt.sh sertifika şeffaflık kaydını da sorgula")
	add("subdomain.flag.nobrute", "skip the wordlist brute force", "wordlist brute force adımını atla")
	add("subdomain.flag.dns", "custom DNS server (ip or ip:port)", "özel DNS sunucusu (ip veya ip:port)")
	add("subdomain.none", "no subdomains found for %s", "%s için alt alan adı bulunamadı")
	add("subdomain.found", "%d subdomain(s) found for %s", "%s için %d alt alan adı bulundu")
	add("probe.summary", "HTTP probe: status, title, server, redirect chain and technology detection", "HTTP probe: durum, başlık, sunucu, yönlendirme zinciri ve teknoloji tespiti")
	add("probe.flag.u", "target URL or host (comma separated for several)", "hedef URL veya sunucu (birden fazlası için virgülle)")
	add("probe.flag.l", "file with one target per line", "satır başına bir hedef içeren dosya")
	add("probe.none", "no live HTTP service found", "canlı HTTP servisi bulunamadı")
	add("recon.missing", "missing required flag: %s", "gerekli bayrak eksik: %s")
	add("recon.written", "results written to %s", "sonuçlar %s dosyasına yazıldı")
	add("recon.interrupted", "interrupted: %v", "kesildi: %v")
}
