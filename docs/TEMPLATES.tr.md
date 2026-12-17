# Vigil Şablon Yazım Rehberi

Vigil şablonları, **Nuclei uyumlu bir alt kümede** yazılmış YAML dosyalarıdır. Bir durumun nasıl *tespit edileceğini* anlatır, asla nasıl istismar edileceğini değil. Kütüphane `templates/` altındadır (OZ-006) ve `vigil validate -t templates/` ile `go run ./internal/tools/yamlcheck` komutlarıyla doğrulanır.

## Yalnız tespit ilkesi

Her şablon, test yetkiniz olan bir sistemde çalıştırılmaya güvenli olmalıdır:

- HTTP: yalnız `GET`, `HEAD`, `OPTIONS`. Veri değiştiren istek, kimlik doğrulama denemesi ya da zafiyet tetikleyen yük yok.
- TCP: yalnız banner okuma ya da zararsız bilgi komutları (`PING`, `stats`, düz `GET /`). Anonim bile olsa oturum açma yok.
- Büyük ya da hassas kaynaklar (heap dump, yedek) yalnız `HEAD` ve başlıklarla kontrol edilir.
- Eşleşme "bu var gibi görünüyor" demektir, "istismar edilebilir" demek değildir. Takeover ve yedek şablonları "doğrulama gerekir" der.
- Uydurma CVE kullanılmaz. CWE, OWASP, MDN, RFC ya da resmi doküman referansı verin.

## Dizin düzeni

```
templates/
  exposures/        açığa çıkan dosya ve uç noktalar
  misconfiguration/ riskli varsayılanlar, debug modları, açık servisler
  panels/           yönetim ve giriş arayüzleri
  technologies/     teknoloji ve sürüm parmak izleri
  takeovers/        sahipsiz kaynak parmak izleri
  headers/          eksik HTTP güvenlik başlıkları
  dns/              DNS kayıt kontrolleri
  network/          TCP banner ve kimlik doğrulamasız servisler
  ssl/              sertifika ve protokol kontrolleri
```

Dosya adı `id` + `.yaml` olmalıdır. ID, küçük harf ve tire ile yazılır ve klasör önekini taşır: `exposed-`, `misconfig-`, `panel-`, `tech-`, `takeover-`, `header-`, `dns-`, `network-`, `ssl-`.

## Üst düzey alanlar

```yaml
id: exposed-git-config
info:
  name: 'Exposed Git repository configuration (.git/config)'
  author: vigil
  severity: high            # info | low | medium | high | critical
  description: 'Ne bulundu ve neden önemli (İngilizce).'
  remediation: 'Nasıl düzeltilir.'
  reference:
    - 'https://cwe.mitre.org/data/definitions/538.html'
  classification:
    cwe-id: CWE-538
  metadata:
    confidence: high
    detection-only: true
  tags: exposure,git,config   # virgülle ayrılmış
http: [...]                 # ve/veya dns, tcp, ssl
```

Zorunlu: `id`, `info.name`, `info.author`, `info.severity`, `info.description`, `info.remediation`, en az bir `info.reference`, `info.tags` ve matcher içeren en az bir protokol bloğu.

## Protokol blokları

### http

| Alan | Anlamı |
|---|---|
| `method` | `GET`, `HEAD`, `OPTIONS` |
| `path` | URL listesi, genelde `{{BaseURL}}/...` |
| `headers` | istek başlıkları (map) |
| `redirects`, `max-redirects` | yönlendirme takibi |
| `stop-at-first-match` | ilk eşleşen yolda dur |
| `matchers-condition` | `and` veya `or` (birden çok matcher varsa zorunlu) |
| `matchers`, `extractors` | aşağıya bakın |

### dns

`name: '{{FQDN}}'` (ya da `_dmarc.{{FQDN}}` gibi), `type: A|CNAME|MX|NS|TXT|CAA`; matcher'lar `part: answer` kullanır.

### tcp (takma ad: network)

`host: ['{{Hostname}}:6379']`, `inputs: [{data: "PING\r\n"}]`, `read-size`, yanıt üzerinde matcher'lar. Yalnız banner okumak için `inputs` yazmayın.

### ssl

`address: '{{Host}}:{{Port}}'`; `dsl` türündeki matcher'lar `tls_version`, `cipher`, `subject_cn`, `expired`, `self_signed`, `mismatched`, `not_after` alanlarını kullanır.

## Matcher'lar

Türler: `word`, `regex`, `status`, `size`, `dsl`, `binary`.
Seçenekler: `part` (`body`, `header`, `all`, `answer`), `condition` (tek matcher içindeki değerler için `and`/`or`), `negative: true`, `case-insensitive: true`, `name`.

DSL fonksiyonları: `contains`, `contains_all`, `contains_any`, `regex`, `len`, `to_lower`, `status_code`, `body`, `content_length`, `mmh3`, `base64`, `compare_versions`.

Değişkenler: `{{BaseURL}}`, `{{RootURL}}`, `{{Hostname}}`, `{{Host}}`, `{{Port}}`, `{{FQDN}}`.

## Extractor'lar

Türler: `regex` (`group` ile), `kval`, `json`, `dsl`; `internal: true` değeri çıktıdan gizler. Sürüm, banner ve iletişim bilgisi çıkarmak için kullanın.

## Yanlış pozitifleri azaltma

Bağımsız sinyalleri `matchers-condition: and` ile birleştirin:

1. durum kodu matcher'ı,
2. hedef dosyaya ya da ürüne özgü içerik imzası,
3. metin dosyaları için HTML'i reddeden negatif matcher (`<html`, `<!doctype html`, `<body`); çünkü birçok site 200 durumlu soft-404 sayfası döndürür.

Değerleri tek tırnakla (`'`) yazın; böylece düzenli ifadelerde ek ters eğik çizgi kaçışı gerekmez. Regex sözdizimi Go RE2'dir.

## Katkı kuralları

1. Şablonları kendi cümlelerinizle, özgün yazın; başka projelerden kopyalamayın.
2. Yalnız tespit: yıkıcı olan her şey `destructive: true` ister ve varsayılan kütüphaneye kabul edilmez.
3. Her şablonda açıklama, çözüm önerisi ve gerçek bir referans olsun.
4. Yerel `httptest` sunucusu ya da fixture ile test edin; canlı üçüncü taraf sisteme dokunmayın.
5. Göndermeden önce `go run ./internal/tools/yamlcheck templates` ve `vigil validate -t templates/` çalıştırın; ikisi de sıfır hata vermeli.
6. Severity, bulgu gerçekse etkiyi yansıtır: gizli bilgi ifşası high/critical, sürüm banner'ı info.
