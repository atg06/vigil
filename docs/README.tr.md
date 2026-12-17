# Vigil

Vigil, Go ile yazılmış tek binary'lik bir güvenlik değerlendirme aracıdır. Ana bilgisayar ve web keşfi, TLS ve web duruşu denetimi, gizli anahtar ve bağımlılık taraması ile yalnızca tespit yapan, Nuclei uyumlu bir şablon motoru içerir. Hiçbir şeyi sömürmez.

- Tek statik binary, sıfır üçüncü taraf bağımlılığı (yalnız Go standart kütüphanesi).
- Derlemede doğrulanan, gömülü 105 yalnız-tespit şablonu.
- Nuclei uyumlu şablon alt kümesi (http, dns, tcp/network, ssl).
- 12 komut, 6 çıktı formatı, İngilizce ve Türkçe arayüz (`--lang tr`).
- Kapsam kilidi: ağ taraması yapan komutlar `-scope` veya `-authorized` olmadan çalışmaz.

> **Yasal ve etik uyarı.** Yalnız sahibi olduğunuz veya test etmek için açık, yazılı izniniz bulunan sistemleri tarayın. Yetkisiz tarama yasa dışı olabilir. Vigil'in kapsam kilidi bir emniyet önlemidir, yetkilendirmenin yerini tutmaz.

## Özellikler

| Alan | Komut | Ne yapar |
|---|---|---|
| Şablonlar | `templates` | http, dns, tcp ve ssl üzerinde tespit şablonlarını çalıştırır |
| Web keşfi | `probe` | Durum, başlık, sunucu, yönlendirme zinciri ve teknoloji tespiti |
| Portlar | `ports` | Banner okuma ve servis tahmini içeren TCP connect taraması |
| Alt alan adları | `subdomain` | Wordlist ile DNS brute force, isteğe bağlı crt.sh pasif kaynağı |
| TLS | `tls` | Protokol sürümleri, şifre takımları, sertifika denetimi |
| Web duruşu | `posture` | Güvenlik başlıkları, çerez bayrakları, CORS, CSP analizi |
| Gizli anahtarlar | `secrets` | Dizin veya git geçmişinde sabit kodlanmış gizli değer taraması |
| Bağımlılıklar | `deps` | Kilit dosyalarını yerel OSV veritabanıyla eşleştirir, SBOM üretebilir |
| Tam boru hattı | `scan` | Probe, port, TLS, duruş ve şablonlar; dereceli rapor |
| Doğrulama | `validate` | Şablon dosyaları için şema, matcher ve regex denetimi |
| Meta | `help`, `version` | Yardım ve sürüm çıktısı |

## Kurulum

Go 1.24 veya üstü ile:

```sh
go install github.com/atg06/vigil/cmd/vigil@latest
```

Kaynaktan derleme:

```sh
git clone https://github.com/atg06/vigil.git
cd vigil
go build -o vigil ./cmd/vigil
./vigil version
```

Makefile ile:

```sh
make build          # ./vigil
make test           # go test ./...
make lint-templates # gömülü şablonları doğrula
make release-local  # dist/ altına altı binary derle
```

105 şablon binary'nin içine gömülüdür; kurulu `vigil`, diskte hiçbir şablon dosyası olmadan çalışır.

## Hızlı başlangıç

Her ağ komutu bir kapsam dosyası veya açık `-authorized` bayrağı ister. Kapsam dosyası alan adlarını, `*.wildcard` girdilerini, CIDR aralıklarını ve IP'leri listeler; `!` öneki bir girdiyi dışlar; `#` yorum başlatır.

```text
example.com
*.example.com
192.0.2.0/24
!admin.example.com
```

Örnekler (hedefleri yetkili olduğunuz sistemlerle değiştirin):

```sh
# Web uygulamasını keşfet (durum, başlık, sunucu, teknoloji)
vigil probe -u https://app.example.com -scope scope.txt

# Bir host için ilk 100 port, ardından yalnız 22 ve 443
vigil ports -host 192.0.2.10 -p top100 -scope scope.txt
vigil ports -host 192.0.2.10 -p 22,443 -scope scope.txt

# Alt alan adları: wordlist brute force ve crt.sh pasif sorgusu
vigil subdomain -d example.com -w subdomains.txt -passive -scope scope.txt

# Bir host için TLS denetimi (varsayılan port 443)
vigil tls -host example.com:443 -scope scope.txt

# Web duruşu: başlıklar, çerezler, CORS
vigil posture -u https://app.example.com -scope scope.txt

# Şablonlar: yerleşik kütüphaneden yalnız yüksek ve kritik tespitler
vigil templates -u https://app.example.com -scope scope.txt -severity high,critical

# HTML raporlu tam boru hattı
vigil scan -u https://app.example.com -scope scope.txt -o report.html

# Yerel komutlar kapsam dosyası istemez
vigil secrets -path ./myrepo -git-history
vigil deps -path ./myrepo -db ./osv-db
vigil validate -t templates
```

Yetkiyi onayladığınız ama kapsam dosyanız yoksa `-scope` yerine `-authorized` kullanın:

```sh
vigil probe -u https://staging.example.com -authorized
```

## Çıktı formatları

Dosyaya yazmak için `-format` ile birlikte `-o` kullanın; yalnızca `-format` verirseniz çıktı stdout'a gider.

| Format | Tipik kullanım |
|---|---|
| `table` | Varsayılan terminal çıktısı |
| `json` | Kanıt dahil tüm bulgular, betikler için |
| `jsonl` | Satır başına bir bulgu, günlük boru hatları için |
| `sarif` | SARIF 2.1.0, GitHub Code Scanning ve diğer SARIF araçları için |
| `md` | Markdown rapor |
| `html` | Koyu tema ve filtreleri olan tek dosya HTML rapor |

`-format` verilmezse dosya uzantısı formatı belirler: `.html`, `.sarif`, `.md` ve `.jsonl` rapor paketiyle yazılır; `.json` ve bilinmeyen uzantılar eski zengin JSON çıktısını korur.

### SARIF'i GitHub Code Scanning'e yükleme

```yaml
name: vigil-secrets

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.24'
      - run: go install github.com/atg06/vigil/cmd/vigil@latest
      - name: Gizli anahtar taraması
        run: vigil secrets -path . -fail-on none -format sarif -o vigil.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vigil.sarif
```

### Çıkış kodları

| Kod | Anlamı |
|---|---|
| `0` | Temiz; ya da `-fail-on` (varsayılan `high`) eşiğinde veya üzerinde bulgu yok |
| `1` | `-fail-on` eşiğinde veya üzerinde bulgu var (`none` bunu kapatır) |
| `2` | Hata: hatalı bayrak veya eksik kapsam gibi |

## Arayüz dili

```sh
vigil validate -t templates -lang tr
vigil templates -u https://app.example.com -scope scope.txt -lang tr
```

## Şablonlar

Şablonlar Nuclei uyumlu bir alt kümede yazılmış YAML dosyalarıdır. Bir şablon bir durumun nasıl tespit edileceğini tarif eder, nasıl sömürüleceğini değil:

```yaml
id: exposed-git-config
info:
  name: 'Exposed Git repository configuration (.git/config)'
  author: vigil
  severity: high
  description: 'The .git/config file is reachable over HTTP.'
  remediation: 'Deny access to .git in the web server configuration.'
  reference:
    - 'https://cwe.mitre.org/data/definitions/538.html'
  tags: exposure,git,config
http:
  - method: GET
    path:
      - '{{BaseURL}}/.git/config'
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        regex:
          - '\[core\]'
```

Yerleşik kütüphane; açığa çıkmış dosyaları, yanlış yapılandırmaları, yönetim panellerini, teknoloji parmak izlerini, sahiplenme (takeover) parmak izlerini, eksik güvenlik başlıklarını, DNS kayıtlarını (SPF, DMARC, MX, NS, CNAME), TCP servis banner'larını ve SSL denetimlerini kapsar. `destructive: true` işaretli şablonlar, `-include-intrusive` verilmedikçe atlanır. Şablon yazım rehberi [TEMPLATES.tr.md](TEMPLATES.tr.md) dosyasındadır ([İngilizce](TEMPLATES.md)).

Şablon arama sırası: önce `-t`, sonra `VIGIL_TEMPLATES` ortam değişkeni, sonra binary'nin yanındaki `./templates`, sonra çalışma dizinindeki `./templates`, en son gömülü kütüphane.

## Mimari

```text
cmd/vigil          CLI giriş noktası
pkg/cli            komut kaydı, ortak bayraklar, çıkış kodları
pkg/scope          kapsam kilidi
pkg/netx           hız sınırlı HTTP istemcisi ve dialer
pkg/templates      şablon modeli, yükleyici, motor (http, dns, tcp, ssl), DSL
pkg/recon/*        ports, subdomain, probe
pkg/audit/*        tlsaudit, webposture
pkg/code/*         secrets, deps
pkg/report         terminal, JSON, JSONL, SARIF, Markdown ve HTML çıktısı
pkg/workflow       tarama boru hattı ve not
internal/yaml      YAML alt küme ayrıştırıcı (bağımlılıksız)
templates/         gömülü yalnız-tespit şablon kütüphanesi
```

Veri akışı ve özellik haritası için [ARCHITECTURE.md](ARCHITECTURE.md) dosyasına bakın.

## Nuclei ile farklar

Vigil, Nuclei şablon biçiminin bir alt kümesini okur. Nuclei için yazılmış şablonlar değişiklik yapılmadan çalışmayabilir.

Desteklenenler: `http` (method, path, headers, body, redirects, `matchers-condition`, word, regex, status, size, dsl ve binary matcher'ları, `part`, `negative`, `stop-at-first-match`, regex, kval, json ve dsl extractor'ları), `dns` (A, AAAA, CNAME, TXT, MX, NS), `tcp` ve `network` (inputs, `read-size`) ve `ssl`.

Desteklenmeyenler:

- **YAML anchor ve alias'ları** (`&ad` ve `*ad`). Açılmazlar ve doğrulamada hata verirler.
- **Workflow'lar.**
- **Headless tarayıcı şablonları.**
- **`code` protokolü.** Uyarı ile yok sayılır.
- **CAA DNS sorguları.** Go standart kütüphanesi CAA kayıtlarını çözemez; motor bu blokları atlar ve `validate` uyarır.
- **Interactsh (bant dışı) etkileşimleri.** Bilinmeyen anahtarlar uyarı üretir ve yok sayılır.
- **Güvensiz ham istekler.** `unsafe: true` içeren şablonlar yüklenmez.
- **Diğer desteklenmeyen anahtarlar.** `file`, `javascript`, `websocket`, `whois`, `self-contained` ve `signature` desteklenmeyen olarak bildirilir.

Diğer bilinen sınırlar: Standart kütüphane NXDOMAIN ile NODATA farkını vermediği için DNS sorguları bu ikisini ayırt edemez.

## Katkı

Bkz. [CONTRIBUTING.md](CONTRIBUTING.md). Vigil'in kendisindeki güvenlik açıklarını [SECURITY.md](SECURITY.md) içindeki süreçle bildirin.

## Lisans

License: Apache-2.0.
