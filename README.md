# OWASP Lab Scanner

Python ile yazılmış, komut satırından çalışan bir **web zafiyet tarayıcısı**. Varsayılan hedef, kendi bilgisayarınızda çalıştırdığınız [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) eğitim uygulamasıdır (`http://localhost:3000`).

Tarayıcı HTTP istekleri gönderir; gelen cevaplara göre **SQL injection**, **XSS** ve **güvenlik header** sorunlarını arar. Sonuçlar terminalde ve `reports/` altındaki JSON/HTML dosyalarında listelenir. Araç exploit çalıştırmaz; yalnızca test istekleri atar ve bulgu üretir.

Burp Suite veya ZAP değildir. Küçük, eğitim amaçlı bir projedir; rapor satırlarını üretim ortamında “kesin açık” saymadan önce elle doğrulamak gerekir.

Teknik ayrıntılar: [`SCAN-METHODOLOGY.md`](SCAN-METHODOLOGY.md) · Geliştirici: [`AGENTS.md`](AGENTS.md)

---

## Kurulum

**Gereksinimler:** Python 3.12+, Docker (Juice Shop), boş port 3000.

### Python sanal ortamı (`.venv`)

Projeye özel paketler sistem Python’unu kirletmemek için sanal ortam kullanılır. Klasör adı `.venv`; bir kez oluşturulur, her çalışma oturumunda etkinleştirilir.

```powershell
cd owasp-lab-scanner
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Windows PowerShell’de prompt’ta `(.venv)` görünür — komutlar bu ortamda çalışır.

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Ortamdan çıkmak: `deactivate`. `.venv` klasörü `.gitignore` içindedir; repoya eklenmez.

| Dosya | Ne için? |
|--------|----------|
| `requirements.txt` | Temel scanner (httpx, typer, …) |
| `requirements-browser.txt` | DOM XSS — Playwright |
| `requirements-dev.txt` | `audit-deps` — pip-audit |

**.env** (isteğe bağlı)

| Değişken | Varsayılan |
|----------|------------|
| `TARGET_URL` | `http://localhost:3000` |
| `REQUEST_TIMEOUT_SECONDS` | `15` |
| `REQUEST_DELAY_MS` | `150` |
| `CRAWL_MAX_PAGES` | `30` |

**Juice Shop**

```powershell
docker run -d -p 3000:3000 --name juice-shop bkimminich/juice-shop
# Zaten varsa: docker start juice-shop
```

Tarayıcı yalnızca `localhost` ve `127.0.0.1` adreslerine izin verir.

---

## Kullanım

Tüm komutlar proje klasöründe çalıştırılır; önce `.venv` etkinleştirilmiş olmalıdır (`Activate.ps1` veya `source .venv/bin/activate`):

```powershell
python cli.py <komut>
```

Hedef adresi vermezseniz `.env` içindeki `TARGET_URL` kullanılır. Başka bir lab portu için: `--target http://localhost:3000`.

### Önerilen akış

Juice Shop çalışıyor olmalı (`docker start juice-shop`). Ardından:

**1. Lab’ın ayakta olduğunu kontrol edin**

Tarayıcı hedefe tek bir HTTP isteği gönderir. `OK` ve `status: 200` görürseniz taramaya geçebilirsiniz.

```powershell
python cli.py ping
```

**2. Tam tarama çalıştırın**

Önce site haritası çıkarılır, sonra header, XSS ve SQLi modülleri çalışır. Bulgular `reports/` klasörüne yazılır.

```powershell
python cli.py scan all -r reports
```

**3. HTML raporunu açın**

Özet tablo `reports/scan.html` dosyasındadır.

```powershell
start reports\scan.html
```

macOS / Linux: `open reports/scan.html` veya `xdg-open reports/scan.html`

### Komutlar

| Komut | Ne işe yarar? |
|--------|----------------|
| `ping` | Tek HTTP isteği; site cevap veriyor mu |
| `crawl` | URL, API, form listesi (zafiyet aramaz) |
| `scan headers` | Güvenlik header ve çerez kontrolleri |
| `scan xss` | XSS testi (URL + isteğe bağlı tarayıcı) |
| `scan sqli` | Login vb. POST formlarda SQL injection testi |
| `scan all` | Crawl + üç modül + birleşik rapor |
| `audit-deps` | Bu Python projesinin pip CVE kontrolü (Juice Shop değil) |

---

### `scan all` (tam tarama)

En sık kullanılan komut. Sırayla:

```
1. crawl    — sitede neler var
2. headers  — bulunan URL’lerin header’ları
3. xss      — URL parametreleri + (varsa) Playwright ile SPA sayfaları
4. sqli     — POST formlar (login)
5. rapor    — reports/scan.json ve reports/scan.html
```

```powershell
python cli.py scan all -r reports
python cli.py scan all --no-crawl    # crawl atlanır; sabit path listesi (daha hızlı)
python cli.py scan all --no-dom      # Playwright atlanır; yalnızca GET ile XSS
```

Playwright kurulu değilse DOM adımı çalışmaz; bilgi `module_reports.xss.meta.dom` içinde yer alır.

---

### `ping`

```powershell
python cli.py ping
python cli.py ping --target http://localhost:3000
```

Status kodu, süre ve cevap boyutu. Taramadan önce lab kontrolü.

---

### `crawl`

```powershell
python cli.py crawl
python cli.py crawl -o reports/crawl.json
python cli.py crawl --max-pages 15
```

Site haritası üretir: sayfalar, API yolları, formlar, `/#/search` gibi SPA route’lar. Sonraki `scan` komutları bu listeyi kullanabilir. Zafiyet aramaz.

---

### `scan headers`

```powershell
python cli.py scan headers
python cli.py scan headers -o reports/headers.json
python cli.py scan headers --use-crawl
```

En fazla 20 URL taranır. Örnek bulgular: eksik CSP, eksik Referrer-Policy, zayıf CSP ayarları.

---

### `scan xss`

```powershell
python cli.py scan xss
python cli.py scan xss -o reports/xss.json
python cli.py scan xss --no-dom
```

İki tür test aynı komutta çalışır:

| Tür | Nasıl? |
|-----|--------|
| Yansıyan | `?param=test` gibi URL’lere istek; cevap gövdesinde test string aranır |
| DOM | Chromium ile `/#/search`, `/#/login` sayfaları açılır; input doldurulur |

Juice Shop arama API’si JSON döndürdüğü için yansıyan sonuç çoğu zaman boştur. Arama kutusu testi için Playwright kurun:

```powershell
pip install -r requirements-browser.txt
python -m playwright install chromium
python cli.py scan xss
```

`playwright` komutu PATH’te olmayabilir; kurulum için `python -m playwright` kullanın.

---

### `scan sqli`

```powershell
python cli.py scan sqli
python cli.py scan sqli -o reports/sqli.json
```

`POST /rest/user/login` üzerinde önce geçersiz giriş, ardından test payload’ları (`'`, `' OR 1=1--`, …). SQL hata metni, HTTP 500 veya başarılı oturum (token) bulgu olarak yazılabilir.

---

### `audit-deps`

```powershell
pip install -r requirements-dev.txt
python cli.py audit-deps
```

Scanner kodunun pip bağımlılıklarında bilinen güvenlik açığı arar. Juice Shop uygulamasını taramaz.

---

### Raporları okumak

`scan all -r reports` sonrası:

| Dosya | İçerik |
|-------|--------|
| `reports/scan.json` | Tüm bulgular, modül detayları |
| `reports/scan.html` | Tarayıcıda açılabilir tablo |

Her bulguda: `severity`, `title`, `detail`, `check_id`, `cwe`, `evidence`.

Terminal örneği:

```
[high] SQLI-OR1-AUTH-BYPASS — Possible SQLi authentication bypass
```

Juice Shop’ta sık görülen sonuç: birkaç header uyarısı ve login SQLi; XSS her zaman listede olmayabilir.

Raporlarda oturum token’ı olabilir; paylaşmadan önce dosyayı temizleyin.

Tek modül çıktısı için `-o` kullanın: `python cli.py scan sqli -o reports/sqli.json`

---

## Proje yapısı

```
cli.py                 # komutlar
app/
  config.py            # ayarlar, localhost kontrolü
  crawler/spider.py    # crawl
  scan_context.py      # hedef listeleri
  scan_pipeline.py     # scan all
  engine/http_client.py
  modules/             # headers, xss, dom_xss, sqli
  reporter/html_report.py
reports/               # çıktılar (git’e girmez)
SCAN-METHODOLOGY.md
```

---

## Kullanım kuralları

- Yalnızca kendi lab ortamınızda (`localhost` / `127.0.0.1`) kullanın
- İzinsiz üçüncü taraf sitelere yönlendirmeyin
- Test string’leri zararsızdır; veri çekme veya shell amaçlı payload yoktur
