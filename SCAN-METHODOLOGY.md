# Tarama metodolojisi

Bu belge, **OWASP Lab Scanner**’ın teknik davranışını anlatır: hangi dosya ne yapar, hangi koşulda bulgu üretilir, `check_id` ve `evidence` alanları nasıl okunur.

Kurulum ve komutlar: [`README.md`](README.md)

---

## İçindekiler

1. [Genel bakış](#1-genel-bakış)
2. [Bulgu kaydı (Finding)](#2-bulgu-kaydı-finding)
3. [Raporu nasıl yorumlamalı?](#3-raporu-nasıl-yorumlamalı)
4. [Tam tarama akışı](#4-tam-tarama-akışı)
5. [Crawl](#5-crawl)
6. [ScanContext](#6-scancontext)
7. [Modül: güvenlik header’ları](#7-modül-güvenlik-headerları)
8. [Modül: XSS](#8-modül-xss)
9. [Modül: SQL injection](#9-modül-sql-injection)
10. [Rapor dosyaları](#10-rapor-dosyaları)
11. [check_id listesi](#11-check_id-listesi)
12. [Geliştirici notları](#12-geliştirici-notları)

---

## 1. Genel bakış

Tarayıcı yalnızca `localhost` ve `127.0.0.1` adreslerine istek atar (`app/config.py`). Test string’leri zararsızdır; exploit veya veri çekme amacı yoktur.

Tespit kuralları `app/modules/` altındaki Python kodundadır. Probe tanımları `app/modules/checks_catalog.py`, ortak eşleştirme mantığı `app/modules/detection.py` dosyasındadır.

| Aşama | Dosya | Görev |
|--------|-------|--------|
| Crawl | `app/crawler/spider.py` | Site haritası (URL, form, SPA route) |
| Bağlam | `app/scan_context.py` | Modüllere hedef listesi |
| Header | `app/modules/headers.py` | Response header ve çerez |
| XSS | `app/modules/xss.py`, `dom_xss.py` | Yansıyan ve DOM testi |
| SQLi | `app/modules/sqli.py` | POST formlar |
| Orkestrasyon | `app/scan_pipeline.py` | `scan all` sırası |
| Rapor | `app/reporter/html_report.py` | JSON + HTML |

---

## 2. Bulgu kaydı (Finding)

Her bulgu `app/modules/findings.py` içindeki `Finding` yapısıyla temsil edilir.

| Alan | Açıklama |
|------|----------|
| `module` | `headers`, `xss` veya `sqli` |
| `severity` | `high`, `medium`, `low`, `info` |
| `title` | Kısa başlık |
| `detail` | Ne görüldü (URL, HTTP status, metin parçası) |
| `recommendation` | Düzeltme önerisi |
| `url` | İlgili istek veya sayfa |
| `check_id` | Sabit kimlik (filtreleme ve raporlama için) |
| `cwe` | İsteğe bağlı CWE referansı |
| `evidence` | Yapılandırılmış kanıt (JSON nesnesi) |

Terminal çıktısında `check_id`, `cwe` ve `evidence` alt alanları satır satır gösterilir.

---

## 3. Raporu nasıl yorumlamalı?

Rapor satırı, scanner kuralının tetiklenmesidir. Pentest raporunda “doğrulanmış açık” saymak için genelde elle tekrar gerekir.

| Bulgu türü | Örnek | Ne anlama gelir? |
|------------|--------|------------------|
| Header eksikliği | `HDR-CSP-MISSING` | Header gerçekten yok; sertleştirme zayıflığı (tek başına exploit değil) |
| SQLi — oturum | `SQLI-OR1-AUTH-BYPASS` | Geçersiz giriş 401 iken payload ile 200 ve token; Juice Shop’ta tipik lab bulgusu |
| SQLi — sunucu hatası | `SQLI-QUOTE-500` | Tek tırnak 500 döndürdü; SQL kaynaklı olabilir, genel hata da olabilir |
| XSS boş liste | `findings: []` | “Uygulamada XSS yok” anlamına gelmez; test kapsamı veya DOM selector sorunu olabilir |

SQLi başlıklarında *Possible* (olası) ifadesi kullanılır.

Raporlarda JWT veya oturum metni geçebilir; dosyayı paylaşmadan önce maskeleyin.

---

## 4. Tam tarama akışı

`run_all_scans()` (`app/scan_pipeline.py`):

```
1. crawl (varsayılan açık)
2. scan_headers   — en fazla 20 URL
3. scan_xss       — GET testleri + Playwright DOM
4. scan_sqli      — POST formlar
5. birleşik JSON ve HTML
```

```powershell
python cli.py scan all -r reports
python cli.py scan all --no-crawl    # ScanContext.from_defaults
python cli.py scan all --no-dom      # Playwright adımı kapalı
```

---

## 5. Crawl

**Dosya:** `app/crawler/spider.py`  
**Üst sınır:** `CRAWL_MAX_PAGES` (varsayılan 30), BFS sırası.

### Çıktı (`crawl.json`)

| Alan | İçerik |
|------|--------|
| `pages` | İstek atılan URL ve HTTP status |
| `endpoints` | Başarılı GET path kayıtları |
| `forms` | Form action, method, alan adları |
| `spa_routes` | `/#/login`, `/#/search` gibi hash route’lar |
| `errors` | Başarısız istekler |

### URL listesi nasıl oluşur?

1. Kodda tanımlı Juice Shop path’leri (`JUICE_SHOP_PATH_SEEDS`)
2. HTML sayfalardaki `<a href>` linkleri (aynı site)
3. HTML/JS içinde geçen `/rest/...` ve `/api/...` path’leri (regex)
4. `#` fragment sunucuya gitmediği için yalnızca path taranır

### Formlar

- HTML `text/html` ise `<form>` etiketleri parse edilir (`source: "html"`).
- Login için `POST /rest/user/login` (`email`, `password`) kodda tanımlıdır; Juice Shop arayüzü klasik HTML formu sunmaz (`source: "recon"` crawl JSON’da görünür).

Crawl zafiyet aramaz; sonraki modüller bu listeyi kullanır.

---

## 6. ScanContext

Crawl veya varsayılan seed’lerden modül hedefleri üretilir (`app/scan_context.py`).

| Alan | Kullanan modül | Açıklama |
|------|----------------|----------|
| `header_urls` | headers | Taranacak URL listesi |
| `query_targets` | xss (reflected) | `(path, param)` çiftleri, örn. `/rest/products/search` + `q` |
| `post_forms` | sqli | POST formlar, örn. `/rest/user/login` |
| `spa_routes` | dom_xss | Playwright’ın açacağı hash route’lar |
| `source` | meta | `crawl` veya `defaults` |

Crawl form bulamazsa login formu varsayılan listeden eklenir.

---

## 7. Modül: güvenlik header’ları

**Dosya:** `app/modules/headers.py`

Her URL için GET atılır; cevap header’ları `checks_catalog.py` kurallarıyla kontrol edilir. Aynı `check_id` birden fazla URL’de tekrarlanırsa tek bulguda birleştirilir (`affected_url_count`, `sample_urls`).

### Eksik header

| check_id | Header | severity |
|----------|--------|----------|
| `HDR-CSP-MISSING` | Content-Security-Policy | medium |
| `HDR-XCTO-MISSING` | X-Content-Type-Options | low |
| `HDR-XFO-MISSING` | X-Frame-Options | low * |
| `HDR-REFERRER-MISSING` | Referrer-Policy | low |
| `HDR-PERMS-MISSING` | Permissions-Policy | info |
| `HDR-COOP-MISSING` | Cross-Origin-Opener-Policy | info |
| `HDR-CORP-MISSING` | Cross-Origin-Resource-Policy | info |

\* CSP’de `frame-ancestors` varsa `X-Frame-Options` eksikliği yazılmaz.

HTTPS yanıtta `HDR-HSTS-MISSING` (medium). Juice Shop varsayılanı HTTP olduğu için bu bulgu genelde oluşmaz.

### Zayıf CSP değeri

- `HDR-CSP-UNSAFE-INLINE` — `unsafe-inline` geçiyorsa  
- `HDR-CSP-UNSAFE-EVAL` — `unsafe-eval` geçiyorsa  

### Çerez (`Set-Cookie` varsa)

`HDR-COOKIE-NO-HTTPONLY`, `HDR-COOKIE-NO-SECURE`, `HDR-COOKIE-NO-SAMESITE`

### Bilgi sızıntısı

`HDR-SERVER-LEAK`, `HDR-X-POWERED-BY`

### Juice Shop’ta tipik sonuç

CSP, Referrer, Permissions, COOP, CORP eksiklikleri raporlanır. `X-Content-Type-Options` ve `X-Frame-Options` çoğu yanıtta mevcut olduğu için ilgili MISSING bulguları çıkmayabilir.

### Örnek evidence

```json
{
  "check": "missing_header",
  "header": "content-security-policy",
  "present_headers": ["content-type", "x-frame-options"],
  "affected_url_count": 9,
  "sample_urls": ["http://localhost:3000/"]
}
```

---

## 8. Modül: XSS

**Dosyalar:** `app/modules/xss.py` (GET), `app/modules/dom_xss.py` (Playwright)  
Tek CLI komutu: `scan xss`.

### 8.1 Yansıyan (reflected)

Hedef URL’lere query parametresi eklenir. Dört test string’i ve üç önek (`""`, `a`, `test`) kullanılır.

| Test string | Tam check_id | Varsayılan severity |
|-------------|--------------|---------------------|
| `owaspLabXss7` | `XSS-REFLECT-STRING` | medium |
| `<owaspLabXss7>` | `XSS-REFLECT-HTML` | high |
| `"><owaspLabXss7>` | `XSS-REFLECT-QUOTE` | high |
| `javascript:owaspLabXss7` | `XSS-REFLECT-JS-PROTO` | medium |

**Tespit** (`reflection_kind`):

- String cevap gövdesinde geçiyorsa yansıma var sayılır; HTML veya tırnak kırma içeren payload’lar daha yüksek severity alabilir.
- Yalnızca URL-encode edilmiş hali geçiyorsa düşük severity.
- Nihai severity, yansıma türü ile probe varsayılanının yükseği seçilir.

İstek sayısı: `query_targets × 12`.

**Juice Shop:** `/rest/products/search?q=` JSON döner; yansıma olmaması sık görülür.

```json
{
  "probe_type": "reflected",
  "parameter": "q",
  "path": "/rest/products/search",
  "payload": "<owaspLabXss7>",
  "reflection": "high",
  "status": 200,
  "body_snippet": "..."
}
```

### 8.2 DOM (Playwright)

```powershell
pip install -r requirements-browser.txt
python -m playwright install chromium
```

| Senaryo | Route | Davranış |
|---------|-------|----------|
| `search` | `/#/search` | Arama input’u doldurulur, Enter |
| `login_email` | `/#/login` | E-posta alanı doldurulur |

Bulgu `check_id` öneki: `XSS-DOM-` (ör. `XSS-DOM-REFLECT-HTML`).

`meta.dom` alanında her deneme için `filled`, `selector`, `reflected` kayıtlıdır. Playwright yoksa veya `--no-dom` kullanıldıysa `skipped` yazar.

Angular arayüzünde selector uyuşmazsa `filled: false` olur ve bulgu üretilmeyebilir.

---

## 9. Modül: SQL injection

**Dosya:** `app/modules/sqli.py`

Her POST form için önce geçersiz giriş (baseline), ardından test payload’ları gönderilir.

### Baseline

İlk alan `scanner-baseline-invalid`, diğer alanlar placeholder değerlerle doldurulur. Endpoint yanıt vermezse `SQLI-UNREACHABLE` (high) yazılır ve diğer testler atlanır.

### Payload’lar

| probe_id | İlk alana yazılan | Taban check_id |
|----------|-------------------|----------------|
| `single_quote` | `'` | `SQLI-QUOTE` |
| `or_boolean_comment` | `' OR 1=1--` | `SQLI-OR1` |
| `double_quote` | `"` | `SQLI-DQUOTE` |
| `comment_hash` | `' OR '1'='1'--` | `SQLI-OR-STR` |
| `always_false` | `' AND '1'='2` | `SQLI-AND-FALSE` |

### Bulgu üretme koşulları

Aynı probe için birden fazla bulgu oluşabilir.

| Durum | check_id son eki | severity |
|--------|------------------|----------|
| Gövdede SQL hata metni (regex) | (taban id) | high |
| Baseline 500 değil, probe 500 | `-500` | medium |
| Baseline’da token yok, probe 200 + token | `-AUTH-BYPASS` | high |

Token kontrolü: HTTP 200 ve gövdede `authentication` ile `token` birlikte aranır.

### Juice Shop’ta tipik sonuç

- `SQLI-OR1-AUTH-BYPASS` ve `SQLI-OR-STR-AUTH-BYPASS` (aynı login açığı, farklı payload)
- `SQLI-QUOTE-500` (tek tırnak ile sunucu hatası)

```json
{
  "probe_id": "or_boolean_comment",
  "status_baseline": 401,
  "status_probe": 200,
  "body_snippet": "{\"authentication\":{\"token\":\"..."
}
```

### SQL hata metni regex’leri

`detection.py` içinde örnekler: `SQLITE_ERROR`, `SQL syntax`, `syntax error`, `ORA-…`, `PostgreSQL…ERROR`, `SQL error`. İlk eşleşen kullanılır.

---

## 10. Rapor dosyaları

### `scan.json` (scan all)

| Üst alan | İçerik |
|----------|--------|
| `findings` | Tüm modüllerin bulguları |
| `module_reports` | Modül bazlı `meta` ve probe log |
| `crawl` | Crawl envanteri |
| `findings_count`, `scanned_at`, `scanner_version` | Özet |

### `scan.html`

Tabloda: severity, check_id, CWE, modül, başlık, detay, öneri, evidence, URL.

### Modül meta alanları

| Modül | Bakılacak alanlar |
|--------|-------------------|
| headers | `urls_checked`, `finding_count_raw` |
| xss | `probes`, `dom`, `probe_count`, `note` |
| sqli | `probes`, `forms_tested`, `signals_detected` |

### Rapor filtreleme

```powershell
(Get-Content reports\scan.json | ConvertFrom-Json).findings | Where-Object severity -eq 'high'
```

```bash
jq '.findings[] | select(.check_id | test("AUTH-BYPASS"))' reports/scan.json
```

---

## 11. check_id listesi

**Header:**  
`HDR-CSP-MISSING`, `HDR-XCTO-MISSING`, `HDR-XFO-MISSING`, `HDR-REFERRER-MISSING`, `HDR-PERMS-MISSING`, `HDR-COOP-MISSING`, `HDR-CORP-MISSING`, `HDR-HSTS-MISSING`, `HDR-CSP-UNSAFE-INLINE`, `HDR-CSP-UNSAFE-EVAL`, `HDR-COOKIE-NO-HTTPONLY`, `HDR-COOKIE-NO-SECURE`, `HDR-COOKIE-NO-SAMESITE`, `HDR-SERVER-LEAK`, `HDR-X-POWERED-BY`

**XSS (yansıyan):**  
`XSS-REFLECT-STRING`, `XSS-REFLECT-HTML`, `XSS-REFLECT-QUOTE`, `XSS-REFLECT-JS-PROTO`

**XSS (DOM):**  
`XSS-DOM-REFLECT-STRING`, `XSS-DOM-REFLECT-HTML`, `XSS-DOM-REFLECT-QUOTE`, `XSS-DOM-REFLECT-JS-PROTO`

**SQLi:**  
`SQLI-QUOTE`, `SQLI-OR1`, `SQLI-DQUOTE`, `SQLI-OR-STR`, `SQLI-AND-FALSE`, `SQLI-*-500`, `SQLI-*-AUTH-BYPASS`, `SQLI-UNREACHABLE`

---

## 12. Geliştirici notları

Yeni kontrol eklerken sıra:

1. `checks_catalog.py` — probe veya header tanımı  
2. `detection.py` — paylaşılan eşleştirme (gerekirse)  
3. İlgili modül — `Finding(..., evidence={...})`  
4. Bu belge ve `README.md` güncellemesi  

Manuel doğrulama örnekleri:

| check_id öneki | Adım |
|----------------|------|
| `HDR-*` | Tarayıcı Network → response headers |
| `XSS-REFLECT-*` | Aynı GET URL’yi açıp cevap gövdesinde test string ara |
| `XSS-DOM-*` | `/#/search` üzerinde payload dene, Elements panelinde HTML kontrol et |
| `SQLI-*-AUTH-BYPASS` | POST login: geçersiz kullanıcı vs `' OR 1=1--` |

DOM testi çalışmıyorsa: Playwright kurulumu, `meta.dom.skipped`, `filled: false` ve `dom_xss.py` içindeki selector listesi.

Etik sınırlar: yalnızca localhost lab, zararsız payload. Ayrıntı: `docs/security/ethics-and-limits.md` (varsa).

Sürüm: `app/__init__.py` → `__version__`. Probe veya kural değişince bu dosyayı güncelleyin.
