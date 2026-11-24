# DeceptiScan — Python Library Usage

## Summary

All five are present and actively used. `urllib.parse` and `re` are Python standard-library modules; `tldextract`, `dnspython`, and `requests` are pinned third-party dependencies.

The scan engine documents them directly at `app/services/scan_service.py:5`:

> Combines several independent checks into one explainable result: `urllib.parse`, `re`, `tldextract`, `dnspython`, `requests`, VirusTotal.

| Item | Present? | Dependency declaration | Main location | Role |
|---|---:|---|---|---|
| `urllib.parse` | Yes | Standard library; no declaration needed | `app/services/scan_service.py`, `app/security.py` | Parse, normalize, and rebuild URLs; resolve redirect targets |
| `re` | Yes | Standard library; no declaration needed | `app/services/scan_service.py` plus validation/storage helpers | Validate input and detect suspicious patterns |
| `tldextract` | Yes | `requirements.txt:14` — `tldextract==5.4.0` | `app/services/scan_service.py` | Split host into subdomain, domain, and public suffix |
| `dnspython` | Yes | `requirements.txt:3` — `dnspython==2.9.2` | `app/services/scan_service.py`, `app/services/system_health.py` | Query DNS records and check outbound DNS health |
| `requests` | Yes | `requirements.txt:11` — `requests==2.34.2` | `app/services/scan_service.py` | Fetch pages, follow redirects, call VirusTotal API |

---

## 1. `urllib.parse` — URL parsing and component extraction

### Imports

- `app/security.py:8` — `from urllib.parse import urlsplit, urlunsplit`
- `app/services/scan_service.py:25` — `from urllib.parse import urljoin, urlsplit, urlunsplit`

Functions used: `urlsplit`, `urlunsplit`, `urljoin`.

### How it is used

**A. HTTPS enforcement**

`_https_url()` at `app/security.py:95` splits the current request URL and rebuilds it with HTTPS:

- `app/security.py:96` — `urlsplit(request.url)`
- `app/security.py:97` — `urlunsplit(("https", parts.netloc, parts.path, parts.query, ""))`

The host, path, and query are preserved; the fragment is dropped. This is called by the `enforce_https()` before-request hook at `app/security.py:111-117`, which issues a `308` redirect when `FORCE_HTTPS` is enabled and the request is not secure.

**B. Scan input parsing and normalization**

`_parse_input()` at `app/services/scan_service.py:196-260` handles user-submitted domains and URLs:

- `app/services/scan_service.py:216` — `urlsplit(candidate)` after scheme detection/normalization.
- `app/services/scan_service.py:220-224` — validates `scheme` and `hostname`.
- `app/services/scan_service.py:241` — reads `parts.port` with error handling.
- `app/services/scan_service.py:245-246` — reads `path` and `query`.
- `app/services/scan_service.py:247` — `urlunsplit(...)` builds the canonical `normalized` URL.
- `app/services/scan_service.py:257-258` — extracts embedded `username` and `password` for the credential-in-URL signal.

The normalized URL is then used for scanning, storage, and reporting.

**C. Redirect analysis**

`_http_probe()` uses parsing to keep redirect following safe:

- `app/services/scan_service.py:400` — `urlsplit(current).hostname` re-checks every hop with `_host_is_public()` before another request is made.
- `app/services/scan_service.py:423` — `urljoin(current, location)` resolves relative `Location` headers correctly.

**D. Risk-signal checks**

- `app/services/scan_service.py:695` — parses `http_info["final_url"]` to compare the final registered domain with the initial one.
- `app/services/scan_service.py:700` — parses each redirect destination to detect HTTP hops.

---

## 2. `re` — Regular expressions and suspicious pattern detection

### Imports

| File | Line |
|---|---:|
| `app/services/assessment_store.py` | 16 |
| `app/services/audit_store.py` | 13 |
| `app/services/profile_service.py` | 5 |
| `app/services/psgc.py` | 12 |
| `app/services/scan_service.py` | 21 |
| `app/services/security_store.py` | 15 |
| `app/services/text.py` | 5 |

Used directly: `re.compile`, `re.sub`, `re.search`, `re.match`, `re.findall`, `re.I`. Compiled patterns also use `.sub()`, `.match()`, `.fullmatch()`, `.search()`, and `.findall()`.

### A. Phishing heuristics in the scanner

The scanner compiles its suspicious patterns at `app/services/scan_service.py:120-126`:

| Pattern | Line | Detects | Used at |
|---|---:|---|---|
| `_DOWNLOAD_EXT` | 120 | `.exe`, `.scr`, `.zip`, `.apk`, `.7z`, etc. | `app/services/scan_service.py:673` |
| `_PUNYCODE` | 121 | `xn--` IDN labels | `app/services/scan_service.py:592` |
| `_NON_ASCII` | 122 | Non-Latin characters in the host | `app/services/scan_service.py:594` |
| `_ENCODED_SEQUENCE` | 123 | Percent-encoded characters | `app/services/scan_service.py:658` |
| `_PASSWORD_FIELD` | 124-126 | `<input type="password">` in fetched content | `app/services/scan_service.py:431` |

`_deleet()` at `app/services/scan_service.py:131-132` uses `re.sub` plus `_LEET_MAP` to normalize substitutions such as `paypa1` → `paypal`. That normalized form feeds brand-lookalike and credential-keyword checks at `app/services/scan_service.py:584-629`.

Other regex-driven signals:

- `app/services/scan_service.py:649` — `re.findall(r"\d", host)` counts digits for the digit-heavy-hostname signal.

Input validation also uses regex:

- `app/services/scan_service.py:202` — rejects whitespace in scan input.
- `app/services/scan_service.py:208` — detects an explicit `scheme://`.
- `app/services/scan_service.py:210` — rejects non-HTTP(S) schemes such as `javascript:`.

`health_check()` at `app/services/scan_service.py:530-549` runs an offline self-test over `_extractor`, `_deleet`, brand tracking, and `_PASSWORD_FIELD`.

> Note: `_IP_PATTERN` is compiled at `app/services/scan_service.py:49`, but no later reference was found; current IP detection is handled by `_parse_ip()`/`ipaddress` instead.

### B. General validation and text hygiene

- `app/services/profile_service.py:9` — `EMAIL_PATTERN` validates email-shaped contact values; used at `app/services/profile_service.py:17` and, via import at `app/routes/auth.py:24-26`, at `app/routes/auth.py:239`.
- `app/services/profile_service.py:19` — `re.sub(r"\D", "", contact)` validates phone numbers by digit count.
- `app/services/psgc.py:33` — `_CODE_PATTERN` validates 9–10 digit PSGC codes; enforced with `fullmatch()` at `app/services/psgc.py:44`.
- `app/services/text.py:14-15` — patterns for control characters and whitespace runs; applied by `clean_text()` at `app/services/text.py:32-33`.

### C. Safe search-expression construction

A shared `_SEARCH_STRIP = re.compile(r"[%,()]")` removes characters that could interfere with Supabase `ilike` filters:

- `app/services/assessment_store.py:39` and `app/services/assessment_store.py:133`
- `app/services/audit_store.py:30` and `app/services/audit_store.py:116`
- `app/services/security_store.py:52` and `app/services/security_store.py:277`

`app/services/assessment_store.py:93` also uses `re.search(r"[a-zA-Z]", host)` to identify IP-like hosts when rebuilding stored assessment records.

---

## 3. `tldextract` — Domain and subdomain analysis

### Import and setup

- `app/services/scan_service.py:30` — `import tldextract`
- `app/services/scan_service.py:128` — `_extractor = tldextract.TLDExtract(suffix_list_urls=())`

The empty `suffix_list_urls` makes the extractor offline: it does not fetch a live public-suffix list at scan time.

### How it is used

`_extract_domain()` at `app/services/scan_service.py:263-285` is the central wrapper:

- `app/services/scan_service.py:264-271` — IP hosts bypass extraction and are returned with `is_ip: True`.
- `app/services/scan_service.py:273` — `extracted = _extractor(host)`.
- `app/services/scan_service.py:274-278` — builds `registered_domain` from `domain` + `suffix`, falling back to the host.
- `app/services/scan_service.py:279-284` — returns `subdomain`, `domain`, `suffix`, `registered_domain`, and `is_ip`.

Consumers of that result:

| Feature | Location |
|---|---|
| Risk-prone TLD checks | `app/services/scan_service.py:586`, `app/services/scan_service.py:634-635` |
| Brand-lookalike detection | `app/services/scan_service.py:600-614` |
| Subdomain-depth checks | `app/services/scan_service.py:643-647` |
| Cross-domain redirect detection | `app/services/scan_service.py:694-698` |
| VirusTotal URL/domain/IP target selection | `app/services/scan_service.py:480-495` |
| Result fields shown/stored | `app/services/scan_service.py:759-763` |
| Offline health self-test | `app/services/scan_service.py:538`, `app/services/scan_service.py:544-545` |

---

## 4. `dnspython` — DNS records and domain resolution checks

### Imports and declaration

The dependency is declared as `dnspython==2.9.2` at `requirements.txt:3`; the Python import namespace is `dns`.

- `app/services/scan_service.py:27-28` — `import dns.exception`, `import dns.resolver`
- `app/services/system_health.py:19-20` — `import dns.exception`, `import dns.resolver`

### A. Scanner DNS evidence

`_dns_lookup()` at `app/services/scan_service.py:292-354` resolves the scanned host:

- `app/services/scan_service.py:304-310` — IP literals are marked resolved without a DNS query.
- `app/services/scan_service.py:312-314` — creates `dns.resolver.Resolver()` and sets `lifetime`/`timeout` to 4 seconds.
- `app/services/scan_service.py:318` — `resolver.resolve(host, record_type)`.
- `app/services/scan_service.py:319-325` — handles `NoAnswer`, `NXDOMAIN`, `NoNameservers`, `Timeout`, and `LifetimeTimeout` as empty results instead of crashing the scan.
- `app/services/scan_service.py:330-348` — formats answers for `A`, `AAAA`, `CNAME`, `NS`, `MX`, and `TXT`; for `TXT`, only the count is stored.
- `app/services/scan_service.py:349-352` — sets `resolved` based on address/CNAME records and records an error when nothing resolves.

Risk scoring/results:

- `app/services/scan_service.py:680-682` — unresolved domains add a medium “Domain does not resolve” signal.
- `app/services/scan_service.py:742-743` — resolved domains add a positive “Domain resolves” check.
- `app/services/scan_service.py:770` — `dns_info` is included in the returned scan result.

### B. Admin system health

`_dns_probe()` at `app/services/system_health.py:122-139` checks outbound DNS:

- `app/services/system_health.py:125` — resolves `example.com` A records with `lifetime=3`.
- `app/services/system_health.py:126` — counts `answer.address` values.
- `app/services/system_health.py:128` — raises `dns.exception.DNSException` when no addresses are returned.
- `app/services/system_health.py:180-181` — maps the result to `operational`/`degraded`.
- `app/services/system_health.py:206-212` — exposes it as the “DNS resolver” health component.

> `Path(...).resolve()` in `config.py:10` and `dns` dictionary keys in `app/services/pdf_report.py` are unrelated to dnspython.

---

## 5. `requests` — HTTP requests and redirect analysis

### Import and declaration

- `requirements.txt:11` — `requests==2.34.2`
- `app/services/scan_service.py:29` — `import requests`

Used symbols: `requests.Response`, `requests.RequestException`, `requests.Session`, `requests.get`, plus response methods such as `.headers.get()`, `.iter_content()`, `.json()`, `.close()`, and `.is_redirect`.

### A. Page fetch, redirect chain, and credential-form detection

`_http_probe()` at `app/services/scan_service.py:376-441`:

- `app/services/scan_service.py:388` — creates one `requests.Session()` per scan.
- `app/services/scan_service.py:389-394` — sets a DeceptiScan user agent and browser-like `Accept` header.
- `app/services/scan_service.py:405-410` — `session.get(..., timeout=_HTTP_TIMEOUT, allow_redirects=False, stream=True)`. Redirects are handled manually so each hop can be SSRF-checked.
- `app/services/scan_service.py:413-417` — records `status_code`, `Server`, `Content-Type`, and the current URL.
- `app/services/scan_service.py:419-428` — uses `response.is_redirect`, redirect status codes, and the `Location` header; `urljoin()` builds each next hop.
- `app/services/scan_service.py:430-432` — `_read_body()` then `_PASSWORD_FIELD.search()` flags credential forms.
- `app/services/scan_service.py:435` and `app/services/scan_service.py:439` — closes each response and the session.
- `app/services/scan_service.py:436-437` — converts `requests.RequestException` into user-facing scan error text.

`_read_body()` at `app/services/scan_service.py:357-373` only reads HTML/text responses, streams chunks of 8192 bytes, and caps storage at `_MAX_BODY_BYTES` (200,000 bytes).

The HTTP evidence feeds scoring at `app/services/scan_service.py:685` and `app/services/scan_service.py:687-704`.

### B. VirusTotal threat-intelligence API

`_virustotal()` at `app/services/scan_service.py:457-527`:

- `app/services/scan_service.py:472-478` — reads `VIRUSTOTAL_API_KEY` and builds `x-apikey`/`Accept` headers.
- `app/services/scan_service.py:480-495` — chooses URL, domain, or IP endpoints using the `tldextract`-derived domain information.
- `app/services/scan_service.py:500` — `requests.get(endpoint, headers=headers, timeout=_VT_TIMEOUT)`.
- `app/services/scan_service.py:501-503` — handles `requests.RequestException`.
- `app/services/scan_service.py:505-524` — parses `.json()` and maps HTTP statuses: `200` success, `404` no report, `401/403` bad key, `429` rate limit, other errors reported generically.

VirusTotal results become “Flagged by VirusTotal” or “Marked suspicious by VirusTotal” signals at `app/services/scan_service.py:707-719`.

> `session.get(...)` in Flask routes is a Flask session dictionary read, not `requests.Session.get()`.

---

## Presence checklist

- [x] `urllib.parse` — imported and used in `app/security.py` and `app/services/scan_service.py`
- [x] `re` — imported and used in seven Python modules, including the scanner heuristics
- [x] `tldextract` — installed via `requirements.txt:14` and used as an offline extractor
- [x] `dnspython` — installed via `requirements.txt:3`; imported as `dns` in scanner and health checks
- [x] `requests` — installed via `requirements.txt:11` and used for page probing plus VirusTotal API calls
