# DeceptiScan — Scanning Flow (Up to Scoring and Evaluation)

## Summary

This document traces one DeceptiScan scan from the browser click to the moment the scan engine has gathered all raw evidence — and stops immediately before points are assigned and a risk level is chosen. The flow is: an authenticated user submits a URL on `/scan` or `/admin/scan`; `scan.js` POSTs JSON to `POST /scan/analyze`; `analyze_scan()` delegates to `scan_url()` in `app/services/scan_service.py`; and `scan_url()` validates and normalizes the input, splits out the registered domain with `tldextract`, generates local heuristic signals from URL structure and regex patterns, resolves DNS records with `dnspython`, probes the site over HTTP (including redirects and credential-form detection), and queries VirusTotal for external threat intelligence. At the end of this stage the engine holds the parsed URL, a de-duplicated list of severity-labeled signals, and the DNS/HTTP/VirusTotal result objects. The next line of source code begins scoring (`scan_service.py:723`), which is outside this document's scope.

> Interactive version: [scan-flow-up-to-scoring.html](../code-flow/scan-flow-up-to-scoring.html) — click a step in the flow map to read its explainer in the side panel.

> Continues in [scoring-and-classification.md](scoring-and-classification.md).

---

## Scope

| Item | Covered |
|---|---|
| Entry point | `POST /scan/analyze` (`app/routes/dashboard.py:572-626`) |
| Last line covered | `app/services/scan_service.py:720` (VirusTotal signal generation) |
| Excluded | Score weights, thresholds, risk level, passed checks, signal sorting, DB save, audit log, UI rendering, PDF export |
| Excluded | Public homepage demo (`home.js`), which is an offline preview with no network calls |

> The scoring boundary is the `# --- Score ---` section at `app/services/scan_service.py:722-729`. Signal *severity labels* (`high`, `medium`, `low`) are attached during the stages below, but no numeric weight is applied until `scan_service.py:723`.

---

## Flow Overview

```
[FILE] app/templates/analyst/scan.html:30-69  (or admin/scan.html:39-78)
       #scan-form → #scan-url input + sample chips
        │  user submits a URL
        ▼
[FILE] app/static/js/scan.js:343-371  runScan(raw)
       trim value → POST JSON { url } to /scan/analyze (+ X-CSRFToken)
        │
        ▼
[FILE] app/__init__.py:36-54  →  app/security.py:111-134  →  app/rate_limit.py:25,81-120
       request guards: session, CSRF, rate limit (20 req / 60 s)
        │
        ▼
[FILE] app/routes/dashboard.py:572-595  analyze_scan()
       read payload → scan_url(raw)   [ScanError → 400, other → 500]
        │
        ▼
[FILE] app/services/scan_service.py:568-586  scan_url(), setup
       _parse_input() + _extract_domain() + add()/seen signal collector
        │
        ├──► [FILE] scan_service.py:196-260  _parse_input()
        │           validate + normalize  ──► ScanError (400) if rejected
        │
        ├──► [FILE] scan_service.py:263-285  _extract_domain()
        │           subdomain / domain / suffix / registered_domain / is_ip
        │
        ├──► [FILE] scan_service.py:51-126 + 588-677
        │           local lists + structural/regex checks ──► signals[]
        │
        ├──► [FILE] scan_service.py:292-354  _dns_lookup()  (called at 680)
        │           A, AAAA, CNAME, NS, MX, TXT ──► dns_info + signal
        │
        ├──► [FILE] scan_service.py:357-441  _read_body() + _http_probe()  (called at 685)
        │           redirects, headers, password field ──► http_info + signals
        │
        └──► [FILE] scan_service.py:444-527  _vt_stats() + _virustotal()  (called at 707)
                    URL → domain → IP lookup + .env:VIRUSTOTAL_API_KEY
                    ──► vt_info + signals
        │
        ▼
[FILE] app/services/scan_service.py:749-773  result dict assembly
       PRE-SCORING STATE: parsed, domain_info, signals, dns_info, http_info, vt_info
        │
        ▼
  ─ ─ ─ SCORING / EVALUATION BEGINS (scan_service.py:722-729) ─ ─ ─
```

### Flow Overview Explained

| # | Stage | File and part used | What happens and why it matters |
|---|---|---|---|
| 1 | User submits a URL | `app/templates/analyst/scan.html:30-69` (or `admin/scan.html:39-78`) | The form declares `data-analyze-url` (the API endpoint), the `#scan-url` text field, and sample chips. This is only the UI — no analysis happens here. |
| 2 | Browser sends the request | `app/static/js/scan.js:343-371` — `runScan(raw)` | The JS reads the form value, trims it, aborts any previous in-flight scan, and POSTs `{ "url": value }` as JSON with the CSRF header. This is the handoff from browser to server. |
| 3 | Request guards | `app/__init__.py:36-54`; `app/security.py:111-134`; `app/rate_limit.py:25, 81-120` | Flask middleware checks that the user has a session, that the CSRF token is valid, and that the client IP has not exceeded 20 scans per minute. A rejected request never reaches the engine. |
| 4 | API entry point | `app/routes/dashboard.py:572-595` — `analyze_scan()` | The route extracts `url` from the JSON/form body and calls `scan_url(raw)`. Invalid input (`ScanError`) becomes a `400`; unexpected failures become a generic `500`. This is the only server-side scan API. |
| 5 | Engine setup | `app/services/scan_service.py:568-586` — `scan_url()` | All scan work happens in this one function. It prepares the `signals` list, a `seen` set for de-duplication, and the `add()` helper that every later stage uses to record findings. |
| 6 | Input validation | `scan_service.py:196-260` — `_parse_input()` (plus SSRF helpers at `143-193`) | Normalizes the URL (prefixes `https://` if needed, drops fragments), enforces the http/https allowlist and host rules, and blocks private/reserved addresses. Failure here stops the scan before any network call. |
| 7 | Domain extraction | `scan_service.py:263-285` — `_extract_domain()` | Uses the offline `tldextract` instance (`128`) to split the host into subdomain, domain, suffix, and registered domain — the identity used by the brand and redirect checks. IP hosts short-circuit. |
| 8 | Local heuristic checks | `scan_service.py:51-126` (constants) + `588-677` (checks) | Compares the normalized host/path against tracked brands, credential keywords, suspicious TLDs, shorteners, and structural patterns. This is fully local and attaches severity labels — but not scores — to each signal. |
| 9 | DNS | `scan_service.py:292-354` — `_dns_lookup()`, called at `680` | Resolves A, AAAA, CNAME, NS, MX, TXT with `dnspython` under a 4-second lifetime. Produces `dns_info`; an unresolved domain adds a signal. |
| 10 | HTTP probe | `scan_service.py:357-373` — `_read_body()`; `376-441` — `_http_probe()`, called at `685` | Fetches the page with `requests`, follows up to 6 redirects (re-checking SSRF each hop), reads headers, and scans the body for a password field. Produces `http_info` and four possible signals. |
| 11 | Threat intelligence | `scan_service.py:444-454` — `_vt_stats()`; `457-527` — `_virustotal()`, called at `707`; key from `.env` | Reads `VIRUSTOTAL_API_KEY`, queries the URL first then the domain (or IP), and extracts vendor counts, reputation, and categories. Produces `vt_info` and up to one signal. |
| 12 | Pre-scoring state | `scan_service.py:749-773` — result dict (fields before line 722) | All evidence is now assembled in memory: parsed URL, signals, DNS, HTTP, and VirusTotal data. The next source lines assign weights and a risk level, which is where this document stops. |

---

## Worked Example

All values below are fictional sample data. The example follows `paypa1-secure-login.com/verify/account` through every stage so you can see what each file produces.

### Flowchart — sample scan

The chart shows the same example visually: each box names the file and part used, the data produced, and the signals added. The numbered boxes match the collapsible explanations directly under the chart — click a summary to expand its reasoning. Full values follow in the sections below.

> Mermaid renders SVG, so it cannot contain true expandable widgets. The numbered `<details>` blocks below act as the collapsible explanations for each part of the chart.

```mermaid
flowchart TD
    A["1. Analyst types: paypa1-secure-login.com/verify/account<br/>analyst/scan.html:30-69 form + input"] --> B["2. runScan: trim value, POST JSON, add X-CSRFToken<br/>scan.js:343-371"]
    B --> C{"3. Request guards pass?<br/>session / CSRF / 20-per-minute limit<br/>__init__.py:36-54, security.py:111-134, rate_limit.py:25"}
    C -- No --> R["401 / 400 / 429 - scan stops before the engine"]
    C -- Yes --> D["4. analyze_scan: read url, call scan_url<br/>dashboard.py:572-595"]
    D --> E["5. scan_url setup: signals list, seen set, add helper<br/>scan_service.py:568-586"]
    E --> F{"6. _parse_input valid and host public?<br/>scan_service.py:196-260, SSRF helpers 143-193"}
    F -- No --> X["ScanError -> HTTP 400<br/>e.g. file scheme, localhost, private IP"]
    F -- Yes --> G["7. parsed: normalized = https://paypa1-secure-login.com/verify/account<br/>host, path /verify/account, query empty"]
    G --> H["8. _extract_domain: registered_domain = paypa1-secure-login.com<br/>subdomain empty, suffix com, is_ip false<br/>scan_service.py:263-285"]
    H --> I["9. Local heuristics: normalized_host = paypal-secure-login-com<br/>lists 51-126, checks 588-677"]
    I --> I1["+ high: Lookalike brand token - paypa1 resembles PayPal"]
    I --> I2["+ medium: Credential keyword cluster - verify, account"]
    I --> I3["+ low: Hyphenated host"]
    I1 --> J["10. _dns_lookup: A, AAAA, CNAME, NS, MX, TXT<br/>resolved true - no DNS signal<br/>scan_service.py:292-354, called at 680"]
    I2 --> J
    I3 --> J
    J --> K["11. _http_probe: status 200, one 301 hop to HTTPS<br/>password field true<br/>scan_service.py:357-441, called at 685"]
    K --> K1["+ medium: Password field on landing page"]
    K1 --> L["12. _virustotal: URL report first, malicious 4, suspicious 2<br/>key from .env VIRUSTOTAL_API_KEY<br/>scan_service.py:444-527, called at 707"]
    L --> L1["+ high: Flagged by VirusTotal"]
    L1 --> M["13. Pre-scoring state: 5 signals, parsed, dns_info,<br/>http_info, vt_info - scan_service.py:749-773"]
    M --> N["14. SCORING / EVALUATION BEGINS<br/>scan_service.py:722-729 - outside this document"]

    classDef stop fill:#ffe4e4,stroke:#c62828,color:#000;
    classDef boundary fill:#fff4cc,stroke:#f9a825,color:#000;
    class R,X stop;
    class N boundary;
```

#### Collapsible flowchart explanations

<details>
<summary><b>1. User input — <code>analyst/scan.html:30-69</code></b></summary>

The form declares `data-analyze-url="/scan/analyze"`, the `#scan-url` field, and sample chips. The analyst enters `paypa1-secure-login.com/verify/account` with no scheme. This is presentation only; the server has not seen the value yet.

</details>

<details>
<summary><b>2. Browser request — <code>scan.js:343-371</code></b></summary>

`runScan(raw)` trims whitespace, aborts an earlier in-flight scan, and POSTs `{"url": "..."}` as JSON with `X-CSRFToken`. This converts a form value into the API payload.

</details>

<details>
<summary><b>3. Request guards — <code>__init__.py:36-54</code>, <code>security.py:111-134</code>, <code>rate_limit.py:25</code></b></summary>

Session, CSRF, and rate-limit checks run before the route body. A missing session returns `401`, a bad CSRF token is rejected, and a client exceeding 20 requests per 60 seconds is rate-limited — so rejection means the engine is never called (red stop box).

</details>

<details>
<summary><b>4. API entry — <code>dashboard.py:572-595</code></b></summary>

`analyze_scan()` reads `url` from the JSON/form payload and calls `scan_url(raw)`. A `ScanError` becomes HTTP `400`; any other exception is logged and becomes a generic `500`. Persistence and audit logging happen later, after the scan result exists.

</details>

<details>
<summary><b>5. Engine setup — <code>scan_service.py:568-586</code></b></summary>

`scan_url()` creates the `signals` list, the `seen` set, and the `add(severity, title, detail)` closure. Every later stage calls `add()`, which ignores duplicate titles — this is why the final list has no repeated signal names.

</details>

<details>
<summary><b>6. Validation decision — <code>scan_service.py:196-260</code>, SSRF helpers <code>143-193</code></b></summary>

`_parse_input()` enforces length, whitespace, scheme, hostname shape, and port rules, then `_host_is_public()` blocks private/loopback/reserved targets. This example passes. Inputs such as `file:///etc/passwd`, `localhost`, or `http://192.168.1.1` take the red branch and raise `ScanError` → HTTP `400`.

</details>

<details>
<summary><b>7. Parsed URL — <code>scan_service.py:249-260</code></b></summary>

Because no scheme was given, line 213 prefixes `https://`. The normalized URL is `https://paypa1-secure-login.com/verify/account`; `host`, `path`, `query`, and `explicit_scheme=false` are carried into every later check.

</details>

<details>
<summary><b>8. Domain extraction — <code>scan_service.py:263-285</code></b></summary>

The offline `tldextract` instance splits the host: `subdomain=""`, `domain="paypa1-secure-login"`, `suffix="com"`, `registered_domain="paypa1-secure-login.com"`, `is_ip=false`. The registered domain is later compared with the final URL's domain to detect cross-domain redirects.

</details>

<details>
<summary><b>9. Local heuristics + three signals — <code>scan_service.py:51-126</code>, <code>588-677</code></b></summary>

`_deleet()` turns `paypa1` into `paypal`, so the brand loop adds **high — Lookalike brand token**. The path contains `verify` and `account`, so the keyword check adds **medium — Credential keyword cluster**. Hyphens in the host add **low — Hyphenated host**. No other structural rules fire (TLD `com` is normal, no shortener, no long URL, HTTPS).

</details>

<details>
<summary><b>10. DNS — <code>scan_service.py:292-354</code></b></summary>

`_dns_lookup()` queries A, AAAA, CNAME, NS, MX, and TXT with a 4-second lifetime. The sample resolves with two A records, so `resolved=true` and the "Domain does not resolve" signal is skipped.

</details>

<details>
<summary><b>11. HTTP probe + password signal — <code>scan_service.py:357-441</code></b></summary>

`requests` follows one 301 hop from HTTP to HTTPS (each hop re-checked for SSRF), receives status 200, and the response body matches the password-field regex → **medium — Password field on landing page**. Initial and final registered domains match, the hop is HTTPS, and the status is below 500, so no other HTTP signals are added.

</details>

<details>
<summary><b>12. VirusTotal + flag signal — <code>scan_service.py:444-527</code></b></summary>

The `VIRUSTOTAL_API_KEY` from `.env` is used. The URL report returns 200 before the domain fallback is needed: `malicious=4`, `suspicious=2`, categories `phishing`/`malware`. Since `malicious > 0`, line 710 adds **high — Flagged by VirusTotal**.

</details>

<details>
<summary><b>13. Pre-scoring state — <code>scan_service.py:749-773</code></b></summary>

All evidence is now in memory: `parsed`, `domain_info`, five `signals` in insertion order, `dns_info`, `http_info`, and `vt_info`. The signals are not sorted yet (that happens at line 747) and no points have been computed.

</details>

<details>
<summary><b>14. Scoring boundary — <code>scan_service.py:722-729</code></b></summary>

The next source lines sum `_WEIGHTS[severity]` into a capped score and derive `high`/`medium`/`low`. This is where this document stops; scoring, passed checks, persistence, and rendering belong to the next stage.

</details>

### Example: User input and browser request (stages 1-3)

The analyst types this into `#scan-url` on `/scan` (no scheme):

```text
paypa1-secure-login.com/verify/account
```

`scan.js:343-371` trims it and sends:

```http
POST /scan/analyze HTTP/1.1
Content-Type: application/json
X-CSRFToken: <token from the page>

{"url": "paypa1-secure-login.com/verify/account"}
```

The middleware checks the session, CSRF token, and rate limit before `dashboard.py:572` runs.

### Example: Parsed URL (stage 4 / `_parse_input`)

Because no scheme was supplied, `scan_service.py:213` prefixes `https://`, and line 247 rebuilds the URL without a fragment:

```json
{
  "raw": "paypa1-secure-login.com/verify/account",
  "normalized": "https://paypa1-secure-login.com/verify/account",
  "scheme": "https",
  "host": "paypa1-secure-login.com",
  "port": null,
  "path": "/verify/account",
  "query": "",
  "username": null,
  "password": null,
  "explicit_scheme": false
}
```

### Example: Domain extraction (stage 5 / `_extract_domain`)

```json
{
  "subdomain": "",
  "domain": "paypa1-secure-login",
  "suffix": "com",
  "registered_domain": "paypa1-secure-login.com",
  "is_ip": false
}
```

Comparison strings from `scan_service.py:583-586`:

```text
normalized_host = "paypal-secure-login-com"   (deleeted: paypa1 → paypal)
normalized_path = "/verify/account?"
tld             = "com"
```

### Example: Local heuristic signals (stage 8 / lines 588-677)

The `add()` helper (`scan_service.py:577-581`) records these in order:

| Signal title | Severity | Explanation from the code |
|---|---|---|
| Lookalike brand token | `high` | `paypa1` de-leets to `paypal`, which is in `_BRAND_DOMAINS`, and the host is not an official PayPal domain (`600-614`). |
| Credential keyword cluster | `medium` | `verify` and `account` appear in `normalized_path`; more than one hit → "cluster" (`623-629`). |
| Hyphenated host | `low` | The host contains `-` (`631-632`). |

No signal is produced for the TLD (`com` is not in `_SUSPICIOUS_TLDS`), subdomain depth, URL length, encoding, redirect parameters, downloads, or transport (the normalized URL is HTTPS).

### Example: DNS result (stage 9 / `_dns_lookup`)

```json
{
  "resolved": true,
  "a": ["104.21.64.1", "172.67.132.9"],
  "aaaa": [],
  "cname": [],
  "ns": ["ns1.example-dns.com", "ns2.example-dns.com"],
  "mx": [],
  "txt_count": 2,
  "error": null
}
```

`resolved` is `true`, so the "Domain does not resolve" signal is **not** added.

### Example: HTTP result (stage 10 / `_http_probe`)

```json
{
  "reachable": true,
  "status": 200,
  "final_url": "https://paypa1-secure-login.com/verify/account",
  "redirects": [
    {
      "status": 301,
      "from": "http://paypa1-secure-login.com/verify/account",
      "to": "https://paypa1-secure-login.com/verify/account"
    }
  ],
  "server": "cloudflare",
  "content_type": "text/html; charset=UTF-8",
  "has_password_field": true,
  "error": null
}
```

This adds one signal: **Password field on landing page** (`medium`). There is no "Redirects to a different domain" signal because the initial and final registered domains match, no "Insecure redirect hop" because the hop is HTTPS, and no "Server error response" because the status is 200.

### Example: VirusTotal result (stage 11 / `_virustotal`)

```json
{
  "configured": true,
  "available": true,
  "error": null,
  "target": "url",
  "permalink": "https://www.virustotal.com/gui/url/ZXhhbXBsZS1zYW1wbGU",
  "malicious": 4,
  "suspicious": 2,
  "harmless": 61,
  "undetected": 4,
  "reputation": -18,
  "categories": ["phishing", "malware"]
}
```

`malicious > 0`, so line 710 adds **Flagged by VirusTotal** (`high`). Since the URL report returned 200, the domain fallback is never used.

### Example: Pre-scoring state (stage 12)

Just before line 722, `signals` contains five entries in insertion order:

```json
[
  {"severity": "high",   "title": "Lookalike brand token",         "detail": "\"paypa1\" resembles PayPal."},
  {"severity": "medium", "title": "Credential keyword cluster",    "detail": "verify, account"},
  {"severity": "low",    "title": "Hyphenated host",                "detail": "Compound hostnames are frequently used to imitate brands."},
  {"severity": "medium", "title": "Password field on landing page", "detail": "The page contains a credential input form."},
  {"severity": "high",   "title": "Flagged by VirusTotal",          "detail": "4 security vendor(s) flag this target as malicious."}
]
```

These are still **unsorted** (sorting happens after scoring at `scan_service.py:747`) and no points have been assigned yet.

### Example: A clean input produces no signals

For `example.com`, `_parse_input()` produces `normalized = "https://example.com/"`; the host has no tracked brand, keyword, hyphen, suspicious TLD, or shortener; DNS resolves; HTTP returns 200 with no password field; and VirusTotal is clean. Pre-scoring result: `signals = []`, `dns_info.resolved = true`, `http_info.reachable = true`, `vt_info.malicious = 0`.

### Example: Inputs rejected before any network call

| Input (`raw`) | Function | Result (`ScanError` message → HTTP 400) |
|---|---|---|
| `""` | `_parse_input()` 198-199 | `Enter a domain or URL to scan.` |
| `example.com with spaces` | `_parse_input()` 202-203 | `URLs cannot contain spaces.` |
| `file:///etc/passwd` | `_parse_input()` 210-211 | `Only http and https URLs can be scanned.` |
| `localhost` | `_parse_input()` 228-229 | `Local addresses cannot be scanned.` |
| `http://192.168.1.1` | `_parse_input()` 235-238 | `For security reasons, only public internet addresses can be scanned.` |

---

## Relevant Files

| Stage | File | Key lines |
|---|---|---|
| Scan pages | `app/templates/analyst/scan.html`, `app/templates/admin/scan.html` | form/input definition |
| Browser logic | `app/static/js/scan.js` | `runScan()` 343-371 |
| Scan API | `app/routes/dashboard.py` | `analyze_scan()` 572-626 |
| Scan engine | `app/services/scan_service.py` | `scan_url()` 568-720 |
| Request guards | `app/security.py`, `app/rate_limit.py`, `app/__init__.py` | CSRF 111-134, limit 25 |
| Configuration | `config.py`, `app/config/supabase.py`, `.env` | `VIRUSTOTAL_API_KEY` |
| Dependencies | `requirements.txt` | `dnspython`, `requests`, `tldextract` |

---

## Stage 0 — Request Guards

Before the scan route executes, the Flask app applies global middleware registered in `app/__init__.py:36-54`:

1. **Session check** — `analyze_scan()` returns `401` JSON if `_current_user()` is empty (`dashboard.py:574-576`).
2. **CSRF** — all non-safe requests must send `X-CSRFToken`; `scan.js:367` includes it in the POST headers (`app/security.py:21-24, 111-134`).
3. **Rate limit** — `dashboard.analyze_scan` is limited to 20 requests per 60 seconds per client IP (`app/rate_limit.py:25`, enforced at lines 81-120).
4. **Transport** — optional HTTPS redirect/HSTS from `app/security.py:111-117, 136-157` using flags in `config.py:86-93`.

---

## Stage 1 — Browser Trigger

The scan form carries the API URL in a `data-analyze-url` attribute:

- `app/templates/analyst/scan.html:30` — `<form id="scan-form" data-analyze-url="{{ url_for('dashboard.analyze_scan') }}" ...>`
- Input `#scan-url` / `name="url"` at `analyst/scan.html:40-50`; sample chips at lines 67-69.
- Admin equivalent: `app/templates/admin/scan.html:39, 49-59, 76-78`.

`runScan(raw)` in `app/static/js/scan.js:343-371` trims the value, aborts any in-flight request, and sends:

```javascript
await fetch(analyzeUrl, {
    method: "POST",
    headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-CSRFToken": csrfToken
    },
    body: JSON.stringify({ url: value }),
    signal: activeController.signal
});
```

Triggers: form submit (`scan.js:401-404`), sample chips (`410-417`), and a `?url=` query parameter (`419-429`).

---

## Stage 2 — API Entry Point

`app/routes/dashboard.py:572-626` — `analyze_scan()`:

```python
payload = request.get_json(silent=True) or request.form
raw = (payload.get("url") or "").strip()

try:
    result = scan_url(raw)
except ScanError as exc:
    return jsonify({"ok": False, "error": str(exc)}), 400
```

- `ScanError` (invalid or disallowed input) becomes a `400` with the user-facing message (`dashboard.py:583-584`).
- Any other exception is logged and becomes a generic `500` (`585-595`).
- Persistence and audit logging happen **after** the full scan completes (`597-624`) and are outside this document.

---

## Stage 3 — Engine Orchestrator

`app/services/scan_service.py:568-586`:

```python
def scan_url(raw: str) -> dict[str, Any]:
    parsed = _parse_input(raw)
    host = parsed["host"]
    domain_info = _extract_domain(host)

    signals: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(severity: str, title: str, detail: str) -> None:
        if title in seen:
            return
        seen.add(title)
        signals.append({"severity": severity, "title": title, "detail": detail})
```

The `add()` closure is the single way signals are recorded: it **de-duplicates by `title`**, so only the first occurrence of a signal title is kept. Normalized comparison strings are prepared next:

```python
normalized_host = _deleet(host.removeprefix("www."))
normalized_path = _deleet(f"{parsed['path']}?{parsed['query']}".lower())
tld = domain_info["suffix"]
```

`_deleet()` (`scan_service.py:131-132`) converts leetspeak characters using `_LEET_MAP` (`110-113`, e.g. `0→o`, `1→l`, `3→e`, `4→a`, `5→s`, `7→t`, `8→b`, `9→g`, `@→a`, `$→s`).

---

## Stage 4 — Input Validation and Normalization

`_parse_input()` — `app/services/scan_service.py:196-260`.

| Check | Rule | Source |
|---|---|---|
| Empty / length / whitespace | Reject empty, >2048 chars, or any whitespace | 197-203 |
| Scheme | `scheme://` accepted; bare `scheme:` rejected; otherwise prefix `https://` | 205-213 |
| `urlsplit()` | Invalid URL syntax → `ScanError` | 215-218 |
| Scheme allowlist | Only `http` / `https` | 220-222 |
| Hostname | Required; lowercased | 223-226 |
| Host shape | `localhost` rejected without explicit scheme; single-label hosts rejected unless IP; `..` / leading / trailing dot rejected | 228-233 |
| SSRF guard | `_host_is_public(host)` required | 235-238 |
| Port | `parts.port` must parse | 240-243 |
| Normalization | `path = parts.path or "/"`; fragment dropped; `urlunsplit((scheme, netloc, path, query, ""))` | 245-247 |

Returned dictionary (`249-260`): `raw`, `normalized`, `scheme`, `host`, `port`, `path`, `query`, `username`, `password`, `explicit_scheme`.

### SSRF protection

- `_parse_ip()` (`143-147`) uses `ipaddress.ip_address()`.
- `_is_public_ip()` (`150-162`) requires `is_global` and excludes private, loopback, link-local, multicast, reserved, and unspecified addresses.
- `_host_is_public()` (`165-193`) rejects `localhost`, `.localhost`, `.local`, `.internal`, `.home`, `.lan`; for literals it uses `_is_public_ip()`; for names it resolves via `socket.getaddrinfo()` and requires **every** resolved address to be public. Unresolvable names pass through so the DNS stage can report the failure normally.

---

## Stage 5 — Registered Domain Extraction

`_extract_domain()` — `app/services/scan_service.py:263-285`.

- **IP host** → short-circuit return with `subdomain=""`, `domain=host`, `suffix=""`, `registered_domain=host`, `is_ip=True` (`264-271`).
- **Normal host** → `tldextract.TLDExtract(suffix_list_urls=())` (offline extractor created at line 128) splits the host; `registered_domain = f"{domain}.{suffix}"`, falling back to the raw host (`273-278`).
- Return shape (`279-285`): `subdomain`, `domain`, `suffix`, `registered_domain`, `is_ip`.

`_is_official_host()` (`288-289`) matches an exact host or a `".domain"` suffix and is used later by the brand heuristic.

---

## Stage 6 — Local Intelligence Reference Data

All lists are constants inside `app/services/scan_service.py` — no database lookup is involved.

| Constant | Lines | Purpose / contents |
|---|---|---|
| `_SUSPICIOUS_TLDS` | 51-55 | Risk-prone TLDs: `zip`, `mov`, `xyz`, `top`, `click`, `link`, `tk`, `ml`, `ga`, `cf`, `gq`, `work`, `rest`, `country`, `stream`, `download`, `review`, `win`, `racing`, `loan`, `men`, `buzz`, `cam`, `surf`, `icu`, `cyou`, `monster`, `sbs` |
| `_SHORTENERS` | 57-60 | `bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `buff.ly`, `cutt.ly`, `rb.gy`, `shorturl.at` |
| `_KEYWORDS` | 62-67 | Credential terms: `login`, `signin`, `sign-in`, `verify`, `verification`, `secure`, `security`, `account`, `update`, `confirm`, `password`, `passwd`, `billing`, `invoice`, `payment`, `wallet`, `unlock`, `recover`, `support`, `auth`, `session`, `token` |
| `_BRAND_DOMAINS` | 69-98 | 27 tracked brands → official domains (PayPal, Microsoft, Google, Apple, Amazon, banks, crypto, couriers, IRS, etc.) |
| `_BRAND_LABELS` | 100-108 | Human-readable brand names for signal details |
| `_LEET_MAP` | 110-113 | Leetspeak normalization map |
| `_REDIRECT_KEYS` | 115-118 | `url`, `redirect`, `redirect_uri`, `next`, `target`, `dest`, `destination`, `continue`, `return`, `returnurl` |
| `_DOWNLOAD_EXT` | 120 | `.exe`, `.scr`, `.bat`, `.cmd`, `.msi`, `.apk`, `.jar`, `.vbs`, `.ps1`, `.zip`, `.rar`, `.7z` |
| `_PUNYCODE`, `_NON_ASCII`, `_ENCODED_SEQUENCE` | 121-123 | IDN / Unicode / `%XX` encoding detection |
| `_PASSWORD_FIELD` | 124-126 | Case-insensitive `<input ... type=password` regex |

Network limits (`43-47`): `_USER_AGENT = "DeceptiScan/1.0 (+https://deceptiscan.app)"`, `_MAX_BODY_BYTES = 200_000`, `_MAX_REDIRECTS = 6`, `_HTTP_TIMEOUT = (4, 6)`, `_VT_TIMEOUT = 8`.

---

## Stage 7 — Structural and Regex Signal Generation

`app/services/scan_service.py:588-677`. These checks are entirely local and run in this exact order. Each call to `add()` records a severity label and a human-readable explanation, de-duplicated by title.

| # | Condition | Signal (severity → title) | Lines |
|---|---|---|---|
| 1 | Host is a raw IP | high — Raw IP address host | 589-590 |
| 2 | `xn--` prefix / non-ASCII in host | high — Punycode / IDN host / Non-Latin characters in host | 592-595 |
| 3 | `username` or `password` in URL | high — Embedded credentials in URL | 597-598 |
| 4 | Brand token in host, host not official | high — Lookalike brand token (uses `_deleet()` + label) | 600-614 |
| 5 | No host brand hit and not IP; brand in path | medium — Brand name in URL path | 616-621 |
| 6 | >1 keyword hits / 1 hit | medium — Credential keyword cluster / Credential keyword in URL (first 5 hits listed) | 623-629 |
| 7 | Hyphen in host | low — Hyphenated host | 631-632 |
| 8 | TLD in `_SUSPICIOUS_TLDS` | medium — Risk-prone top-level domain | 634-635 |
| 9 | Host in `_SHORTENERS` | medium — URL shortener hides destination | 637-638 |
| 10 | Port not 80/443 | medium — Non-standard network port | 640-641 |
| 11 | ≥3 / 2 subdomain labels | medium — Deep subdomain nesting / low — Multiple subdomains | 643-647 |
| 12 | ≥4 digits in host | low — Digit-heavy hostname | 649-650 |
| 13 | URL >120 / >78 chars | medium — Unusually long URL / low — Long URL | 652-656 |
| 14 | ≥3 `%XX` sequences | low — Heavy character encoding | 658-659 |
| 15 | Query key in `_REDIRECT_KEYS` | medium — Open-redirect parameter | 661-671 |
| 16 | Downloadable extension in path | medium — Downloadable file in URL | 673-674 |
| 17 | Explicit `http://` scheme | low — No encrypted transport | 676-677 |

Brand detection example: for `paypa1-secure-login.com`, `_deleet()` turns the label `paypa1` into `paypal`, which matches the tracked brand, the host is not an official PayPal domain, and the emitted detail is `"paypa1" resembles PayPal.`

---

## Stage 8 — DNS Lookup

`_dns_lookup(host)` — `app/services/scan_service.py:292-354`, called at line 680.

**Result shape** (`293-302`): `resolved`, `a`, `aaaa`, `cname`, `ns`, `mx`, `txt_count`, `error`.

1. **IP host** (`304-310`): mark `resolved=True`; place the literal into `a` (IPv4) or `aaaa` (IPv6); return early.
2. **Resolver** (`312-314`): `dns.resolver.Resolver()` with `lifetime = 4`, `timeout = 4`.
3. **Inner `query(record_type)`** (`316-341`): catches `NoAnswer`, `NXDOMAIN`, `NoNameservers`, `Timeout`, `LifetimeTimeout`, and any other exception → `[]`. MX formatted as `"preference exchange"`, TXT strings joined, others `to_text().rstrip(".")`.
4. **Queries** (`343-348`): `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT` — only `len(TXT)` is kept as `txt_count`.
5. **Resolution** (`349-352`): `resolved = bool(a or aaaa or cname)`; if false, `error = "No address records were found for this domain."`

Signal: `resolved == False` → `add("medium", "Domain does not resolve", ...)` (`681-682`).

---

## Stage 9 — HTTP Probe

`_http_probe(parsed)` — `app/services/scan_service.py:376-441`, called at line 685.

**Result shape** (`377-386`): `reachable`, `status`, `final_url`, `redirects`, `server`, `content_type`, `has_password_field`, `error`.

1. **Session** (`388-394`): sets `_USER_AGENT` and an `Accept` header for HTML/XML.
2. **Redirect loop** (`399-435`): at most `_MAX_REDIRECTS + 1` hops. Every hop re-runs `_host_is_public()` (`400-403`) to prevent SSRF via redirects, then `session.get(current, timeout=(4, 6), allow_redirects=False, stream=True)` (`405-410`).
3. **Collected data** (`412-417`): `status`, `reachable=True`, `Server`, `Content-Type`, `final_url`.
4. **Redirect handling** (`419-428`): if `is_redirect` or status in `301, 302, 303, 307, 308`, resolve `Location` with `urljoin`, append `{"status", "from", "to"}` to `redirects`, and continue.
5. **Body** (`430-432`): `_read_body()` (`357-373`) reads only HTML/text responses, streaming 8192-byte chunks up to `_MAX_BODY_BYTES`; the body is checked with `_PASSWORD_FIELD` for a password input.
6. **Errors** (`436-439`): `requests.RequestException` → `error` string; session always closed.

Signals derived from the result (`687-704`):

| Condition | Signal |
|---|---|
| `error` and not `reachable` | low — Website did not respond |
| `has_password_field` | medium — Password field on landing page |
| Registered domain of `final_url` differs from initial | medium — Redirects to a different domain |
| Any redirect hop uses `http` | low — Insecure redirect hop |
| `status >= 500` | low — Server error response |

---

## Stage 10 — VirusTotal Threat Intelligence

`_virustotal(host, domain_info, normalized)` — `app/services/scan_service.py:457-527`, called at line 707. `_vt_stats()` (`444-454`) extracts the numeric fields.

**Result shape** (`458-470`): `configured`, `available`, `error`, `target`, `permalink`, `malicious`, `suspicious`, `harmless`, `undetected`, `reputation`, `categories`.

1. **API key** (`472-475`): `os.getenv("VIRUSTOTAL_API_KEY")`; if missing, set `error = "VIRUSTOTAL_API_KEY is not configured."` and return early with `configured=False`. The variable is declared in `.env`.
2. **Headers** (`478`): `{"x-apikey": api_key, "Accept": "application/json"}`.
3. **Target selection** (`480-495`):
   - Non-IP: URL report first — `url_id = base64.urlsafe_b64encode(normalized.encode()).decode().rstrip("=")`; endpoint `https://www.virustotal.com/api/v3/urls/{url_id}`, permalink `https://www.virustotal.com/gui/url/{url_id}`; then domain report `/api/v3/domains/{registered_domain}`.
   - IP: `/api/v3/ip_addresses/{host}`.
4. **Request loop** (`497-527`): `requests.get(endpoint, headers=headers, timeout=8)`.
   - `200` → extract `data.attributes` and `_vt_stats(attributes)`, set `available=True`, `target`, `permalink`, clear `error`, return.
   - `404` → "No VirusTotal report exists for this target yet." and try next target.
   - `401/403` → "VirusTotal rejected the API key." and return.
   - `429` → "VirusTotal rate limit reached. Try again shortly." and return.
   - Other → generic HTTP error and try next target.
5. **Extracted fields** (`_vt_stats`, `444-454`): `malicious`, `suspicious`, `harmless`, `undetected` from `last_analysis_stats`; `reputation`; up to 6 sorted unique `categories`.

Signals (`706-720`): if `available` and `malicious > 0` → high "Flagged by VirusTotal"; else if `suspicious > 0` → medium "Marked suspicious by VirusTotal".

---

## Pre-Scoring State (End of This Flow)

Immediately before `scan_service.py:722`, the engine holds these locals:

| Variable | Source | Contents |
|---|---|---|
| `parsed` | `_parse_input()` at 570 | raw / normalized URL, scheme, host, port, path, query, credentials, `explicit_scheme` |
| `host`, `domain_info` | 571-572 | hostname plus `subdomain`, `domain`, `suffix`, `registered_domain`, `is_ip` |
| `signals`, `seen`, `add()` | 574-581 | de-duplicated list of `{"severity", "title", "detail"}` |
| `normalized_host`, `normalized_path`, `tld` | 583-586 | comparison strings used by heuristics |
| `brand_matched`, `keyword_hits` | 600-623 | heuristic state reused for passed checks later |
| `dns_info` | 680 | DNS record object (`resolved`, `a`, `aaaa`, `cname`, `ns`, `mx`, `txt_count`, `error`) |
| `http_info` | 685 | HTTP probe object (`reachable`, `status`, `final_url`, `redirects`, `server`, `content_type`, `has_password_field`, `error`) |
| `vt_info` | 707 | VirusTotal object (`configured`, `available`, stats, `reputation`, `categories`, `permalink`, `error`) |

These values feed the result object assembled at `scan_service.py:749-773`; the pre-scoring fields are `ok`, `input`, `url`, `signals`, `dns`, `http`, `virustotal`, and `risk_count` (which is simply `len(signals)`).

---

## The Boundary

```python
# app/services/scan_service.py:722-729 — NOT covered by this document
score = min(100, sum(_WEIGHTS[signal["severity"]] for signal in signals))
if score >= _HIGH_THRESHOLD:
    level = "high"
elif score >= _MEDIUM_THRESHOLD:
    level = "medium"
else:
    level = "low"
```

Weights and thresholds are declared at `scan_service.py:39-41`: `high = 36`, `medium = 18`, `low = 9`; `high ≥ 55`, `medium ≥ 25`, otherwise `low`. The next document in the series should begin at `scan_service.py:722` and cover scoring, passed checks, signal sorting, persistence, auditing, and rendering.

---

## Notes

- `POST /scan/analyze` is the only real server-side scan API path; there is no separate API blueprint.
- The public homepage has its own browser-only preview (`app/templates/pages/home.html:40-50, 67-69`, `app/static/js/home.js:111-397`) that duplicates heuristics but makes **no network calls**. It is not part of this flow.
- Results are plain dicts (`dict[str, Any]` with `from __future__ import annotations`), not dataclasses or Pydantic models.
- `health_check()` (`scan_service.py:530-565`) runs an offline self-test of the heuristic engine and is called by `system_health.py`; it is not part of a user scan.
