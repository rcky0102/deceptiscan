# Scanning Flow and Scoring Mechanism (DeceptiScan)

This explains the **actual scan flow** from URL submission up to the scoring result, with what each stage detects, sample evidence, and how points are computed.

**Code basis:** `app/routes/dashboard.py` (`POST /scan/analyze`), `app/services/scan_service.py` (`scan_url()`), UI trigger `app/static/js/scan.js`.

---

## 1. End-to-end flow (up to score)

```text
User submits URL
  -> scan.js POST /scan/analyze {url}
  -> Flask guards (session/CSRF/rate limit)
  -> dashboard.analyze_scan() calls scan_service.scan_url(raw)
  -> _parse_input()  (validate/normalize; SSRF block)
  -> _extract_domain() (tldextract)
  -> Local heuristic checks (URL/brand/keywords/patterns)  => signals[]
  -> _dns_lookup() (dnspython A/AAAA/CNAME/NS/MX/TXT)      => dns info + signal?
  -> _http_probe() (requests redirects/headers/body)        => http info + signals?
  -> _virustotal() (URL/domain reputation)                  => vt info + signal?
  -> SCORE = sum(signal weights), cap 100
  -> LEVEL = High/Medium/Low
  -> return JSON result (score, level, signals, checks, dns/http/vt)
```

## 2. What is a "signal" (the thing that gets scored)
A signal is a detected risk indicator added by `add(severity, title, detail)`.
- `severity` is only: `high`, `medium`, or `low`.
- Each signal has a fixed point value (weight).
- Only signals affect score. "Checks" (clean findings) are informational and add **0** points.

```python
_WEIGHTS = {"high": 36, "medium": 18, "low": 9}
score = min(100, sum(_WEIGHTS[signal["severity"]] for signal in signals))
```

## 3. Score thresholds (classification)
| Total score | Risk level |
|---:|---|
| 55 - 100 | High |
| 25 - 54 | Medium |
| 0 - 24 | Low |

Also returned: `risk_count = number of signals` (not the score).

---

## 4. Stage-by-stage: what it detects, example, score effect

### Stage A — Input validation/normalization (`_parse_input`) — NO SCORE
**Purpose:** make input safe and consistent before scanning.

| Check | Example | Result |
|---|---|---|
| Missing scheme | `paypal-login.com` | Normalized to `https://paypal-login.com` |
| Invalid/unsupported scheme | `file:///etc/passwd` | Rejected (ScanError, HTTP 400) — no scan |
| Private/local/loopback host (SSRF) | `http://127.0.0.1/admin` | Rejected — no scan |
| Bad host/port/length | `https://exa mple.com` | Rejected — no scan |

**Score effect:** none (it only allows/blocks the scan).

### Stage B — Domain extraction (`_extract_domain`, tldextract) — NO DIRECT SCORE
Extracts: `subdomain`, `domain`, `suffix` (TLD), `registered_domain`, `is_ip`.

Example: `https://login.paypa1-secure.com/verify`
- registered_domain = `paypa1-secure.com`, suffix = `com`, subdomain = `login`

**Score effect:** none directly; values are used by later checks.

### Stage C — Local URL/heuristic checks (main scored signals)

| What it detects | Example input/pattern | Signal (severity) | Points |
|---|---|---|---:|
| Raw IP host | `http://203.0.113.10/login` | Raw IP address host (high) | 36 |
| Punycode/IDN host | `http://xn--paypa1-6ve.com` | Punycode / IDN host (high) | 36 |
| Non-Latin host chars | `http://раypal.com` | Non-Latin characters in host (high) | 36 |
| Credentials in URL | `https://user@evil.com/login` | Embedded credentials in URL (high) | 36 |
| Lookalike brand token | `https://paypa1-secure-login.com` | Lookalike brand token (high) | 36 |
| Brand name in path (non-official host) | `https://evil.com/paypal/login` | Brand name in URL path (medium) | 18 |
| Credential keywords | `/verify/account/login` | Credential keyword / cluster (medium) | 18 |
| Hyphenated host | `secure-login-paypal.com` | Hyphenated host (low) | 9 |
| Risk-prone TLD | `example.zip` | Risk-prone top-level domain (medium) | 18 |
| URL shortener | `https://bit.ly/abc` | URL shortener hides destination (medium) | 18 |
| Non-standard port | `https://example.com:8080/login` | Non-standard network port (medium) | 18 |
| Deep subdomains (>=3) | `a.b.c.login.example.com` | Deep subdomain nesting (medium) | 18 |
| Multiple subdomains (2) | `a.b.example.com` | Multiple subdomains (low) | 9 |
| Digit-heavy hostname | `paypa1-l0gin123.com` | Digit-heavy hostname (low) | 9 |
| Very long URL (>120 chars) | long tracking/login URL | Unusually long URL (medium) | 18 |
| Long URL (>78 chars) | moderately long URL | Long URL (low) | 9 |
| Heavy encoding (>=3 `%xx`) | `%2F%3A%40...` | Heavy character encoding (low) | 9 |
| Open-redirect parameter | `?redirect=https://evil.com` | Open-redirect parameter (medium) | 18 |
| Downloadable file path | `/invoice.exe` | Downloadable file in URL (medium) | 18 |
| Explicit HTTP | `http://example.com/login` | No encrypted transport (low) | 9 |

### Stage D — DNS lookup (`_dns_lookup`) — CONDITIONAL SCORE
Queries A, AAAA, CNAME, NS, MX, TXT (dnspython).

| Condition | Example | Signal | Points |
|---|---|---|---:|
| No A/AAAA/CNAME answer | typo/non-existent domain | Domain does not resolve (medium) | 18 |
| Resolves normally | valid domain with records | *(no signal; adds "Domain resolves" check)* | 0 |

### Stage E — HTTP probe (`_http_probe`) — CONDITIONAL SCORE
Fetches page (bounded timeout, max redirects, response size; re-checks redirect targets for SSRF).

| Condition | Example | Signal | Points |
|---|---|---|---:|
| Password input in HTML | fake login page `<input type="password">` | Password field on landing page (medium) | 18 |
| Final domain differs | starts `a.com` -> ends `b.com` | Redirects to a different domain (medium) | 18 |
| Redirect hop uses HTTP | HTTPS -> HTTP hop | Insecure redirect hop (low) | 9 |
| Server error | HTTP 500/502 | Server error response (low) | 9 |
| No response/unreachable | timeout/connection error | Website did not respond (low) | 9 |

### Stage F — VirusTotal reputation (`_virustotal`) — CONDITIONAL SCORE
Looks up URL report, then domain; uses `malicious`/`suspicious` vendor counts.

| Condition | Example | Signal | Points |
|---|---|---|---:|
| `malicious > 0` | 5 vendors flag URL | Flagged by VirusTotal (high) | 36 |
| `malicious == 0` and `suspicious > 0` | 2 vendors suspicious | Marked suspicious by VirusTotal (medium) | 18 |
| Clean / unavailable / no API key | 0/0 or not configured | *(no signal; clean may add "Clean on VirusTotal" check)* | 0 |

---

## 5. Full scoring example (realistic)

**Input:** `http://paypa1-secure-login.com/verify/account?next=https://evil.com`

| Detected signal | Severity | Points |
|---|---|---:|
| Lookalike brand token (`paypa1` resembles PayPal) | high | 36 |
| Credential keyword cluster (`secure`, `login`, `verify`, `account`) | medium | 18 |
| Hyphenated host | low | 9 |
| Open-redirect parameter (`next`) | medium | 18 |
| No encrypted transport (explicit HTTP) | low | 9 |
| Redirects to a different domain (if probe sees final domain change) | medium | 18 |
| Password field on landing page (if found) | medium | 18 |

**Computation:** 36 + 18 + 9 + 18 + 9 + 18 + 18 = **126** -> capped to **100**  
**Result:** `score = 100`, `level = high`, `risk_count = 7`

> Note: DNS/HTTP/VT signals depend on live responses at scan time; the local URL signals above are deterministic from the string.

## 6. Clean example

**Input:** `https://www.google.com`

Possible checks (no score): Encrypted transport, Registered domain, No brand impersonation pattern, No credential keywords, Conventional TLD, Domain resolves, Clean on VirusTotal (if available).

**Computation:** no signals -> 0  
**Result:** `score = 0`, `level = low`, `risk_count = 0`

## 7. Important behavior to remember
- Score is **additive only** (no negative points).
- Cap is **100**.
- One signal per unique title (duplicates prevented by `seen` set).
- Scan can fail before scoring (invalid/SSRF-blocked URL).
- `risk_count` counts signals; score is weighted sum.
- Final JSON includes evidence: `signals`, `checks`, `dns`, `http`, `virustotal`, and parsed URL parts.
