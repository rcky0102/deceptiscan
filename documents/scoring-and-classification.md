# DeceptiScan — What Feeds the Score

## Short answer

Only **detection signals** are scored. A scan gathers evidence from URL checks, DNS, HTTP, and VirusTotal. If a check finds something suspicious, it adds a signal with a severity: `high`, `medium`, or `low`. The score is just the sum of those severities' points.

```text
signal → severity → fixed points → add all points → cap at 100 → risk level
```

Successful checks (clean DNS, reachable site, clean VirusTotal) add **nothing** and do not subtract anything.

---

## Which parts actually contribute?

| Scan step | Adds to score? | How it contributes |
|---|---|---|
| Form / browser / API request | No | Only starts the scan. |
| URL validation and normalization (`_parse_input`) | No | Blocks bad/private URLs; does not add points. |
| Domain extraction (`_extract_domain` / `tldextract`) | **No direct points** | Its result is used by later checks (brand lookalike, cross-domain redirect), but extraction itself scores 0. |
| Local URL heuristics (brand, keywords, TLD, shortener, hyphens, length, etc.) | **Yes** | Produces most signals — high, medium, and low. |
| DNS lookup (`_dns_lookup`) | **Yes, conditionally** | Only one signal: **"Domain does not resolve"** = medium (18). Successful DNS = 0 points. |
| HTTP probe (`_http_probe`) | **Yes** | Adds signals for password field, cross-domain redirect, no response, insecure redirect, or server error. |
| VirusTotal (`_virustotal`) | **Yes** | "Flagged by VirusTotal" = high (36) or "Marked suspicious by VirusTotal" = medium (18). A clean report = 0 points. |
| Passed / clean checks (`checks`) | No | Informational only; never add or remove points. |
| Signal sorting | No | Only reorders the list for display. |
| Saving to database / UI / PDF | No | They show or store a score that was already computed. |

---

## The five parts before scoring, and how each classifies

Yes — you can group the pre-scoring work into **five parts**. Parts 2-5 create signals; part 1 only supplies facts those parts use. Every severity comes from a hard-coded `if` condition in `scan_service.py` — there is no separate classifier or model.

### 1. URL and domain analysis (`_parse_input`, `_extract_domain`)

**Classifies: nothing by itself.** It normalizes the URL and splits the host. Other parts use those values to classify.

| Value produced | Used by | Possible classification later |
|---|---|---|
| Host is an IP literal (`is_ip = true`) | Heuristics | "Raw IP address host" → `high` |
| Subdomain labels | Heuristics | ≥3 labels → `medium`; exactly 2 → `low` |
| Public suffix (`tld`) | Heuristics | Listed in `_SUSPICIOUS_TLDS` → `medium` |
| Host and path | Heuristics | Brand / keyword / length / encoding rules |
| `registered_domain` | HTTP probe | Final domain differs → `medium` |

### 2. Local URL heuristics (`scan_service.py:588-677`)

**Classifies by pattern type.** Strong impersonation indicators are `high`; suspicious but weaker traits are `medium`; minor oddities are `low`.

| Severity | Basis / trigger examples |
|---|---|
| `high` | Raw IP host; punycode/IDN or non-Latin host; credentials embedded in URL; lookalike tracked brand on a non-official host. |
| `medium` | Brand name in path; credential keywords; risky TLD; known shortener; non-standard port; ≥3 subdomains; URL >120 chars; open-redirect parameter; downloadable file. |
| `low` | Hyphenated host; 2 subdomains; digit-heavy host; URL 79-120 chars; heavy `%XX` encoding; explicit HTTP scheme. |

### 3. DNS lookup (`scan_service.py:292-354, 681-682`)

**Classifies only failure.** The basis is whether A, AAAA, or CNAME answers exist.

| Condition | Signal | Severity |
|---|---|---|
| No address records (`resolved = false`) | Domain does not resolve | `medium` |
| Domain resolves | *(none)* | — |

NS, MX, and TXT records do **not** change severity; only the TXT count is stored.

### 4. HTTP probe (`scan_service.py:376-441, 687-704`)

**Classifies by page/response behavior.**

| Condition | Signal | Severity |
|---|---|---|
| Password input found in the body | Password field on landing page | `medium` |
| Final registered domain differs from the original | Redirects to a different domain | `medium` |
| Request failed and site not reachable | Website did not respond | `low` |
| Any redirect target uses `http` | Insecure redirect hop | `low` |
| HTTP status ≥500 | Server error response | `low` |

Reachable, HTTPS, same-domain pages with no password field produce no signals.

### 5. VirusTotal (`scan_service.py:457-527, 706-720`)

**Classifies by vendor verdict counts** from `last_analysis_stats`.

| Condition | Signal | Severity |
|---|---|---|
| `malicious > 0` | Flagged by VirusTotal | `high` |
| `malicious == 0` and `suspicious > 0` | Marked suspicious by VirusTotal | `medium` |
| Clean report or unavailable | *(none)* | — |

---

## Points and levels

Set in `app/services/scan_service.py:39-41` and applied at `722-729`.

| Severity of one signal | Points |
|---|---|
| `high` | 36 |
| `medium` | 18 |
| `low` | 9 |

| Final score | Level |
|---|---|
| 55 - 100 | `high` |
| 25 - 54 | `medium` |
| 0 - 24 | `low` |

Formula:

```python
score = min(100, sum(points for every signal))
```

`risk_count` is **the number of signals**, not the score.

---

## Examples of signals by source

**URL heuristics** — high: raw IP host, punycode/IDN, non-Latin host, credentials in URL, lookalike brand. Medium: brand in path, credential keywords, risky TLD, shortener, odd port, deep subdomains, long URL, open-redirect parameter, downloadable file. Low: hyphens, multiple subdomains, many digits, encoding, HTTP scheme.

**DNS** — medium: domain does not resolve.

**HTTP** — medium: password field on landing page, redirects to a different domain. Low: website did not respond, insecure redirect hop, server error response.

**VirusTotal** — high: vendors flagged the target. Medium: vendors marked it suspicious.

---

## One worked example

Sample URL: `paypa1-secure-login.com/verify/account`

| Source | Signal | Severity | Points |
|---|---|---|---|
| URL heuristics | Lookalike brand token | high | 36 |
| URL heuristics | Credential keyword cluster | medium | 18 |
| URL heuristics | Hyphenated host | low | 9 |
| HTTP probe | Password field on landing page | medium | 18 |
| VirusTotal | Flagged by VirusTotal | high | 36 |
| DNS | *(resolved successfully)* | — | 0 |

```text
sum  = 36 + 18 + 9 + 18 + 36 = 117
score = min(100, 117) = 100
level = high
```

If DNS had failed instead, it would add 18 more points — but the score is already capped at 100, so the level would stay high.

---

## Things people often assume (but are wrong)

- **"A high signal means high risk."** No. One high signal = 36 points = medium level. Two high signals = 72 = high level.
- **"Clean DNS/VirusTotal lowers the score."** No. Clean results add zero; they never subtract.
- **"Domain extraction gives points."** No. It only supplies data to checks that may create signals.
- **"More data means a higher score."** Only if it creates signals. Raw DNS records, HTTP headers, and vendor counts are not scored directly.

---

## Source

- Weights and thresholds: `app/services/scan_service.py:39-41`
- Signal creation: `app/services/scan_service.py:588-720`
- Scoring: `app/services/scan_service.py:722-729`
- Full scan flow: `documents/scan-flow-up-to-scoring.md`
