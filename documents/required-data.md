# DeceptiScan — Required Data (Sample Data)

This document provides sample data for the DeceptiScan system. All names, IDs, domains, IP addresses, and timestamps are fictional and are provided only to illustrate the data structure used by the application.

DeceptiScan is a **domain and URL risk detection** system, so the data categories below adapt the requested examples to the application's actual workflow.

| Requested example | DeceptiScan equivalent |
|---|---|
| User Information | User / profile records |
| Network Device Inventory | URL and domain assessment records |
| Packet Capture Logs | HTTP probe and redirect records |
| Spoofing Detection Logs | Detection signal / heuristic records |
| Alert Logs | Audit logs and security event logs |
| Network Traffic Statistics | Dashboard analytics and risk statistics |
| System Activity Logs | System health and activity records |
| Report Information | Assessment PDF and insights PDF metadata |
| System Configuration | Application settings and heuristic configuration |
| Threat Intelligence Database | VirusTotal threat intelligence records and local heuristic reference lists |
| Dashboard Analytics | Risk counts, top signals, and 7-day activity |

---

## Data Relationships

```
profiles (1) ──────< assessments (many)
                         │
                         ├── signals          (JSON, detection reasons)
                         ├── checks           (JSON, passed checks)
                         ├── dns              (JSON, DNS resolution)
                         ├── http             (JSON, HTTP probe + redirects)
                         └── virustotal       (JSON, threat intelligence)

profiles (1) ──────< audit_logs (actor)
profiles (1) ──────< security_logs (user / actor)
login_attempts (1 per email) ── failed count and cooldown state
```

---

## 1. User Information

Stored in `public.profiles`.

| id | role | first_name | middle_name | last_name | contact | region | province | city | barangay | street_address | is_archived | created_at |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `7c9e6679-7425-40de-944b-e07fc1f90ae7` | admin | Maria | Santos | Dela Cruz | `09171234567` | National Capital Region | Metro Manila | Quezon City | Barangay 1 | 12 Cyber Lane | false | `2026-11-01T08:15:00Z` |
| `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | analyst | Alex | Reyes | Mendoza | `alex.mendoza@example.com` | National Capital Region | Metro Manila | Makati City | Barangay 2 | 45 Threat Hunt Street | false | `2026-11-02T09:40:00Z` |
| `9a8b7c6d-5e4f-4321-8abc-def012345678` | analyst | Jamie | Cruz | Villanueva | `09181234567` | Central Luzon | Bulacan | Malolos City | Barangay 3 | 8 Phishing Drive | false | `2026-11-03T10:05:00Z` |

**JSON example (one record):**
```json
{
  "id": "2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c",
  "role": "analyst",
  "first_name": "Alex",
  "middle_name": "Reyes",
  "last_name": "Mendoza",
  "contact": "alex.mendoza@example.com",
  "region": "National Capital Region",
  "province": "Metro Manila",
  "city": "Makati City",
  "barangay": "Barangay 2",
  "street_address": "45 Threat Hunt Street",
  "avatar_url": null,
  "is_archived": false,
  "created_at": "2026-11-02T09:40:00Z"
}
```

---

## 2. URL and Domain Assessment Records

Stored in `public.assessments`. Each row represents one URL scan.

| id | user_id | url | normalized_url | registered_domain | host | score | level | risk_count | created_at |
|---|---|---|---|---|---|---|---|---|---|
| `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | `paypa1-secure-login.com/verify/account` | `https://paypa1-secure-login.com/verify/account` | `paypa1-secure-login.com` | `paypa1-secure-login.com` | 72 | high | 4 | `2026-11-14T09:12:31Z` |
| `b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e` | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | `github.com/login` | `https://github.com/login` | `github.com` | `github.com` | 0 | low | 0 | `2026-11-14T09:20:08Z` |
| `c3d4e5f6-a7b8-4c9d-8e1f-2a3b4c5d6e7f` | `9a8b7c6d-5e4f-4321-8abc-def012345678` | `http://microsoft-login-secure.top/account/update` | `http://microsoft-login-secure.top/account/update` | `microsoft-login-secure.top` | `microsoft-login-secure.top` | 90 | high | 5 | `2026-11-14T09:31:44Z` |

**JSON example (high-risk assessment):**
```json
{
  "id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
  "user_id": "2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c",
  "url": "paypa1-secure-login.com/verify/account",
  "normalized_url": "https://paypa1-secure-login.com/verify/account",
  "registered_domain": "paypa1-secure-login.com",
  "host": "paypa1-secure-login.com",
  "score": 72,
  "level": "high",
  "risk_count": 4,
  "signals": [
    {
      "severity": "high",
      "title": "Lookalike brand token",
      "detail": "\"paypa1\" resembles PayPal."
    },
    {
      "severity": "medium",
      "title": "Credential keyword cluster",
      "detail": "login, verify, account"
    },
    {
      "severity": "medium",
      "title": "Password field on landing page",
      "detail": "The page contains a credential input form."
    },
    {
      "severity": "low",
      "title": "Hyphenated host",
      "detail": "Compound hostnames are frequently used to imitate brands."
    }
  ],
  "checks": [],
  "dns": {
    "resolved": true,
    "a": ["104.21.64.1", "172.67.132.9"],
    "aaaa": [],
    "cname": [],
    "ns": ["ns1.example-dns.com", "ns2.example-dns.com"],
    "mx": [],
    "txt_count": 2,
    "error": null
  },
  "http": {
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
  },
  "virustotal": {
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
  },
  "created_at": "2026-11-14T09:12:31Z"
}
```

**JSON example (low-risk assessment):**
```json
{
  "id": "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e",
  "user_id": "2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c",
  "url": "github.com/login",
  "normalized_url": "https://github.com/login",
  "registered_domain": "github.com",
  "host": "github.com",
  "score": 0,
  "level": "low",
  "risk_count": 0,
  "signals": [],
  "checks": [
    {
      "title": "Encrypted transport",
      "detail": "Connection uses HTTPS."
    },
    {
      "title": "Registered domain",
      "detail": "A domain name is used instead of a raw IP."
    },
    {
      "title": "No brand impersonation pattern",
      "detail": "Host does not imitate a tracked brand."
    },
    {
      "title": "No credential keywords",
      "detail": "No login or account terms detected."
    },
    {
      "title": "Conventional TLD",
      "detail": ".com is not on the risk-prone list."
    },
    {
      "title": "Domain resolves",
      "detail": "DNS address records were found."
    },
    {
      "title": "Clean on VirusTotal",
      "detail": "No vendors flagged this target."
    }
  ],
  "dns": {
    "resolved": true,
    "a": ["140.82.112.4"],
    "aaaa": [],
    "cname": [],
    "ns": ["ns-1283.awsdns-32.org"],
    "mx": [],
    "txt_count": 1,
    "error": null
  },
  "http": {
    "reachable": true,
    "status": 200,
    "final_url": "https://github.com/login",
    "redirects": [],
    "server": "GitHub.com",
    "content_type": "text/html; charset=utf-8",
    "has_password_field": true,
    "error": null
  },
  "virustotal": {
    "configured": true,
    "available": true,
    "error": null,
    "target": "url",
    "permalink": "https://www.virustotal.com/gui/url/Z2l0aHViLmNvbS9sb2dpbg",
    "malicious": 0,
    "suspicious": 0,
    "harmless": 68,
    "undetected": 5,
    "reputation": 120,
    "categories": ["software", "development"]
  },
  "created_at": "2026-11-14T09:20:08Z"
}
```

---

## 3. Detection Signal Records

Detection signals are stored inside each assessment's `signals` JSON column. The scanner also stores passed checks in `checks`.

**Sample signal set (high-risk assessment):**
```json
[
  {
    "severity": "high",
    "title": "Lookalike brand token",
    "detail": "\"paypa1\" resembles PayPal."
  },
  {
    "severity": "medium",
    "title": "Credential keyword cluster",
    "detail": "login, verify, account"
  },
  {
    "severity": "medium",
    "title": "Password field on landing page",
    "detail": "The page contains a credential input form."
  },
  {
    "severity": "low",
    "title": "Hyphenated host",
    "detail": "Compound hostnames are frequently used to imitate brands."
  }
]
```

**Sample signal set (risk-prone TLD and HTTP):**
```json
[
  {
    "severity": "high",
    "title": "Lookalike brand token",
    "detail": "Host references Microsoft outside its official domain."
  },
  {
    "severity": "medium",
    "title": "Risk-prone top-level domain",
    "detail": ".top is over-represented in phishing campaigns."
  },
  {
    "severity": "medium",
    "title": "Credential keyword cluster",
    "detail": "login, account, update"
  },
  {
    "severity": "medium",
    "title": "Password field on landing page",
    "detail": "The page contains a credential input form."
  },
  {
    "severity": "low",
    "title": "No encrypted transport",
    "detail": "The link uses HTTP instead of HTTPS."
  }
]
```

**Scoring reference used by the detector:**
```python
_WEIGHTS = {"high": 36, "medium": 18, "low": 9}
_HIGH_THRESHOLD = 55
_MEDIUM_THRESHOLD = 25
```

---

## 4. DNS Resolution Records

Stored inside each assessment's `dns` JSON column.

**Resolved domain:**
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

**Unresolved domain:**
```json
{
  "resolved": false,
  "a": [],
  "aaaa": [],
  "cname": [],
  "ns": [],
  "mx": [],
  "txt_count": 0,
  "error": "No address records were found for this domain."
}
```

---

## 5. HTTP Probe and Redirect Records

Stored inside each assessment's `http` JSON column.

**Reachable site with a redirect chain:**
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

**Unreachable site:**
```json
{
  "reachable": false,
  "status": null,
  "final_url": "https://unreachable-domain.example/",
  "redirects": [],
  "server": null,
  "content_type": null,
  "has_password_field": false,
  "error": "ConnectionError: HTTPSConnectionPool(host='unreachable-domain.example', port=443): Max retries exceeded"
}
```

**HTTP collection limits:**
```text
Maximum redirects: 6
Connect timeout: 4 seconds
Read timeout: 6 seconds
Maximum body inspected: 200,000 bytes
```

---

## 6. VirusTotal Threat Intelligence Records

Stored inside each assessment's `virustotal` JSON column.

**Flagged target:**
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

**No report found:**
```json
{
  "configured": true,
  "available": false,
  "error": "No VirusTotal report exists for this target yet.",
  "target": null,
  "permalink": null,
  "malicious": 0,
  "suspicious": 0,
  "harmless": 0,
  "undetected": 0,
  "reputation": null,
  "categories": []
}
```

**Not configured:**
```json
{
  "configured": false,
  "available": false,
  "error": "VIRUSTOTAL_API_KEY is not configured.",
  "target": null,
  "permalink": null,
  "malicious": 0,
  "suspicious": 0,
  "harmless": 0,
  "undetected": 0,
  "reputation": null,
  "categories": []
}
```

**Local heuristic reference lists (built into the scanner):**

```json
{
  "suspicious_tlds": ["zip", "mov", "xyz", "top", "click", "link", "tk", "ml", "ga", "cf", "gq", "work", "rest", "cyou", "monster", "sbs"],
  "brand_domains": {
    "paypal": ["paypal.com", "paypal.me"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "office365.com", "outlook.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "googleusercontent.com", "withgoogle.com", "youtube.com"],
    "github": ["github.com"]
  },
  "credential_keywords": ["login", "signin", "sign-in", "verify", "verification", "secure", "security", "account", "update", "confirm", "password", "passwd", "billing", "invoice", "payment", "wallet", "unlock", "recover", "support", "auth", "session", "token"],
  "url_shorteners": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at"]
}
```

---

## 7. Audit Log Records

Stored in `public.audit_logs`.

| id | actor_id | actor_name | action | category | description | target_id | target_name | created_at |
|---|---|---|---|---|---|---|---|---|
| `d1e2f3a4-b5c6-4d7e-8f9a-0b1c2d3e4f5a` | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | Alex Mendoza | scan | assessment | ran an assessment on paypa1-secure-login.com. | `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | paypa1-secure-login.com | `2026-11-14T09:12:32Z` |
| `e2f3a4b5-c6d7-4e8f-9a0b-1c2d3e4f5a6b` | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | Alex Mendoza | export | export | exported the assessment report for paypa1-secure-login.com. | `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | paypa1-secure-login.com | `2026-11-14T09:15:10Z` |
| `f3a4b5c6-d7e8-4f9a-8b1c-2d3e4f5a6b7c` | `7c9e6679-7425-40de-944b-e07fc1f90ae7` | Maria Dela Cruz | role_change | role | changed Alex Mendoza's role from analyst to admin. | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | Alex Mendoza | `2026-11-14T09:40:25Z` |

**JSON example:**
```json
{
  "id": "d1e2f3a4-b5c6-4d7e-8f9a-0b1c2d3e4f5a",
  "actor_id": "2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c",
  "actor_name": "Alex Mendoza",
  "action": "scan",
  "category": "assessment",
  "description": "ran an assessment on paypa1-secure-login.com.",
  "target_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
  "target_name": "paypa1-secure-login.com",
  "metadata": {
    "url": "paypa1-secure-login.com/verify/account",
    "score": 72,
    "level": "high",
    "saved": true
  },
  "created_at": "2026-11-14T09:12:32Z"
}
```

---

## 8. Security Event and Alert Logs

Stored in `public.security_logs`.

| id | event_type | severity | email | actor_name | ip_address | description | is_acknowledged | created_at |
|---|---|---|---|---|---|---|---|---|
| `a4b5c6d7-e8f9-4a1b-9c2d-3e4f5a6b7c8d` | login_failed | warning | alex.mendoza@example.com | System | 203.177.12.44 | Failed sign-in attempt 5 of 5 for alex.mendoza@example.com. | false | `2026-11-14T09:02:11Z` |
| `b5c6d7e8-f9a1-4b2c-8d3e-4f5a6b7c8d9e` | account_lockout | critical | alex.mendoza@example.com | System | 203.177.12.44 | alex.mendoza@example.com was locked for 30 seconds after 5 failed sign-in attempts. | true | `2026-11-14T09:02:11Z` |
| `c6d7e8f9-a1b2-4c3d-9e4f-5a6b7c8d9e0f` | security_review | info | null | Maria Dela Cruz | null | Maria Dela Cruz reviewed 2 security alert(s). | true | `2026-11-14T09:10:02Z` |

**Login attempt counter (`public.login_attempts`):**

```json
{
  "email": "alex.mendoza@example.com",
  "user_id": "2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c",
  "failed_count": 5,
  "first_failed_at": "2026-11-14T09:01:50Z",
  "last_failed_at": "2026-11-14T09:02:11Z",
  "locked_until": "2026-11-14T09:02:41Z",
  "alert_sent_at": "2026-11-14T09:02:11Z",
  "updated_at": "2026-11-14T09:02:11Z"
}
```

---

## 9. System Activity and Health Records

Produced by `collect_health()` for the admin system page.

```json
{
  "status": "operational",
  "status_label": "Operational",
  "checked_at": "Nov 14, 2026 09:45:00 UTC",
  "checked_at_iso": "2026-11-14T09:45:00+00:00",
  "uptime_seconds": 86400,
  "uptime_label": "1d 0h",
  "components": [
    {
      "key": "api",
      "name": "Application API",
      "status": "operational",
      "status_label": "Operational",
      "detail": "The admin console is responding.",
      "latency_ms": null,
      "value": "Online"
    },
    {
      "key": "database",
      "name": "Database",
      "status": "operational",
      "status_label": "Operational",
      "detail": "Profiles table reachable.",
      "latency_ms": 42,
      "value": "42 ms"
    },
    {
      "key": "engine",
      "name": "Heuristic engine",
      "status": "operational",
      "status_label": "Operational",
      "detail": "25 keywords, 27 brands, 25 risky TLDs loaded.",
      "latency_ms": 3,
      "value": "Operational"
    },
    {
      "key": "dns",
      "name": "DNS resolver",
      "status": "operational",
      "status_label": "Operational",
      "detail": "example.com resolved to 1 address(es).",
      "latency_ms": 18,
      "value": "Operational"
    },
    {
      "key": "assessments",
      "name": "Assessment storage",
      "status": "operational",
      "status_label": "Operational",
      "detail": "128 assessment(s) stored.",
      "latency_ms": 37,
      "value": "Operational"
    },
    {
      "key": "audit",
      "name": "Audit storage",
      "status": "operational",
      "status_label": "Operational",
      "detail": "342 event(s) recorded.",
      "latency_ms": 35,
      "value": "Operational"
    }
  ],
  "metrics": {
    "profiles_total": 12,
    "assessments_total": 128,
    "assessments_today": 9,
    "audit_events_total": 342,
    "database_latency_ms": 42
  },
  "environment": [
    {"label": "Application", "value": "DeceptiScan"},
    {"label": "Python", "value": "3.14.0"},
    {"label": "Flask", "value": "3.1.3"},
    {"label": "Platform", "value": "Windows-11-10.0.26200-SP0"},
    {"label": "Server time", "value": "Nov 14, 2026 09:45 UTC"},
    {"label": "VirusTotal", "value": "Configured"}
  ]
}
```

---

## 10. Report Information

Generated by `assessment_pdf()` and `insights_pdf()`.

| report | source | filename | format | generated_at | prepared_for |
|---|---|---|---|---|---|
| Assessment report | Assessment `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | `deceptiscan-assessment-a1b2c3d4.pdf` | PDF | `2026-11-14T09:15:10Z` | Alex Mendoza |
| Risk insights report | All visible assessments | `deceptiscan-risk-insights.pdf` | PDF | `2026-11-14T09:46:00Z` | Maria Dela Cruz |

**Assessment report content metadata:**
```json
{
  "report_type": "assessment",
  "assessment_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
  "filename": "deceptiscan-assessment-a1b2c3d4.pdf",
  "content_type": "application/pdf",
  "prepared_for": "Alex Mendoza",
  "target_url": "https://paypa1-secure-login.com/verify/account",
  "registered_domain": "paypa1-secure-login.com",
  "risk_score": 72,
  "risk_level": "high",
  "signal_count": 4,
  "signals": [
    "Lookalike brand token",
    "Credential keyword cluster",
    "Password field on landing page",
    "Hyphenated host"
  ],
  "generated_at": "2026-11-14T09:15:10Z"
}
```

**Insights report metadata:**
```json
{
  "report_type": "insights",
  "filename": "deceptiscan-risk-insights.pdf",
  "content_type": "application/pdf",
  "prepared_for": "Maria Dela Cruz",
  "total_assessments": 128,
  "counts": {"high": 24, "medium": 51, "low": 53},
  "average_score": 37,
  "unique_domains": 96,
  "virus_total_flagged": 17,
  "generated_at": "2026-11-14T09:46:00Z"
}
```

---

## 11. System Configuration

**Application configuration (secrets intentionally omitted):**

| Setting | Sample value | Purpose |
|---|---|---|
| `APP_NAME` | `DeceptiScan` | Application title |
| `APP_ENV` | `production` | Enables production security defaults |
| `SECRET_KEY` | `********` (omitted) | Session signing key |
| `FORCE_HTTPS` | `true` | Redirects HTTP requests to HTTPS |
| `TRUST_PROXY` | `true` | Trusts one TLS-terminating reverse proxy |
| `SESSION_COOKIE_SECURE` | `true` | Secure session cookie in production |
| `RATE_LIMIT_ENABLED` | `true` | Enables per-client request throttling |
| `MAX_CONTENT_LENGTH` | `12582912` | 12 MB upload limit |
| `VIRUSTOTAL_API_KEY` | `configured (value omitted)` | Threat intelligence lookups |
| `PSGC_CACHE_TTL` | `86400` | Address reference cache lifetime |
| `PSGC_TIMEOUT` | `10` | Address reference request timeout |

**Heuristic engine configuration (`app/services/scan_service.py`):**

```json
{
  "signal_weights": {
    "high": 36,
    "medium": 18,
    "low": 9
  },
  "risk_thresholds": {
    "high": 55,
    "medium": 25
  },
  "http_limits": {
    "max_redirects": 6,
    "connect_timeout_seconds": 4,
    "read_timeout_seconds": 6,
    "max_body_bytes": 200000
  },
  "virustotal": {
    "timeout_seconds": 8
  },
  "dns": {
    "resolver_timeout_seconds": 4,
    "resolver_lifetime_seconds": 4
  }
}
```

**Reference data counts (sample):**
```json
{
  "credential_keywords": 25,
  "tracked_brands": 27,
  "risk_prone_tlds": 25,
  "url_shorteners": 10
}
```

---

## 12. Dashboard Analytics

Produced by `assessment_stats()` for the dashboard and insights pages.

```json
{
  "total": 128,
  "counts": {
    "high": 24,
    "medium": 51,
    "low": 53
  },
  "percentages": {
    "high": 19,
    "medium": 40,
    "low": 41
  },
  "average_score": 37,
  "top_signals": [
    {"title": "Credential keyword cluster", "count": 41, "percent": 32},
    {"title": "Lookalike brand token", "count": 33, "percent": 26},
    {"title": "Risk-prone top-level domain", "count": 28, "percent": 22},
    {"title": "Password field on landing page", "count": 21, "percent": 16},
    {"title": "Hyphenated host", "count": 18, "percent": 14}
  ],
  "last7": [
    {"date": "2026-11-08", "label": "Sun", "count": 11, "percent": 55},
    {"date": "2026-11-09", "label": "Mon", "count": 15, "percent": 75},
    {"date": "2026-11-10", "label": "Tue", "count": 20, "percent": 100},
    {"date": "2026-11-11", "label": "Wed", "count": 14, "percent": 70},
    {"date": "2026-11-12", "label": "Thu", "count": 18, "percent": 90},
    {"date": "2026-11-13", "label": "Fri", "count": 16, "percent": 80},
    {"date": "2026-11-14", "label": "Sat", "count": 9, "percent": 45}
  ],
  "virus_total_flagged": 17,
  "unique_domains": 96,
  "recent": [
    {
      "assessment_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
      "url": "paypa1-secure-login.com/verify/account",
      "registered_domain": "paypa1-secure-login.com",
      "score": 72,
      "level": "high",
      "risk_count": 4,
      "created_at": "2026-11-14T09:12:31Z"
    },
    {
      "assessment_id": "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e",
      "url": "github.com/login",
      "registered_domain": "github.com",
      "score": 0,
      "level": "low",
      "risk_count": 0,
      "created_at": "2026-11-14T09:20:08Z"
    },
    {
      "assessment_id": "c3d4e5f6-a7b8-4c9d-8e1f-2a3b4c5d6e7f",
      "url": "http://microsoft-login-secure.top/account/update",
      "registered_domain": "microsoft-login-secure.top",
      "score": 90,
      "level": "high",
      "risk_count": 5,
      "created_at": "2026-11-14T09:31:44Z"
    }
  ]
}
```

---

## 13. Address Reference Data (PSGC)

Used by the registration and profile address selectors. The application loads these from the PSGC service and caches the results.

```json
{
  "regions": [
    {"code": "130000000", "name": "National Capital Region"},
    {"code": "030000000", "name": "Central Luzon"}
  ],
  "provinces": [
    {"code": "133900000", "name": "Metro Manila"},
    {"code": "030140000", "name": "Bulacan"}
  ],
  "cities": [
    {"code": "133901000", "name": "Makati City"},
    {"code": "133904000", "name": "Quezon City"},
    {"code": "030140100", "name": "Malolos City"}
  ],
  "barangays": [
    {"code": "133901001", "name": "Barangay 1"},
    {"code": "133901002", "name": "Barangay 2"},
    {"code": "030140101", "name": "Barangay 3"}
  ]
}
```

---

## Notes on Sample Data

- IDs use UUID format matching the database defaults.
- `created_at` values use ISO 8601 UTC timestamps.
- Assessment JSON fields (`signals`, `checks`, `dns`, `http`, `virustotal`) are stored as `jsonb` in Supabase.
- Passwords and API keys are intentionally omitted from this document.
- The private IP example shown in the UI (`192.168.4.21`) is rejected by `_host_is_public()` and is not persisted as a successful assessment.
