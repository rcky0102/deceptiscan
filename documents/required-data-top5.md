# DeceptiScan — Top 5 Required Data (Sample Data)

## Summary

This document defines the five core data groups DeceptiScan needs for its URL/domain risk detection workflow, using entirely fictional sample data: (1) **User Information** (`public.profiles`) for identity, roles, and ownership; (2) **URL and Domain Assessment Records** (`public.assessments`) for each scan's URL, score, risk level, and owner; (3) **Detection Signal Records** (embedded `signals` JSON) explaining *why* a URL was flagged via weighted severity rules; (4) **Threat Intelligence Records** (embedded `virustotal` JSON plus local heuristic lists) supplying external and local risk evidence; and (5) **Audit Log Records** (`public.audit_logs`) tracing scans, exports, and role changes. Users own assessments; assessments contain signals, DNS/HTTP results, and threat intelligence; and assessments are referenced by audit logs. DNS/HTTP results and passed checks live inside each assessment, while dashboard analytics and PDF reports are derived from these five groups; security event logs and PSGC address reference data are separate supporting data.

This document narrows the DeceptiScan data requirements to the **five most important data groups** for the core domain and URL risk detection workflow. All values are fictional sample data.

## Why These Five

| # | Required Data | Why It Is Essential |
|---|---|---|
| 1 | User Information | Identifies who uses the system, their role, and who owns each assessment. Required for authentication, RBAC, and audit attribution. |
| 2 | URL and Domain Assessment Records | The primary output of the system: the URL, score, risk level, and ownership of every scan. |
| 3 | Detection Signal Records | Explains *why* a URL was flagged. This is the core explainability feature of the detector. |
| 4 | Threat Intelligence Records | Provides external (VirusTotal) and local heuristic intelligence used to compute risk. |
| 5 | Audit Log Records | Provides traceability for scans, PDF exports, role changes, and other security-relevant actions. |

> DNS results, HTTP probe results, and passed checks are stored **inside** each assessment record. Dashboard analytics and PDF reports are **derived** from these five data groups.

---

## Data Flow

```
User Information
      │ owns
      ▼
URL/Domain Assessment Records ── contains ──► Detection Signal Records
      │                              │
      │                              ├── DNS results
      │                              ├── HTTP probe results
      │                              └── Threat Intelligence Records
      │
      └── referenced by ──► Audit Log Records
```

---

## 1. User Information

Stored in `public.profiles`.

| id | role | name | contact | location | is_archived | created_at |
|---|---|---|---|---|---|---|
| `7c9e6679-7425-40de-944b-e07fc1f90ae7` | admin | Maria Santos Dela Cruz | `09171234567` | Quezon City, Metro Manila | false | `2026-11-01T08:15:00Z` |
| `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | analyst | Alex Reyes Mendoza | `alex.mendoza@example.com` | Makati City, Metro Manila | false | `2026-11-02T09:40:00Z` |
| `9a8b7c6d-5e4f-4321-8abc-def012345678` | analyst | Jamie Cruz Villanueva | `09181234567` | Malolos City, Bulacan | false | `2026-11-03T10:05:00Z` |

**JSON example:**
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

Stored in `public.assessments`. Each row is one completed scan.

| id | user_id | url | registered_domain | score | level | risk_count | created_at |
|---|---|---|---|---|---|---|---|
| `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | `paypa1-secure-login.com/verify/account` | `paypa1-secure-login.com` | 72 | high | 4 | `2026-11-14T09:12:31Z` |
| `b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e` | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | `github.com/login` | `github.com` | 0 | low | 0 | `2026-11-14T09:20:08Z` |
| `c3d4e5f6-a7b8-4c9d-8e1f-2a3b4c5d6e7f` | `9a8b7c6d-5e4f-4321-8abc-def012345678` | `http://microsoft-login-secure.top/account/update` | `microsoft-login-secure.top` | 90 | high | 5 | `2026-11-14T09:31:44Z` |

**JSON example:**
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
  "checks": [],
  "created_at": "2026-11-14T09:12:31Z"
}
```

---

## 3. Detection Signal Records

Stored in the `signals` JSON column of each assessment. Signals explain the risk score.

| severity | title | detail | weight |
|---|---|---|---|
| high | Lookalike brand token | `"paypa1"` resembles PayPal. | 36 |
| medium | Credential keyword cluster | login, verify, account | 18 |
| medium | Password field on landing page | The page contains a credential input form. | 18 |
| low | Hyphenated host | Compound hostnames are frequently used to imitate brands. | 9 |

**JSON example:**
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

**Scoring rules:**
```text
high = 36 points
medium = 18 points
low = 9 points

score >= 55  → high risk
score >= 25  → medium risk
otherwise    → low risk
```

**Passed checks example (low-risk assessment):**
```json
[
  {"title": "Encrypted transport", "detail": "Connection uses HTTPS."},
  {"title": "No brand impersonation pattern", "detail": "Host does not imitate a tracked brand."},
  {"title": "No credential keywords", "detail": "No login or account terms detected."},
  {"title": "Domain resolves", "detail": "DNS address records were found."},
  {"title": "Clean on VirusTotal", "detail": "No vendors flagged this target."}
]
```

---

## 4. Threat Intelligence Records

Stored in the `virustotal` JSON column of each assessment. The scanner also uses built-in heuristic lists.

**VirusTotal result (flagged target):**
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

**VirusTotal result (clean target):**
```json
{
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
}
```

**Local intelligence reference lists (sample):**
```json
{
  "suspicious_tlds": ["zip", "mov", "xyz", "top", "click", "link", "tk", "ml", "ga", "cf", "gq", "work", "rest", "cyou", "monster", "sbs"],
  "credential_keywords": ["login", "signin", "verify", "secure", "account", "update", "confirm", "password", "billing", "payment", "wallet", "unlock", "recover", "auth", "token"],
  "tracked_brands": {
    "paypal": ["paypal.com", "paypal.me"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "office365.com", "outlook.com"],
    "google": ["google.com", "gmail.com", "youtube.com"],
    "github": ["github.com"]
  },
  "url_shorteners": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy"]
}
```

---

## 5. Audit Log Records

Stored in `public.audit_logs`. Tracks scans, exports, role changes, and other security-relevant actions.

| id | actor | action | category | description | target | created_at |
|---|---|---|---|---|---|---|
| `d1e2f3a4-b5c6-4d7e-8f9a-0b1c2d3e4f5a` | Alex Mendoza | scan | assessment | ran an assessment on paypa1-secure-login.com. | `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | `2026-11-14T09:12:32Z` |
| `e2f3a4b5-c6d7-4e8f-9a0b-1c2d3e4f5a6b` | Alex Mendoza | export | export | exported the assessment report for paypa1-secure-login.com. | `a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d` | `2026-11-14T09:15:10Z` |
| `f3a4b5c6-d7e8-4f9a-8b1c-2d3e4f5a6b7c` | Maria Dela Cruz | role_change | role | changed Alex Mendoza's role from analyst to admin. | `2f1c4b8a-6d3e-4a5f-9c7b-1e2d3f4a5b6c` | `2026-11-14T09:40:25Z` |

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

## Data Not Included Here

These are still part of the system but are either **embedded** in the five groups above or **derived** from them:

| Data | Where It Lives |
|---|---|
| DNS results | `assessments.dns` (embedded JSON) |
| HTTP probe and redirects | `assessments.http` (embedded JSON) |
| Passed checks | `assessments.checks` (embedded JSON) |
| Security event logs | Separate `security_logs` table, used for alerts/lockouts |
| Dashboard analytics | Derived from assessment records |
| PDF reports | Generated from assessment and analytics data |
| Address reference data (PSGC) | Reference service used by user profiles |
