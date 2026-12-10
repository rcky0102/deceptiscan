# DeceptiScan — Reviewer (IT23 Final Requirement)

**Project:** DeceptiScan: A Domain and URL Risk Detection and Analysis System Using Heuristic-Based Evaluation  
**Subject:** System Administration and Maintenance — IT23/L (5978)  
**Case Study basis:** NBI Arrests Subject for Phishing (2017) — fake banking emails/website targeting customers of a local bank in the Philippines.

---

## 1. Project Overview
DeceptiScan is a web-based Domain and URL Risk Detection and Analysis System for banking IT security personnel and cybersecurity analysts. It examines URL structures, detects lookalike domains, identifies phishing indicators, analyzes suspicious redirects and DNS records, and checks URL reputation through the optional VirusTotal API. It assigns heuristic risk classifications with explanations and allows authorized analysts to review results and record decisions.

## 2. Purpose
- Help banking institutions identify potentially malicious URLs and common phishing techniques that may compromise sensitive customer information.
- Support cybersecurity analysts in evaluating suspicious links, understanding risks, and maintaining assessment records for investigation/monitoring.

## 3. Scope
**Covers:** URL structure/pattern analysis, lookalike domain detection, phishing indicator detection, suspicious redirect analysis, DNS analysis, optional VirusTotal reputation checking, heuristic-based risk scoring/classification, explanations of detected indicators, analyst review and decision tracking.

**Does NOT cover:** Directly preventing cyberattacks, blocking malicious websites, or guaranteeing a URL is safe. It supports security assessment/analysis.

## 4. Case Study (Real-world basis)
- **Incident:** NBI Arrests Subject for Phishing (2017).
- **What happened:** In March 2017, NBI reported arrest of a suspect in a phishing operation targeting customers of a local bank in the Philippines. Fraudulent emails impersonated the bank and directed recipients to a fake banking website to collect sensitive information.
- **Attack type:** Phishing and fake banking website impersonation.
- **Entry point:** Fraudulent emails containing links to fake banking website.
- **Vulnerabilities:** Customers deceived by bank-impersonating emails and lookalike websites.
- **Impact:** Exposure of banking credentials, personal info, and credit card details; used for fraudulent purchases/sold to third parties.
- **Timeline:** Before Mar 3, 2017 operation; Mar 3, 2017 arrest (Cauayan City, Isabela); Mar 8, 2017 NBI report.
- **Response:** NBI Cybercrime Division investigated; suspect arrested; devices seized for forensic exam; charges recommended.
- **Lessons learned:** Attackers exploit trust via fake banking websites/deceptive links; users must verify URLs; institutions need URL monitoring/lookalike detection/awareness.
- **Project connection:** DeceptiScan maps directly to this case via lookalike domain detection, URL/pattern analysis, phishing indicator detection, redirect/DNS analysis, optional VirusTotal reputation, risk scoring, and analyst review/decision tracking.

## 5. Objectives
- Document and analyze selected real-world cyberattack (NBI phishing case).
- Identify attack methods, vulnerabilities, and impact.
- Present incident response and mitigation actions.
- Derive lessons learned and security recommendations.
- Design and implement appropriate security mechanisms based on identified threats/vulnerabilities.
- Demonstrate functionality, reliability, and security of the developed system.

## 6. Technologies and Frameworks
| Category | Technology |
|---|---|
| Programming | Python, JavaScript |
| URL/Cyber libraries | `urllib.parse` (URL parsing), `re` (pattern detection), `tldextract` (domain/subdomain analysis), `dnspython` (DNS checks), `requests` (HTTP/redirect analysis) |
| Backend | Flask |
| Frontend | HTML5, JavaScript, Tailwind CSS |
| Database | PostgreSQL (via Supabase/PostgREST) |
| Threat intelligence | VirusTotal API (optional URL/domain reputation) |

## 7. Diamond Model of Intrusion Analysis (Case Study: 2017 NBI Phishing)
| Component | Summary |
|---|---|
| **Adversary** | Phishing suspect arrested by NBI (2017); motivated by stealing banking credentials/personal/card data for fraud. |
| **Capability** | Fraudulent bank-impersonation emails + fake banking website closely resembling official bank site; credential/data harvesting; no malware required (social engineering). |
| **Infrastructure** | Fake banking website/domain and hosting page, email delivery channel, devices used for operation (seized). |
| **Victim** | Customers of unnamed local bank in PH and the impersonated bank; assets: credentials, personal/credit card data, trust. |

**Relationship/Impact:** Adversary used phishing capability on fake-website/email infrastructure to lure victims; victims trusted impersonation and submitted sensitive data, causing fraud/data exposure.  
**Project connection:** DeceptiScan detects this chain early via lookalike detection, URL/phishing indicators, redirect/DNS/HTTP checks, VirusTotal, and explainable risk scoring. (See `documents/diamond-model.md` / `documents/diamond-model.mmd`.)

## 8. Detection Techniques (8)
1. **URL Structure and Pattern Analysis** — suspicious length, symbols, encoded chars, misleading subdomains.
2. **Lookalike Domain Detection** — domains imitating legitimate banking sites (spelling/character variations).
3. **Phishing Indicator Detection** — suspicious keywords, login-related paths, common phishing patterns.
4. **Suspicious Redirect Analysis** — redirect chains/unexpected destination changes (controlled checks).
5. **Domain and DNS Analysis** — DNS records (A/AAAA/CNAME/NS/MX/TXT) and suspicious domain configs; unresolved domain signal.
6. **Malicious URL Reputation Checking** — VirusTotal API for URL/domain reputation (optional by API key).
7. **Heuristic-Based Risk Scoring** — sums signal points, caps at 100, classifies Low/Medium/High with explanations.
8. **Analyst Review and Decision Tracking** — records analyst decisions, assessment results, and review timestamps.

## 9. Scoring & Classification (Heuristic)
- **Signal severities:** high = 36, medium = 18, low = 9.
- **Formula:** `score = min(100, sum(signal points))`.
- **Risk levels:** 0-24 Low, 25-54 Medium, 55-100 High.
- **Notes:** Only triggered signals add points; clean checks do not subtract. `risk_count` = number of signals.
- **Main sources:** `app/services/scan_service.py` (scan, signals, scoring), `documents/scoring-and-classification.md`, `documents/scan-flow-up-to-scoring.md`.

## 10. Required Data (5 groups)
1. **User Information** — account/profile identity, role, auth metadata.
2. **URL and Domain Assessment Records** — submitted/raw/normalized URL, domain, score, risk level, scan result details.
3. **Detection Signal Records** — triggered indicators, severity, message/details.
4. **Threat Intelligence Records** — VirusTotal/reputation lookup results (when available).
5. **Audit Log Records** — security/admin/assessment actions, actor, timestamps, context.

## 11. Target Users
- IT Security Officers
- Cybersecurity Analysts
- System Administrators
- Banking Institution IT Departments
- Fraud Prevention Personnel
- Information Security Managers
- Authorized URL Risk Reviewers

## 12. User Roles (RBAC)
| Role | Permissions |
|---|---|
| **Administrator** | Manage user accounts/access permissions; configure system settings; view all URL assessments, alerts, logs, and reports. |
| **Security Analyst** | Analyze submitted URLs and review risk indicators; investigate suspicious URLs/results; record analyst decisions and export reports. |
| **Viewer/User** | Submit URLs for risk assessment; view assessment results and risk explanations; access permitted URL assessment history. |

## 13. Standalone App
- **Type:** Progressive Web App (PWA) — installable standalone web app (no separate native app).
- **Evidence:** `app/routes/pwa.py`, `app/static/js/pwa.js`, `app/templates/pwa/manifest.webmanifest` (`display: standalone`), `app/templates/pwa/sw.js`, offline page.
- **Screenshots/details:** see `documents/standalone-app-pwa.md`.

## 14. Security Functions
| Function | How DeceptiScan implements it |
|---|---|
| **Input Validation** | Accepts only well-formed `http/https` URLs; checks length, whitespace, scheme, hostname, port, reachability; blocks private/loopback/link-local/reserved targets (SSRF protection); re-checks every redirect target; bounded timeouts/redirect limit/response-body size. |
| **Input Sanitization** | Trims/normalizes URLs (default `https://`, lowercase scheme/host, removes fragments); normalized value used for DNS/HTTP/VirusTotal; raw input kept as display label; search text stripped of PostgREST control chars and capped (100 chars); output rendered safely (`textContent`) and XML-escaped in PDF. |
| **SQL Injection Prevention** | No raw SQL in scan pipeline; Supabase PostgREST parameterized payloads/filters (`.eq()`, sanitized `.or_()`); DB Row Level Security (RLS) restricts row access. |
| **HTTPS Encryption** | Production enforces HTTPS for scan page, `/scan/analyze`, history, PDF exports; HTTP redirected to HTTPS; HSTS enabled; proxy headers trusted only when `TRUST_PROXY=1`; plain-HTTP submitted links flagged as risk signal. |
| **Error Handling** | Invalid URLs -> specific 400 (`ScanError`); unexpected scan errors logged server-side -> generic 500; save failures don't discard scan result; PDF returns 404/503 appropriately; global handler returns HTML/JSON without leaking exception details. |

## 15. Network Topology
- **Type:** Hybrid star (hub-and-spoke) multi-tier client-server architecture.
- **Flow:** Browser -> Reverse Proxy/TLS (443) -> Flask app (hub) -> Supabase/VirusTotal/DNS/PSGC (outbound). Scanned websites are untrusted outbound targets only.
- **Why:** single public entry point, centralized control/RBAC/logging, outbound-only integrations, isolated data tier, SSRF-safe target separation, scalable stateless app tier.
- **Reference:** `documents/network-topology.md`.

## 16. System Flow (High-level)
1. User submits URL (Viewer/Analyst/Admin UI).
2. Browser JS sends POST JSON to `/scan/analyze` with CSRF token.
3. Guards run: session/CSRF/rate limit.
4. Route validates request and calls `scan_url()`.
5. Scan engine normalizes/validates URL + SSRF checks.
6. Extract domain (`tldextract`).
7. Run local heuristics (URL structure, lookalike, phishing indicators).
8. DNS lookup (`dnspython`).
9. HTTP probe/redirect analysis (`requests`, safe bounded fetch).
10. VirusTotal reputation lookup (optional).
11. Aggregate signals -> heuristic score/risk level + explanations.
12. Save assessment/audit data (if configured) and display result; analyst can review/export.

## 17. Key Files (evidence)
- `app/services/scan_service.py` — scan pipeline, heuristics, DNS/HTTP/VT, scoring.
- `app/routes/dashboard.py` — scan API/dashboard routes.
- `app/routes/auth.py`, `app/routes/profile.py` — auth/profile flows.
- `app/security.py`, `app/rate_limit.py`, `app/errors.py` — CSRF/headers/rate limit/error handling.
- `app/services/scan_store.py` — assessment persistence.
- `app/routes/pwa.py`, `app/static/js/pwa.js` — PWA standalone support.
- `documents/` — supporting requirement docs (diamond model, topology, scoring, scan flow).

## 18. Quick Defense Summary
DeceptiScan is a defensive, assessment-focused web system for banking-phishing URL risk. Using the 2017 NBI fake-banking phishing case as basis, it applies heuristic URL/domain/DNS/redirect/reputation analysis to produce explainable Low/Medium/High risk results, while enforcing secure coding controls (validation, sanitization, SSRF protection, CSRF/rate limiting, RBAC, HTTPS, safe error handling) and supporting analyst decision tracking.
