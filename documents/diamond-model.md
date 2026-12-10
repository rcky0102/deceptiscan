# Diamond Model of Intrusion Analysis (DeceptiScan)

## Selected real-world attack scenario (Case Study basis)
**NBI Arrests Subject for Phishing (2017)** — In March 2017, the National Bureau of Investigation (NBI) reported the arrest of an individual involved in a phishing operation targeting customers of a local bank in the Philippines. The suspect distributed fraudulent emails impersonating the bank and directed recipients to a fake banking website to collect sensitive information (Source: NBI press release, 2017; https://nbi.gov.ph/press_releases/2017/03082017/1632/).

## Diamond Model Diagram

```mermaid
flowchart LR
    A["Adversary<br/>Arrested phishing suspect<br/>2017, Cauayan City, Isabela"]:::node
    C["Capability<br/>Fraudulent bank-impersonation emails<br/>Fake banking website<br/>Credential/data harvesting"]:::node
    I["Infrastructure<br/>Fake banking website/domain<br/>Email delivery channel<br/>Devices/accounts used for phishing"]:::node
    V["Victim<br/>Unnamed local bank (PH)<br/>and its customers<br/>Banking credentials and personal data"]:::node

    A -->|uses| C
    C -->|deployed on| I
    A -->|targets| V
    I -->|delivers lure to| V
    C -->|exploits trust of| V

    classDef node fill:#0b2347,stroke:#2fc6f6,color:#eaf6ff,stroke-width:1px;
```

## 1. Adversary
- **Who:** An individual arrested by NBI (with the NBI Cybercrime Division and other law enforcement personnel) for conducting a phishing operation (Cauayan City, Isabela; arrest reported March 8, 2017, operation/arrest on March 3, 2017).
- **Intent:** Steal sensitive banking-related information for fraud (credentials/personal/credit card details reportedly used for fraudulent purchases and sold to third parties).
- **Opportunity:** Exploited customer trust by impersonating a legitimate local bank through deceptive emails and a convincing fake website.

## 2. Capability
- **Attack methods/techniques:**
  - **Phishing emails** impersonating a legitimate local bank (social engineering lure).
  - **Fake banking website impersonation** — a fraudulent site closely resembling the bank's official website to collect entered information.
  - **Credential/data harvesting** — captured banking credentials, personal information, and credit card details.
- **Malware/exploits:** No malware reported in the case; the primary capability was social engineering + fraudulent website impersonation.
- **Vulnerabilities exploited:** Customers were deceived by emails impersonating a legitimate bank and by websites that closely resembled the bank's official website; lack of URL/website verification before entering sensitive information.

## 3. Infrastructure
- **Attacker-controlled/used:** Fake banking website (spoofed/lookalike domain and hosted phishing page) used as the credential-collection endpoint; email distribution channel used to deliver fraudulent messages containing links.
- **Supporting assets:** Electronic devices used in the operation (seized by authorities for forensic examination).
- **Observable indicators (relevant to DeceptiScan):** Deceptive link in email, lookalike/fake banking domain, phishing login/data-collection page, and impersonation of a legitimate bank brand.

## 4. Victim
- **Primary victims:** Customers of an unnamed local bank in the Philippines who received the fraudulent emails and were directed to the fake banking website.
- **Affected organization:** The unnamed local bank in the Philippines (brand impersonated) and its customers.
- **Affected assets:** Banking credentials, personal information, and credit card details; customer accounts/finances; trust in the bank's online services.
- **Impact:** Exposure of sensitive information reportedly used for fraudulent purchases and sold to third parties; potential financial loss and reputational harm.

## Incident Analysis (relationship of the 4 components)
The **adversary** (phishing suspect) used the **capability** of fraudulent bank-impersonation emails and a fake banking website to harvest sensitive data. This capability was delivered through **infrastructure** (email channel and a fake/lookalike banking website/domain) to reach the **victims** (local bank customers and the impersonated bank). Because the emails and website closely resembled the legitimate bank, victims trusted the lure and submitted credentials/personal data, enabling fraud. The case shows how breaking the chain—detecting the deceptive URL/domain, warning users, or blocking access—can prevent credential exposure.

## Project Connection (how DeceptiScan detects/prevents/mitigates)
DeceptiScan addresses the threats demonstrated in this NBI case by assessing suspicious banking-related links before users trust them:
- **Lookalike Domain Detection:** identifies domains resembling legitimate banking websites (brand impersonation/typosquatting).
- **URL Structure & Pattern Analysis:** examines suspicious URL length, symbols, encoding, and misleading subdomains.
- **Phishing Indicator Detection:** flags login/credential-related keywords and common phishing path patterns.
- **Suspicious Redirect Analysis:** detects unexpected/cross-domain or insecure redirect chains.
- **Domain & DNS Analysis:** checks DNS records and domain resolution for suspicious configurations.
- **VirusTotal Reputation Checking (optional):** checks URL/domain reputation against threat intelligence.
- **Heuristic-Based Risk Scoring & Explanation:** classifies risk (Low/Medium/High) with clear detected indicators.
- **Analyst Review & Decision Tracking:** stores assessment records for investigation/monitoring; supports RBAC, audit logging, and PDF reporting.

**Result:** DeceptiScan supports prevention and early detection by helping security personnel and users identify fake banking/phishing URLs (like the one used in the 2017 NBI case) before sensitive information is submitted.
