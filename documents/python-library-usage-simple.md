# Python Libraries — Simple Explanation

All five are present in DeceptiScan.

| Library | What it does in simple terms | Files where it is used |
|---|---|---|
| `urllib.parse` | Reads web addresses and puts them back together correctly. It helps keep links on HTTPS and cleans up links before they are scanned. | `app/security.py`, `app/services/scan_service.py` |
| `re` | Looks for certain words or formats in text. It helps spot suspicious links, check emails, phone numbers and codes, and clean up text. | `app/services/scan_service.py`, `app/services/profile_service.py`, `app/routes/auth.py`, `app/services/psgc.py`, `app/services/text.py`, `app/services/assessment_store.py`, `app/services/audit_store.py`, `app/services/security_store.py` |
| `tldextract` | Breaks a website name into parts, such as the main site name and the part before it. This helps the app see if a link is pretending to be a known site. | `app/services/scan_service.py` |
| `dnspython` | Asks the internet if a website name exists and where it points. It is also used on the admin health page to check if DNS is working. | `app/services/scan_service.py`, `app/services/system_health.py` |
| `requests` | Opens the web page being scanned, reads basic page details, and follows links safely. It also sends requests to VirusTotal. | `app/services/scan_service.py` |

Note: `urllib.parse` and `re` come with Python. `tldextract`, `dnspython`, and `requests` are listed in `requirements.txt`.
