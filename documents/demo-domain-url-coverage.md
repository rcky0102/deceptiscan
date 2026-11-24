# Demo Domains and URLs — Full Detection Coverage

Paste these one at a time into the scan box. They are safe demo examples; most are made-up names and do not point to real companies.

If the demo machine has no internet, the live web checks may show **Website did not respond**. VirusTotal results also need `VIRUSTOTAL_API_KEY` to be set.

---

## 1. Clean sample — positive checks

| Sample | What it should show |
|---|---|
| `https://example.com/` | **Encrypted transport**, **Registered domain**, **No brand impersonation pattern**, **No credential keywords**, **Conventional TLD**, **Domain resolves**, **Clean on VirusTotal** (if the API key is set) |

Extra sample for DNS record evidence: `https://www.google.com/` — use this if you want to show A, AAAA, CNAME, NS, MX, and TXT data in the result.

---

## 2. One sample for every warning the scanner can show

| # | Sample to paste | Warning it should show | Simple reason |
|---:|---|---|---|
| 1 | `https://8.8.8.8/` | **Raw IP address host** | The address is an IP number, not a name. |
| 2 | `https://xn--demo.com/` | **Punycode / IDN host** | The host starts with `xn--`. |
| 3 | `https://pаypal.example.com/` | **Non-Latin characters in host** | The second letter is a Cyrillic look-alike `a`. |
| 4 | `https://admin:password@example.com/login` | **Embedded credentials in URL** | There is `admin:password@` before the real host. |
| 5 | `https://secure-paypa1-login.example.com/` | **Lookalike brand token** | `paypa1` cleans up to `paypal`, but this is not PayPal. |
| 6 | `https://example.com/paypal-verify` | **Brand name in URL path** | The path contains a brand name. |
| 7 | `https://example.com/login/verify/account/password` | **Credential keyword cluster** | Many login-related words appear. |
| 8 | `https://example.com/login` | **Credential keyword in URL** | One login word appears. |
| 9 | `https://secure-login.example.com/` | **Hyphenated host** | The host name contains a dash. |
| 10 | `https://demo.xyz/` | **Risk-prone top-level domain** | It ends with `.xyz`. |
| 11 | `https://bit.ly/abc123` | **URL shortener hides destination** | `bit.ly` is a known shortener. |
| 12 | `https://example.com:8443/` | **Non-standard network port** | Port `8443` is unusual for a web page. |
| 13 | `https://a.b.c.example.com/` | **Deep subdomain nesting** | There are 3 parts before the main site name. |
| 14 | `https://a.b.example.com/` | **Multiple subdomains** | There are 2 parts before the main site name. |
| 15 | `https://login-1234.example.com/` | **Digit-heavy hostname** | The host has 4 digits. |
| 16 | `https://example.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` | **Unusually long URL** | 160 characters, over the 120 limit. |
| 17 | `https://example.com/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` | **Long URL** | 110 characters, over the 78 limit. |
| 18 | `https://example.com/%41%42%43` | **Heavy character encoding** | It has 3 `%XX` groups. |
| 19 | `https://example.com/?redirect=https://other.example.net` | **Open-redirect parameter** | The query has `redirect=`. |
| 20 | `https://example.com/setup.exe` | **Downloadable file in URL** | The path ends with `.exe`. |
| 21 | `http://example.com/` | **No encrypted transport** | It uses `http://` instead of `https://`. |
| 22 | `https://zzq-dns-demo-7391.com/` | **Domain does not resolve** | This made-up domain has no DNS record. |
| 23 | `https://no-web-demo-4821.com/` | **Website did not respond** | This made-up domain has no web server. |
| 24 | `https://httpbin.org/base64/PGlucHV0IHR5cGU9InBhc3N3b3JkIj4=` | **Password field on landing page** | The page returns a password input box. |
| 25 | `https://httpbin.org/redirect-to?url=https://example.com/` | **Redirects to a different domain** | The redirect ends on another domain. |
| 26 | `https://httpbin.org/redirect-to?url=http://example.com/` | **Insecure redirect hop** | The redirect target uses `http://`. |
| 27 | `https://httpbin.org/status/500` | **Server error response** | The test page returns HTTP 500. |
| 28 | `https://testsafebrowsing.appspot.com/s/phishing.html` | **Flagged by VirusTotal** | This Google test URL is often flagged by vendors. |
| 29 | `https://testsafebrowsing.appspot.com/s/phishing.html` | **Marked suspicious by VirusTotal** | Same test URL; if vendors mark it only suspicious, this is the result. |

> For samples 22–23, you may also see the other one at the same time. That is normal for made-up domains.
> For samples 24–27, internet access is needed. If offline, use any public test page that returns a password box, a redirect, or HTTP 500.

---

## 3. Brand lookalike examples

All of these should show **Lookalike brand token**. They all use `example.com` as the safe base.

| Brand | Safe sample |
|---|---|
| PayPal | `https://paypa1.example.com/` |
| Microsoft | `https://micros0ft.example.com/` |
| Google | `https://g00gle.example.com/` |
| Apple | `https://app1e.example.com/` |
| Amazon | `https://amaz0n.example.com/` |
| Netflix | `https://netf1ix.example.com/` |
| Facebook | `https://faceb00k.example.com/` |
| Instagram | `https://my-instagram-help.example.com/` |
| WhatsApp | `https://whats4pp.example.com/` |
| LinkedIn | `https://my-linkedin-help.example.com/` |
| Dropbox | `https://dr0pbox.example.com/` |
| Chase | `https://ch4se.example.com/` |
| Wells Fargo | `https://we11sfargo.example.com/` |
| Bank of America | `https://bank0famerica.example.com/` |
| Coinbase | `https://c0inbase.example.com/` |
| Binance | `https://bin4nce.example.com/` |
| MetaMask | `https://metam4sk.example.com/` |
| Outlook | `https://out1ook.example.com/` |
| Office 365 | `https://office365.example.com/` — try it, but the number in the name may be cleaned so this one might not show |
| iCloud | `https://icl0ud.example.com/` |
| Steam | `https://ste4m.example.com/` |
| Discord | `https://disc0rd.example.com/` |
| GitHub | `https://my-github-help.example.com/` |
| DHL | `https://dh1.example.com/` |
| FedEx | `https://fed3x.example.com/` |
| UPS | `https://my-ups-help.example.com/` |
| USPS | `https://usps.example.com/` |
| IRS | `https://my-irs-help.example.com/` |

---

## 4. Input error examples

These should be rejected before the scan starts.

| Input | Expected message |
|---|---|
| *(leave the box empty)* | `Enter a domain or URL to scan.` |
| `https://example.com/` followed by 2,100 `x` characters | `That URL is too long to scan (limit 2048 characters).` |
| `https://example.com/hello world` | `URLs cannot contain spaces.` |
| `javascript:alert(1)` | `Only http and https URLs can be scanned.` |
| `ftp://example.com/` | `Only http and https URLs can be scanned.` |
| `https://` | `Enter a valid domain or URL.` |
| `http://localhost` | `Local addresses cannot be scanned.` |
| `http://example` | `Enter a full domain or URL, e.g. example.com/login.` |
| `https://..example.com/` | `Enter a valid domain or URL.` |
| `http://127.0.0.1/` | `For security reasons, only public internet addresses can be scanned.` |
| `https://example.com:abc/` | `Enter a valid port number.` |
| `https://httpbin.org/redirect-to?url=http://127.0.0.1/` | `Redirected to a private or reserved address.` |

---

## Coverage checklist

- [x] Raw IP address host — sample 1
- [x] Punycode / IDN host — sample 2
- [x] Non-Latin characters in host — sample 3
- [x] Embedded credentials in URL — sample 4
- [x] Lookalike brand token — sample 5 and section 3
- [x] Brand name in URL path — sample 6
- [x] Credential keyword cluster — sample 7
- [x] Credential keyword in URL — sample 8
- [x] Hyphenated host — sample 9
- [x] Risk-prone top-level domain — sample 10
- [x] URL shortener hides destination — sample 11
- [x] Non-standard network port — sample 12
- [x] Deep subdomain nesting — sample 13
- [x] Multiple subdomains — sample 14
- [x] Digit-heavy hostname — sample 15
- [x] Unusually long URL — sample 16
- [x] Long URL — sample 17
- [x] Heavy character encoding — sample 18
- [x] Open-redirect parameter — sample 19
- [x] Downloadable file in URL — sample 20
- [x] No encrypted transport — sample 21
- [x] Domain does not resolve — sample 22
- [x] Website did not respond — sample 23
- [x] Password field on landing page — sample 24
- [x] Redirects to a different domain — sample 25
- [x] Insecure redirect hop — sample 26
- [x] Server error response — sample 27
- [x] Flagged by VirusTotal — sample 28
- [x] Marked suspicious by VirusTotal — sample 29
- [x] All 7 positive checks — clean sample in section 1
- [x] Input validation errors — section 4
