"""URL scanning and risk analysis.

Combines several independent checks into one explainable result:

* ``urllib.parse`` — split and normalize the submitted URL.
* ``re`` — detect suspicious keywords, brands, and structural patterns.
* ``tldextract`` — split subdomain, registered domain, and public suffix.
* ``dnspython`` — resolve DNS records and confirm the domain exists.
* ``requests`` — fetch the page, inspect headers, and follow redirects.
* VirusTotal — cross-check the URL/domain against threat intelligence.

The scanner only makes outbound requests to public internet addresses; private,
loopback, link-local, and reserved targets are refused to avoid SSRF.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import socket
import time
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import dns.exception
import dns.resolver
import requests
import tldextract

__all__ = ["ScanError", "health_check", "scan_url"]


class ScanError(ValueError):
    """A user-facing scan error (invalid or disallowed input)."""


_WEIGHTS = {"high": 36, "medium": 18, "low": 9}
_HIGH_THRESHOLD = 55
_MEDIUM_THRESHOLD = 25

_USER_AGENT = "DeceptiScan/1.0 (+https://deceptiscan.app)"
_MAX_BODY_BYTES = 200_000
_MAX_REDIRECTS = 6
_HTTP_TIMEOUT = (4, 6)
_VT_TIMEOUT = 8

_IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

_SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "tk", "ml", "ga", "cf",
    "gq", "work", "rest", "country", "stream", "download", "review", "win",
    "racing", "loan", "men", "buzz", "cam", "surf", "icu", "cyou", "monster", "sbs",
}

_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at",
}

_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "account", "update", "confirm", "password", "passwd",
    "billing", "invoice", "payment", "wallet", "unlock", "recover",
    "support", "auth", "session", "token",
)

_BRAND_DOMAINS = {
    "paypal": ["paypal.com", "paypal.me"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "office365.com", "outlook.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "googleusercontent.com", "withgoogle.com", "youtube.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "aws.amazon.com", "amazon.de", "amazon.in"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "linkedin": ["linkedin.com"],
    "dropbox": ["dropbox.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "metamask": ["metamask.io"],
    "outlook": ["outlook.com", "live.com"],
    "office365": ["office.com", "office365.com", "microsoft.com"],
    "icloud": ["icloud.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "discord": ["discord.com", "discord.gg"],
    "github": ["github.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "irs": ["irs.gov"],
}

_BRAND_LABELS = {
    "paypal": "PayPal", "microsoft": "Microsoft", "google": "Google", "apple": "Apple",
    "amazon": "Amazon", "netflix": "Netflix", "facebook": "Facebook", "instagram": "Instagram",
    "whatsapp": "WhatsApp", "linkedin": "LinkedIn", "dropbox": "Dropbox", "chase": "Chase",
    "wellsfargo": "Wells Fargo", "bankofamerica": "Bank of America", "coinbase": "Coinbase",
    "binance": "Binance", "metamask": "MetaMask", "outlook": "Outlook", "office365": "Office 365",
    "icloud": "iCloud", "steam": "Steam", "discord": "Discord", "github": "GitHub",
    "dhl": "DHL", "fedex": "FedEx", "ups": "UPS", "usps": "USPS", "irs": "IRS",
}

_LEET_MAP = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "9": "g", "@": "a", "$": "s",
}

_REDIRECT_KEYS = (
    "url", "redirect", "redirect_uri", "next", "target", "dest",
    "destination", "continue", "return", "returnurl",
)

_DOWNLOAD_EXT = re.compile(r"\.(exe|scr|bat|cmd|msi|apk|jar|vbs|ps1|zip|rar|7z)$", re.I)
_PUNYCODE = re.compile(r"(^|\.)xn--", re.I)
_NON_ASCII = re.compile(r"[^\u0000-\u007F]")
_ENCODED_SEQUENCE = re.compile(r"%[0-9a-f]{2}", re.I)
_PASSWORD_FIELD = re.compile(
    r"""<input[^>]+type\s*=\s*["']?password""", re.I
)

_extractor = tldextract.TLDExtract(suffix_list_urls=())


def _deleet(value: str) -> str:
    return re.sub(r"[01345789@$]", lambda m: _LEET_MAP.get(m.group(0), m.group(0)), value)


def _title_case(value: str) -> str:
    return value[:1].upper() + value[1:]


def _brand_label(brand: str) -> str:
    return _BRAND_LABELS.get(brand, _title_case(brand))


def _parse_ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def _is_public_ip(value: str) -> bool:
    ip = _parse_ip(value)
    if ip is None:
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _host_is_public(host: str) -> bool:
    """Return True when the host resolves only to public addresses."""
    host = (host or "").strip("[]").lower()

    if not host or host == "localhost" or host.endswith(
        (".localhost", ".local", ".internal", ".home", ".lan")
    ):
        return False

    ip = _parse_ip(host)
    if ip is not None:
        return _is_public_ip(host)

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        # Unresolvable hosts are allowed through so the DNS check can report
        # the failure instead of blocking the scan outright.
        return True

    if not infos:
        return True

    for info in infos:
        address = info[4][0]
        if not _is_public_ip(address):
            return False

    return True


def _parse_input(raw: str) -> dict[str, Any]:
    value = str(raw or "").strip()
    if not value:
        raise ScanError("Enter a domain or URL to scan.")
    if len(value) > 2048:
        raise ScanError("That URL is too long to scan (limit 2048 characters).")
    if re.search(r"\s", value):
        raise ScanError("URLs cannot contain spaces.")

    candidate = value
    explicit_scheme = False

    if re.match(r"^[a-z][a-z0-9+.-]*://", candidate, re.I):
        explicit_scheme = True
    elif re.match(r"^[a-z][a-z0-9+.-]*:", candidate, re.I):
        raise ScanError("Only http and https URLs can be scanned.")
    else:
        candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise ScanError("Enter a valid domain or URL.") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ScanError("Only http and https URLs can be scanned.")
    if not parts.hostname:
        raise ScanError("Enter a valid domain or URL.")

    host = parts.hostname.lower()

    if not explicit_scheme and host == "localhost":
        raise ScanError("Local addresses cannot be scanned.")
    if "." not in host and _parse_ip(host) is None:
        raise ScanError("Enter a full domain or URL, e.g. example.com/login.")
    if ".." in host or host.startswith(".") or host.endswith("."):
        raise ScanError("Enter a valid domain or URL.")

    if not _host_is_public(host):
        raise ScanError(
            "For security reasons, only public internet addresses can be scanned."
        )

    try:
        port = parts.port
    except ValueError as exc:
        raise ScanError("Enter a valid port number.") from exc

    path = parts.path or "/"
    query = parts.query
    normalized = urlunsplit((scheme, parts.netloc, path, query, ""))

    return {
        "raw": value,
        "normalized": normalized,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "query": query,
        "username": parts.username,
        "password": parts.password,
        "explicit_scheme": explicit_scheme,
    }


def _extract_domain(host: str) -> dict[str, Any]:
    if _parse_ip(host) is not None:
        return {
            "subdomain": "",
            "domain": host,
            "suffix": "",
            "registered_domain": host,
            "is_ip": True,
        }

    extracted = _extractor(host)
    registered = (
        f"{extracted.domain}.{extracted.suffix}"
        if extracted.domain and extracted.suffix
        else host
    )
    return {
        "subdomain": extracted.subdomain,
        "domain": extracted.domain,
        "suffix": extracted.suffix,
        "registered_domain": registered,
        "is_ip": False,
    }


def _is_official_host(host: str, domains: list[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _dns_lookup(host: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "resolved": False,
        "a": [],
        "aaaa": [],
        "cname": [],
        "ns": [],
        "mx": [],
        "txt_count": 0,
        "error": None,
    }

    if _parse_ip(host) is not None:
        result["resolved"] = True
        if ":" in host:
            result["aaaa"] = [host]
        else:
            result["a"] = [host]
        return result

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4
    resolver.timeout = 4

    def query(record_type: str) -> list[str]:
        try:
            answers = resolver.resolve(host, record_type)
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.resolver.LifetimeTimeout,
        ):
            return []
        except Exception:
            return []

        values: list[str] = []
        for answer in answers:
            try:
                if record_type == "MX":
                    values.append(f"{answer.preference} {answer.exchange.to_text().rstrip('.')}")
                elif record_type == "TXT":
                    values.append("".join(part.decode() if isinstance(part, bytes) else str(part) for part in answer.strings))
                else:
                    values.append(answer.to_text().rstrip("."))
            except Exception:
                continue
        return values

    result["a"] = query("A")
    result["aaaa"] = query("AAAA")
    result["cname"] = query("CNAME")
    result["ns"] = query("NS")
    result["mx"] = query("MX")
    result["txt_count"] = len(query("TXT"))
    result["resolved"] = bool(result["a"] or result["aaaa"] or result["cname"])

    if not result["resolved"]:
        result["error"] = "No address records were found for this domain."

    return result


def _read_body(response: requests.Response) -> bytes:
    content_type = response.headers.get("Content-Type", "").lower()
    if "html" not in content_type and "text" not in content_type:
        return b""

    data = bytearray()
    try:
        for chunk in response.iter_content(8192):
            if not chunk:
                continue
            data.extend(chunk)
            if len(data) >= _MAX_BODY_BYTES:
                break
    except requests.RequestException:
        pass

    return bytes(data[:_MAX_BODY_BYTES])


def _http_probe(parsed: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "reachable": False,
        "status": None,
        "final_url": parsed["normalized"],
        "redirects": [],
        "server": None,
        "content_type": None,
        "has_password_field": False,
        "error": None,
    }

    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": _USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
    )

    current = parsed["normalized"]

    try:
        for _ in range(_MAX_REDIRECTS + 1):
            host = (urlsplit(current).hostname or "").lower()
            if not _host_is_public(host):
                result["error"] = "Redirected to a private or reserved address."
                break

            response = session.get(
                current,
                timeout=_HTTP_TIMEOUT,
                allow_redirects=False,
                stream=True,
            )

            try:
                result["status"] = response.status_code
                result["reachable"] = True
                result["server"] = response.headers.get("Server")
                result["content_type"] = response.headers.get("Content-Type")
                result["final_url"] = current

                if response.is_redirect or response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get("Location")
                    if not location:
                        break
                    target = urljoin(current, location)
                    result["redirects"].append(
                        {"status": response.status_code, "from": current, "to": target}
                    )
                    current = target
                    continue

                body = _read_body(response)
                if body and _PASSWORD_FIELD.search(body.decode("utf-8", "ignore")):
                    result["has_password_field"] = True
                break
            finally:
                response.close()
    except requests.RequestException as exc:
        result["error"] = f"{exc.__class__.__name__}: {exc}".strip()
    finally:
        session.close()

    return result


def _vt_stats(attributes: dict[str, Any]) -> dict[str, Any]:
    stats = attributes.get("last_analysis_stats") or {}
    categories = attributes.get("categories") or {}
    return {
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "reputation": attributes.get("reputation"),
        "categories": sorted({str(value) for value in categories.values()})[:6],
    }


def _virustotal(host: str, domain_info: dict[str, Any], normalized: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "configured": False,
        "available": False,
        "error": None,
        "target": None,
        "permalink": None,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "reputation": None,
        "categories": [],
    }

    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        result["error"] = "VIRUSTOTAL_API_KEY is not configured."
        return result

    result["configured"] = True
    headers = {"x-apikey": api_key, "Accept": "application/json"}

    domain = domain_info.get("registered_domain") or host
    is_ip = domain_info.get("is_ip")

    targets: list[tuple[str, str, str]] = []
    if not is_ip:
        url_id = base64.urlsafe_b64encode(normalized.encode("utf-8")).decode().rstrip("=")
        targets.append(
            ("url", f"https://www.virustotal.com/api/v3/urls/{url_id}", f"https://www.virustotal.com/gui/url/{url_id}")
        )
        targets.append(
            ("domain", f"https://www.virustotal.com/api/v3/domains/{domain}", f"https://www.virustotal.com/gui/domain/{domain}")
        )
    else:
        targets.append(
            ("ip", f"https://www.virustotal.com/api/v3/ip_addresses/{host}", f"https://www.virustotal.com/gui/ip-address/{host}")
        )

    last_error = None
    for kind, endpoint, permalink in targets:
        try:
            response = requests.get(endpoint, headers=headers, timeout=_VT_TIMEOUT)
        except requests.RequestException as exc:
            last_error = f"{exc.__class__.__name__}: {exc}"
            continue

        if response.status_code == 200:
            attributes = (response.json().get("data") or {}).get("attributes") or {}
            result.update(_vt_stats(attributes))
            result["available"] = True
            result["target"] = kind
            result["permalink"] = permalink
            result["error"] = None
            return result

        if response.status_code == 404:
            last_error = "No VirusTotal report exists for this target yet."
            continue
        if response.status_code in (401, 403):
            result["error"] = "VirusTotal rejected the API key."
            return result
        if response.status_code == 429:
            result["error"] = "VirusTotal rate limit reached. Try again shortly."
            return result

        last_error = f"VirusTotal returned HTTP {response.status_code}."

    result["error"] = last_error or "VirusTotal lookup failed."
    return result


def health_check() -> dict[str, Any]:
    """Run an offline self-test of the heuristic engine.

    Exercises tldextract, leetspeak normalization, brand tracking, and the
    credential-form regex without touching the network.
    """
    started = time.perf_counter()
    try:
        extracted = _extractor("secure-paypa1-login.xyz")
        deleet = _deleet("paypa1")
        brand_hit = any(brand in deleet for brand in _BRAND_DOMAINS)
        password_hit = bool(_PASSWORD_FIELD.search("<input type=password>"))

        if not (
            extracted.domain
            and extracted.suffix == "xyz"
            and brand_hit
            and password_hit
        ):
            raise RuntimeError("Heuristic rules returned an unexpected result.")

        return {
            "ok": True,
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "detail": (
                f"{len(_KEYWORDS)} keywords, "
                f"{len(_BRAND_DOMAINS)} brands, "
                f"{len(_SUSPICIOUS_TLDS)} risky TLDs loaded."
            ),
        }
    except Exception:
        return {
            "ok": False,
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "detail": "The heuristic engine failed its self-test.",
        }


def scan_url(raw: str) -> dict[str, Any]:
    """Scan a URL and return a JSON-serializable analysis result."""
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

    ip_host = domain_info["is_ip"]
    normalized_host = _deleet(host.removeprefix("www."))
    normalized_path = _deleet(f"{parsed['path']}?{parsed['query']}".lower())
    tld = domain_info["suffix"]

    # --- URL structure and regex checks -----------------------------------
    if ip_host:
        add("high", "Raw IP address host", "Phishing pages often skip domain registration and serve directly from an IP.")

    if _PUNYCODE.search(host):
        add("high", "Punycode / IDN host", "Encoded international characters can imitate trusted domains.")
    elif _NON_ASCII.search(host):
        add("high", "Non-Latin characters in host", "Unicode lookalike characters may spoof a trusted brand.")

    if parsed["username"] or parsed["password"]:
        add("high", "Embedded credentials in URL", "Text before '@' can disguise the real destination host.")

    brand_matched = False
    for brand, official in _BRAND_DOMAINS.items():
        if brand_matched or brand not in normalized_host:
            continue
        if _is_official_host(host, official):
            continue

        brand_matched = True
        labels = host.removeprefix("www.").replace(".", "-").split("-")
        token = next((part for part in labels if part and brand in _deleet(part)), None)
        if token and token != brand:
            detail = f'"{token}" resembles {_brand_label(brand)}.'
        else:
            detail = f"Host references {_brand_label(brand)} outside its official domain."
        add("high", "Lookalike brand token", detail)

    if not brand_matched and not ip_host:
        for brand in _BRAND_DOMAINS:
            if brand in normalized_path:
                brand_matched = True
                add("medium", "Brand name in URL path", f"The path references {_brand_label(brand)}, a common impersonation trick.")
                break

    keyword_hits = [word for word in _KEYWORDS if word in normalized_host or word in normalized_path]
    if keyword_hits:
        add(
            "medium",
            "Credential keyword cluster" if len(keyword_hits) > 1 else "Credential keyword in URL",
            ", ".join(keyword_hits[:5]),
        )

    if not ip_host and "-" in host:
        add("low", "Hyphenated host", "Compound hostnames are frequently used to imitate brands.")

    if tld and tld in _SUSPICIOUS_TLDS:
        add("medium", "Risk-prone top-level domain", f".{tld} is over-represented in phishing campaigns.")

    if host in _SHORTENERS:
        add("medium", "URL shortener hides destination", f"{host} conceals the final landing page.")

    if parsed["port"] and parsed["port"] not in (80, 443):
        add("medium", "Non-standard network port", f"Port {parsed['port']} is unusual for a public web login.")

    subdomain_labels = [part for part in domain_info["subdomain"].split(".") if part]
    if len(subdomain_labels) >= 3:
        add("medium", "Deep subdomain nesting", f"{len(subdomain_labels)} subdomain labels can bury the real domain.")
    elif len(subdomain_labels) == 2:
        add("low", "Multiple subdomains", "Verify the registrable domain before continuing.")

    if not ip_host and len(re.findall(r"\d", host)) >= 4:
        add("low", "Digit-heavy hostname", "Digit substitutions are a common lookalike technique.")

    length = len(parsed["normalized"])
    if length > 120:
        add("medium", "Unusually long URL", f"{length} characters can hide the true destination.")
    elif length > 78:
        add("low", "Long URL", f"{length} characters — scan the right-hand side of the address.")

    if len(_ENCODED_SEQUENCE.findall(parsed["normalized"])) >= 3:
        add("low", "Heavy character encoding", "Encoded characters can obscure paths and parameters.")

    query_params = {
        key.lower()
        for key, _value in (
            pair.split("=", 1) if "=" in pair else (pair, "")
            for pair in parsed["query"].split("&")
            if pair
        )
    }
    redirect_param = next((key for key in _REDIRECT_KEYS if key in query_params), None)
    if redirect_param:
        add("medium", "Open-redirect parameter", f"'{redirect_param}' can forward visitors to an unrelated site.")

    if _DOWNLOAD_EXT.search(parsed["path"]):
        add("medium", "Downloadable file in URL", "The link points directly at an executable or archive.")

    if parsed["explicit_scheme"] and parsed["scheme"] == "http":
        add("low", "No encrypted transport", "The link uses HTTP instead of HTTPS.")

    # --- DNS ---------------------------------------------------------------
    dns_info = _dns_lookup(host)
    if not dns_info["resolved"]:
        add("medium", "Domain does not resolve", dns_info["error"] or "The domain has no address records.")

    # --- HTTP --------------------------------------------------------------
    http_info = _http_probe(parsed)

    if http_info["error"] and not http_info["reachable"]:
        add("low", "Website did not respond", http_info["error"])

    if http_info["reachable"]:
        if http_info["has_password_field"]:
            add("medium", "Password field on landing page", "The page contains a credential input form.")

        initial_registered = domain_info["registered_domain"]
        final_host = (urlsplit(http_info["final_url"]).hostname or "").lower()
        final_registered = _extract_domain(final_host)["registered_domain"]
        if final_registered and final_registered != initial_registered:
            add("medium", "Redirects to a different domain", f"The final page is served from {final_registered}.")

        if any(urlsplit(hop["to"]).scheme == "http" for hop in http_info["redirects"]):
            add("low", "Insecure redirect hop", "Part of the redirect chain uses HTTP.")

        if http_info["status"] and http_info["status"] >= 500:
            add("low", "Server error response", f"The site responded with HTTP {http_info['status']}.")

    # --- VirusTotal --------------------------------------------------------
    vt_info = _virustotal(host, domain_info, parsed["normalized"])
    if vt_info["available"]:
        if vt_info["malicious"] > 0:
            add(
                "high",
                "Flagged by VirusTotal",
                f"{vt_info['malicious']} security vendor(s) flag this target as malicious.",
            )
        elif vt_info["suspicious"] > 0:
            add(
                "medium",
                "Marked suspicious by VirusTotal",
                f"{vt_info['suspicious']} vendor(s) mark this target as suspicious.",
            )

    # --- Score -------------------------------------------------------------
    score = min(100, sum(_WEIGHTS[signal["severity"]] for signal in signals))
    if score >= _HIGH_THRESHOLD:
        level = "high"
    elif score >= _MEDIUM_THRESHOLD:
        level = "medium"
    else:
        level = "low"

    checks: list[dict[str, str]] = []
    if parsed["scheme"] == "https":
        checks.append({"title": "Encrypted transport", "detail": "Connection uses HTTPS."})
    if not ip_host:
        checks.append({"title": "Registered domain", "detail": "A domain name is used instead of a raw IP."})
    if not brand_matched:
        checks.append({"title": "No brand impersonation pattern", "detail": "Host does not imitate a tracked brand."})
    if not keyword_hits:
        checks.append({"title": "No credential keywords", "detail": "No login or account terms detected."})
    if tld and tld not in _SUSPICIOUS_TLDS:
        checks.append({"title": "Conventional TLD", "detail": f".{tld} is not on the risk-prone list."})
    if dns_info["resolved"]:
        checks.append({"title": "Domain resolves", "detail": "DNS address records were found."})
    if vt_info["available"] and vt_info["malicious"] == 0 and vt_info["suspicious"] == 0:
        checks.append({"title": "Clean on VirusTotal", "detail": "No vendors flagged this target."})

    signals.sort(key=lambda item: {"high": 0, "medium": 1, "low": 2}.get(item["severity"], 3))

    return {
        "ok": True,
        "input": parsed["raw"],
        "url": {
            "normalized": parsed["normalized"],
            "scheme": parsed["scheme"],
            "host": host,
            "port": parsed["port"],
            "path": parsed["path"],
            "query": parsed["query"],
            "subdomain": domain_info["subdomain"],
            "domain": domain_info["domain"],
            "suffix": domain_info["suffix"],
            "registered_domain": domain_info["registered_domain"],
            "is_ip": domain_info["is_ip"],
        },
        "score": score,
        "level": level,
        "signals": signals,
        "checks": checks,
        "risk_count": len(signals),
        "dns": dns_info,
        "http": http_info,
        "virustotal": vt_info,
    }
