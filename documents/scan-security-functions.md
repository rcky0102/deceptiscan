# DeceptiScan — Scan Pipeline Security Functions

This document covers the security controls applied to the **core domain and URL risk detection process** — from the moment a user submits a URL to the moment the assessment is saved, displayed, and exported as a PDF.

It focuses only on:

1. Input Validation
2. Input Sanitization
3. SQL Injection Prevention
4. HTTPS Encryption
5. Error Handling

> Screenshot folder: create `documents/screenshots/scan/` and save images using the suggested filenames below.

---

## Scan Pipeline Overview

```
User submits a URL on /scan or /admin/scan
        │
        ▼
scan.js trims the value and POSTs JSON to /scan/analyze
        │
        ▼
analyze_scan() reads the payload and calls scan_url()
        │
        ▼
_parse_input() validates and normalizes the URL
        │
        ├── _extract_domain()  ── tldextract / IP detection
        ├── _dns_lookup()      ── dnspython
        ├── _http_probe()      ── requests, redirects, body limit
        └── _virustotal()      ── threat intelligence
        │
        ▼
Signals are scored into high / medium / low
        │
        ▼
save_assessment() persists the result in Supabase
        │
        ▼
scan.js renders the result with textContent
        │
        ▼
PDF export renders escaped XML text
```

Relevant files:

| Stage | File |
|---|---|
| Scan page | `app/templates/analyst/scan.html`, `app/templates/admin/scan.html` |
| Browser logic | `app/static/js/scan.js` |
| Scan API | `app/routes/dashboard.py` — `analyze_scan()` |
| Scan engine | `app/services/scan_service.py` |
| Persistence | `app/services/assessment_store.py` |
| PDF report | `app/services/pdf_report.py` |
| Global errors | `app/errors.py`, `app/templates/errors/error.html` |
| Transport security | `app/security.py`, `app/__init__.py`, `config.py` |

---

## 1. Input Validation

**Description:** The scan engine accepts only well-formed `http` or `https` URLs. It checks length, whitespace, scheme, hostname shape, port validity, and target reachability. It also refuses private, loopback, link-local, and reserved addresses to prevent Server-Side Request Forgery (SSRF), and re-checks every redirect target before following it. HTTP fetching is bounded by timeouts, a redirect limit, and a maximum response-body size.

**Where it applies in the scan flow:** `_parse_input()` is the first step inside `scan_url()`. `_host_is_public()` is called again for each redirect hop in `_http_probe()`.

**Code: URL validation and normalization** — `app/services/scan_service.py`
```python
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
```

**Code: SSRF protection** — `app/services/scan_service.py`
```python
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
```

**Code: Redirect and fetch limits** — `app/services/scan_service.py`
```python
_MAX_BODY_BYTES = 200_000
_MAX_REDIRECTS = 6
_HTTP_TIMEOUT = (4, 6)

# ...

def _http_probe(parsed: dict[str, Any]) -> dict[str, Any]:
    # ...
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

            # ...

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
                # ...
```

**Code: Scan API entry point** — `app/routes/dashboard.py`
```python
@dashboard_bp.post("/scan/analyze")
def analyze_scan():
    user = _current_user()
    if not user:
        return jsonify({"ok": False, "error": "Your session expired. Sign in again."}), 401

    payload = request.get_json(silent=True) or request.form
    raw = (payload.get("url") or "").strip()

    try:
        result = scan_url(raw)
    except ScanError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception:
        current_app.logger.exception("Scan failed for %r", raw)
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "The scan could not be completed. Please try again.",
                }
            ),
            500,
        )
```

**Code: Assessment history filter validation** — `app/routes/dashboard.py`
```python
def _render_assessments(user, template, *, include_all):
    level = request.args.get("level")
    search = (request.args.get("q") or "").strip() or None
    if level not in _LEVELS:
        level = None

    # ...
    items = list_assessments(
        user["id"],
        include_all=include_all,
        level=level,
        search=search,
        limit=200,
        client=client,
    )
```

**Screenshot – UI**
- Capture the **New Scan page** with an invalid input such as `not a url`, `http://localhost`, or `file:///etc/passwd`, showing the inline validation error.
- Capture a **successful scan result** showing the normalized URL and the risk signals.
- Optional: capture the **Assessments page** using the risk-level filter (`High`, `Medium`, `Low`).

**Screenshot – Code**
- Capture `_parse_input()`, `_host_is_public()` / `_is_public_ip()`, and the fetch-limit constants.
- Optional: capture `analyze_scan()` and the assessment filter validation.

**Placeholders**
```markdown
![Screenshot – UI: Invalid URL and validation error](screenshots/scan/01-input-validation-ui.png)
![Screenshot – Code: URL and SSRF validation](screenshots/scan/01-input-validation-code.png)
```

---

## 2. Input Sanitization

**Description:** Submitted URLs are trimmed and normalized before analysis: a missing scheme becomes `https://`, the scheme and host are lowercased, URL fragments are removed, and the normalized value is used for DNS, HTTP, and VirusTotal calls. The raw input is retained only as a display label. User-provided search text is stripped of PostgREST control characters and capped at 100 characters before query construction. Scan results are rendered with `textContent` in the browser and XML-escaped in PDF reports, preventing injected markup from being interpreted as HTML.

**Where it applies in the scan flow:** Normalization happens in `_parse_input()`, search sanitization in the assessment store, safe rendering in `scan.js`, and PDF escaping in `pdf_report.py`.

**Code: URL normalization** — `app/services/scan_service.py`
```python
value = str(raw or "").strip()

candidate = value
explicit_scheme = False

if re.match(r"^[a-z][a-z0-9+.-]*://", candidate, re.I):
    explicit_scheme = True
elif re.match(r"^[a-z][a-z0-9+.-]*:", candidate, re.I):
    raise ScanError("Only http and https URLs can be scanned.")
else:
    candidate = "https://" + candidate

parts = urlsplit(candidate)

scheme = (parts.scheme or "").lower()
host = parts.hostname.lower()
path = parts.path or "/"
query = parts.query
normalized = urlunsplit((scheme, parts.netloc, path, query, ""))
```

The normalized value is what the scanner uses:

```python
return {
    "raw": value,
    "normalized": normalized,
    "scheme": scheme,
    "host": host,
    # ...
}
```

```python
def scan_url(raw: str) -> dict[str, Any]:
    """Scan a URL and return a JSON-serializable analysis result."""
    parsed = _parse_input(raw)
    host = parsed["host"]
    domain_info = _extract_domain(host)

    dns_info = _dns_lookup(host)
    http_info = _http_probe(parsed)
    vt_info = _virustotal(host, domain_info, parsed["normalized"])
```

**Code: Assessment search sanitization** — `app/services/assessment_store.py`
```python
_SEARCH_STRIP = re.compile(r"[%,()]")


def _search_expression(search: str) -> str | None:
    safe = _SEARCH_STRIP.sub(" ", search[:100]).strip()
    if not safe:
        return None
    pattern = f"%{safe}%"
    return (
        f"url.ilike.{pattern},"
        f"normalized_url.ilike.{pattern},"
        f"registered_domain.ilike.{pattern}"
    )
```

**Code: Safe result rendering in the browser** — `app/static/js/scan.js`
```javascript
const setText = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
};

function renderSignal(signal) {
    const item = document.createElement("li");
    item.className = SIGNAL_BASE;

    const title = document.createElement("strong");
    title.className = COPY_TITLE;
    title.textContent = signal.title;

    const detail = document.createElement("span");
    detail.className = COPY_DETAIL;
    detail.textContent = signal.detail;

    // ...
}

function render(result) {
    // ...
    resultUrl.textContent = displayUrl(result.url);
    resultUrl.title = (result.url && result.url.normalized) || "";

    scoreValue.textContent = String(result.score);
    // ...
    signalList.replaceChildren(...shown.map(renderSignal));
}
```

**Code: PDF output escaping** — `app/services/pdf_report.py`
```python
from xml.sax.saxutils import escape


def _text(value, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return escape(str(value))


def _paragraph(value, style: ParagraphStyle) -> Paragraph:
    return Paragraph(_text(value), style)
```

**Screenshot – UI**
- Capture the **Scan page** after submitting a URL with extra spaces (for example, `  example.com/login  `) and show the normalized result displayed as `example.com/login`.
- Capture a **scan result** whose signal text contains punctuation or special characters to show that it displays as plain text.
- Optional: capture the **Assessments search** field after searching with punctuation.

**Screenshot – Code**
- Capture the normalization block in `_parse_input()`, `_search_expression()`, `renderSignal()`/`render()`, and `_text()` in `pdf_report.py`.

**Placeholders**
```markdown
![Screenshot – UI: Normalized URL and safe result rendering](screenshots/scan/02-input-sanitization-ui.png)
![Screenshot – Code: URL normalization and output escaping](screenshots/scan/02-input-sanitization-code.png)
```

---

## 3. SQL Injection Prevention

**Description:** The scan pipeline never builds raw SQL. Assessment writes and reads use the Supabase PostgREST client with parameterized payloads and filters. List filtering uses `.eq()` for whitelisted values and `.or_()` only after sanitizing the user search text. Database Row Level Security (RLS) limits which assessment rows a user can read or delete.

**Where it applies in the scan flow:** After scoring, `save_assessment()` inserts the result. Assessment history, insights, owner lists, and PDF exports read through `list_assessments()`, `get_assessment()`, and `assessment_stats()`.

**Code: Parameterized insert** — `app/services/assessment_store.py`
```python
def save_assessment(
    user_id: str, result: dict[str, Any], *, client: Client | None = None
) -> str:
    """Persist a scan result and return its id."""
    assessment_id = str(uuid.uuid4())
    url_info = result.get("url") or {}

    payload = {
        "id": assessment_id,
        "user_id": str(user_id),
        "url": result.get("input") or url_info.get("normalized") or "",
        "normalized_url": url_info.get("normalized") or "",
        "registered_domain": url_info.get("registered_domain") or "",
        "host": url_info.get("host") or "",
        "score": int(result.get("score") or 0),
        "level": result.get("level") or "low",
        "risk_count": int(result.get("risk_count") or 0),
        "signals": result.get("signals") or [],
        "checks": result.get("checks") or [],
        "dns": result.get("dns") or {},
        "http": result.get("http") or {},
        "virustotal": result.get("virustotal") or {},
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        _client(client).table(TABLE).insert(payload).execute()
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    return assessment_id
```

**Code: Parameterized read and whitelisted filters** — `app/services/assessment_store.py`
```python
def list_assessments(
    user_id: str | None,
    *,
    include_all: bool = False,
    level: str | None = None,
    search: str | None = None,
    limit: int = 100,
    client: Client | None = None,
) -> list[dict[str, Any]]:
    try:
        query = _client(client).table(TABLE).select(_COLUMNS)

        if not include_all:
            query = query.eq("user_id", str(user_id))

        if level in ("high", "medium", "low"):
            query = query.eq("level", level)

        if search:
            expression = _search_expression(search)
            if expression:
                query = query.or_(expression)

        query = query.order("created_at", desc=True).limit(
            max(1, min(int(limit), 500))
        )
        response = query.execute()
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    return [_row_to_assessment(row) for row in (response.data or [])]
```

**Code: Single-record lookup** — `app/services/assessment_store.py`
```python
def get_assessment(
    assessment_id: str,
    user_id: str | None,
    *,
    include_all: bool = False,
    client: Client | None = None,
) -> dict[str, Any] | None:
    try:
        query = (
            _client(client).table(TABLE).select(_COLUMNS).eq("id", str(assessment_id))
        )
        if not include_all:
            query = query.eq("user_id", str(user_id))
        response = query.limit(1).execute()
    except Exception as exc:
        raise AssessmentStoreError(_friendly_error(exc)) from exc

    rows = response.data or []
    return _row_to_assessment(rows[0]) if rows else None
```

**Code: RLS policy for assessments** — `supabase/migrations/20261107070004_create_assessments.sql`
```sql
alter table public.assessments enable row level security;

revoke all on table public.assessments from anon;
grant select, insert, delete on table public.assessments to authenticated;

-- Owners can read their own assessments; admins can read every assessment.
create policy "assessments_select_own_or_admin"
on public.assessments
for select
to authenticated
using (auth.uid() = user_id or public.is_admin());

-- Owners can insert their own assessments; admins can insert for anyone.
create policy "assessments_insert_own_or_admin"
on public.assessments
for insert
to authenticated
with check (auth.uid() = user_id or public.is_admin());

-- Owners can delete their own assessments; admins can delete any.
create policy "assessments_delete_own_or_admin"
on public.assessments
for delete
to authenticated
using (auth.uid() = user_id or public.is_admin());
```

**Screenshot – UI**
- Capture the **Assessments page** while using the search field (for example, `paypa1`), showing that the query is handled through the application.
- Capture the **Admin → Assessments** view showing the per-user assessment list.
- Optional: capture a **scan result** followed by its **PDF export**.

**Screenshot – Code**
- Capture `save_assessment()`, the `.eq()`/`.or_()` blocks in `list_assessments()`, and the assessment RLS policy.

**Placeholders**
```markdown
![Screenshot – UI: Assessment search and history](screenshots/scan/03-sql-injection-prevention-ui.png)
![Screenshot – Code: Parameterized assessment queries and RLS](screenshots/scan/03-sql-injection-prevention-code.png)
```

---

## 4. HTTPS Encryption

**Description:** When deployed in production, DeceptiScan enforces HTTPS for the scan page, the `/scan/analyze` API, assessment history, and PDF exports. Insecure HTTP requests are redirected to HTTPS, secure responses include HSTS, and the app trusts forwarded scheme information only when `TRUST_PROXY=1` is configured for a TLS-terminating reverse proxy. The scan engine also flags submitted links that use plain HTTP as a risk signal.

**Where it applies in the scan flow:** HTTPS protects the browser-to-server submission and the assessment/PDF retrieval. The scan result itself reports `No encrypted transport` when the analyzed URL uses `http`.

**Code: HTTPS redirect and HSTS** — `app/security.py`
```python
def _https_url() -> str:
    parts = urlsplit(request.url)
    return urlunsplit(("https", parts.netloc, parts.path, parts.query, ""))


def init_security(app: Flask) -> None:
    # ...

    @app.before_request
    def enforce_https():
        if not app.config.get("FORCE_HTTPS"):
            return None
        if request.is_secure:
            return None
        return redirect(_https_url(), code=308)

    # ...

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            _CSP_TEMPLATE.format(nonce=_nonce()),
        )

        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )

        return response
```

**Code: Proxy support** — `app/__init__.py`
```python
if app.config.get("TRUST_PROXY"):
    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=1,
        x_proto=1,
        x_host=1,
        x_port=1,
    )
```

**Code: Production flags** — `config.py`
```python
PREFERRED_URL_SCHEME = "https" if is_production() else "http"
FORCE_HTTPS = _env_bool("FORCE_HTTPS", is_production())
TRUST_PROXY = _env_bool("TRUST_PROXY", False)
```

**Code: Scan result flags insecure target transport** — `app/services/scan_service.py`
```python
if parsed["explicit_scheme"] and parsed["scheme"] == "http":
    add("low", "No encrypted transport", "The link uses HTTP instead of HTTPS.")
```

```python
checks: list[dict[str, str]] = []
if parsed["scheme"] == "https":
    checks.append({"title": "Encrypted transport", "detail": "Connection uses HTTPS."})
```

**Screenshot – UI**
- Capture the deployed **New Scan page** over `https://` with the browser padlock visible.
- Capture **DevTools → Network** showing the `POST /scan/analyze` request over HTTPS and its response headers (`Strict-Transport-Security`, `Content-Security-Policy`).
- Optional: capture a scan result for an `http://` URL showing the **"No encrypted transport"** signal.

**Screenshot – Code**
- Capture `enforce_https()`, the HSTS block in `apply_security_headers()`, the `ProxyFix` setup, and the `FORCE_HTTPS`/`TRUST_PROXY` config.

**Placeholders**
```markdown
![Screenshot – UI: HTTPS scan page and secure API request](screenshots/scan/04-https-encryption-ui.png)
![Screenshot – Code: HTTPS enforcement and HSTS](screenshots/scan/04-https-encryption-code.png)
```

---

## 5. Error Handling

**Description:** Scan failures are handled in layers. Invalid URLs return a specific `400` message from `scan_url()`. Unexpected scan errors are logged server-side and return a generic `500` message. Assessment save failures do not discard the scan result — the UI still shows the analysis and reports that it was not saved. PDF exports return `404` when the assessment does not exist and `503` when storage is unavailable. The global error handler returns HTML pages for browser requests and JSON for API requests, without leaking exception details.

**Where it applies in the scan flow:** The scan API (`analyze_scan()`), persistence fallback, PDF export route, browser-side `fetch` handling, and the global error handlers.

**Code: Scan error handling and save fallback** — `app/routes/dashboard.py`
```python
try:
    result = scan_url(raw)
except ScanError as exc:
    return jsonify({"ok": False, "error": str(exc)}), 400
except Exception:
    current_app.logger.exception("Scan failed for %r", raw)
    return (
        jsonify(
            {
                "ok": False,
                "error": "The scan could not be completed. Please try again.",
            }
        ),
        500,
    )

store_client = _store_client()
try:
    result["assessment_id"] = save_assessment(
        user["id"], result, client=store_client
    )
    result["saved"] = True
except Exception as exc:
    current_app.logger.warning("Could not save the assessment for %r: %s", raw, exc)
    result["assessment_id"] = None
    result["saved"] = False
    result["save_error"] = str(exc)
```

**Code: PDF export error handling** — `app/routes/dashboard.py`
```python
try:
    assessment = get_assessment(
        assessment_id,
        user["id"],
        include_all=_is_admin(user),
        client=store_client,
    )
except AssessmentStoreError as exc:
    current_app.logger.warning("Could not load assessment %s: %s", assessment_id, exc)
    abort(503, description=str(exc))

if assessment is None:
    abort(404)
```

**Code: Global HTML/JSON error handlers** — `app/errors.py`
```python
_MESSAGES: dict[int, tuple[str, str]] = {
    400: ("Bad request", "The request could not be processed."),
    401: ("Sign-in required", "Please sign in to continue."),
    403: ("Access denied", "You do not have permission to view this page."),
    404: ("Page not found", "The page you requested could not be found."),
    405: ("Method not allowed", "That action is not allowed on this page."),
    413: (
        "File too large",
        "The file you tried to upload is larger than the 12 MB limit.",
    ),
    429: (
        "Too many requests",
        "Too many requests. Please wait a moment and try again.",
    ),
    500: (
        "Something went wrong",
        "An unexpected error occurred. Please try again.",
    ),
}


def _response(status: int, message: str):
    title = _MESSAGES.get(status, ("Request failed", ""))[0]

    if _wants_json():
        body = jsonify({"ok": False, "error": message})
    else:
        body = render_template(
            "errors/error.html",
            status_code=status,
            title=title,
            message=message,
        )

    return make_response(body, status)


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(HTTPException)
    def handle_http_exception(exc: HTTPException):
        status = exc.code or 500
        _title, default_message = _MESSAGES.get(
            status, ("Request failed", "The request could not be completed.")
        )
        message = default_message

        if status in (400, 429) and exc.description:
            message = exc.description

        response = _response(status, message)

        if status == 429:
            retry_after = getattr(g, "retry_after", None)
            if retry_after:
                response.headers["Retry-After"] = str(retry_after)

        return response

    @app.errorhandler(Exception)
    def handle_unexpected_exception(exc: Exception):
        if isinstance(exc, HTTPException):
            return handle_http_exception(exc)

        current_app.logger.exception("Unhandled request error")
        return _response(500, _MESSAGES[500][1])
```

**Code: Browser-side scan failure handling** — `app/static/js/scan.js`
```javascript
try {
    const response = await fetch(analyzeUrl, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            "X-CSRFToken": csrfToken
        },
        body: JSON.stringify({ url: value }),
        signal: activeController.signal
    });

    const data = await response.json().catch(() => null);

    if (token !== scanToken) return;

    if (!response.ok || !data || data.ok === false) {
        const message = (data && data.error) || "The scan could not be completed.";
        showError(message);
        return;
    }

    render(data);

    if (data.saved === false && data.save_error) {
        status.textContent = data.save_error;
        status.classList.remove("text-cyan");
        status.classList.add("text-medium");
    }
} catch (error) {
    if (error.name === "AbortError") return;
    if (token !== scanToken) return;
    showError("Could not reach the scan service. Check your connection and try again.");
}
```

**Code: Shared error page** — `app/templates/errors/error.html`
```html
{% extends 'base.html' %}

{% block title %}{{ status_code }} — {{ title }} — DeceptiScan{% endblock %}

{% block content %}
<section class="mx-auto flex min-h-[70vh] w-full max-w-[720px] items-center px-4 py-16 sm:px-6">
    <div class="w-full rounded-2xl border border-cyan/10 bg-gradient-to-br from-navy/40 to-[#061124]/70 p-8 text-center shadow-[0_30px_80px_-50px_rgba(0,0,0,0.9)] sm:p-12">
        <p class="font-mono text-[0.72rem] font-semibold tracking-[0.18em] text-cyan uppercase">{{ status_code }}</p>
        <h1 class="mt-3 font-display text-[1.6rem] font-bold tracking-[-0.02em] text-[#EAF6FF] sm:text-[2rem]">{{ title }}</h1>
        <p class="mx-auto mt-3 max-w-[440px] text-[0.9rem] leading-[1.65] text-[#8FA9C6]">{{ message }}</p>
        <div class="mt-7 flex flex-wrap items-center justify-center gap-3">
            <a class="inline-flex items-center justify-center rounded-lg border border-cyan-soft/35 bg-gradient-to-br from-[#0B5E8F] via-azure to-[#12A7CE] px-4 py-2.5 text-[0.82rem] font-semibold text-[#F4FCFF]" href="{{ url_for('main.home') }}">Back to home</a>
        </div>
    </div>
</section>
{% endblock %}
```

**Screenshot – UI**
- Capture the **New Scan page** after submitting an invalid URL, showing the inline error message.
- Capture the **custom 404 page** by opening a non-existent assessment export, such as `/assessments/not-a-real-id/export.pdf`.
- Optional: capture the **custom 500 page** in a staging environment.
- Optional: capture a scan result where saving failed, showing that the analysis is still displayed with a save warning.

**Screenshot – Code**
- Capture the `try/except` blocks in `analyze_scan()`, the PDF export `abort(404)`/`abort(503)` code, `register_error_handlers()`, and the browser `fetch` error handling.

**Placeholders**
```markdown
![Screenshot – UI: Scan errors and custom error page](screenshots/scan/05-error-handling-ui.png)
![Screenshot – Code: Scan API and global error handling](screenshots/scan/05-error-handling-code.png)
```

---

## Screenshot Naming Guide

| # | Function | UI File | Code File |
|---|---|---|---|
| 1 | Input Validation | `01-input-validation-ui.png` | `01-input-validation-code.png` |
| 2 | Input Sanitization | `02-input-sanitization-ui.png` | `02-input-sanitization-code.png` |
| 3 | SQL Injection Prevention | `03-sql-injection-prevention-ui.png` | `03-sql-injection-prevention-code.png` |
| 4 | HTTPS Encryption | `04-https-encryption-ui.png` | `04-https-encryption-code.png` |
| 5 | Error Handling | `05-error-handling-ui.png` | `05-error-handling-code.png` |
