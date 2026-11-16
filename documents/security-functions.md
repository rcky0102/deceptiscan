# DeceptiScan — Security Functions

This document lists the security functions implemented in the DeceptiScan system. Each entry contains the function name, description, the relevant code snippet, and guidance on which UI screens and code sections to capture for documentation screenshots.

> Screenshot folder: create `documents/screenshots/` and save images using the suggested filenames below.

---

## 1. User Authentication

**Description:** Users authenticate through Supabase Auth using email/password or Google OAuth. Optional TOTP multi-factor authentication is supported. Authentication routes validate credentials, establish a server-side session, and handle MFA challenges before granting dashboard access.

**Screenshot – UI**
- Capture the **Login page** (`/login`), including the email/password form and the Google sign-in button.
- Capture the **Register page** (`/register`).
- Optional: capture the **MFA verification page** (`/auth/mfa`) after enabling 2FA.
- Optional: capture the **Profile → Two-factor authentication** section showing an enabled authenticator.

**Code: Login route** — `app/routes/auth.py`
```python
@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    current_user = session.get("user")
    if current_user:
        return redirect(url_for(dashboard_endpoint(current_user)))
    if session.get("mfa_pending"):
        return redirect(url_for("auth.mfa_verify"))

    error = OAUTH_ERRORS.get(request.args.get("oauth_error", ""))

    if request.method == "POST":
        email = _field("email").lower()
        password = request.form.get("password") or ""

        if not email or not password or len(email) > EMAIL_MAX_LENGTH:
            error = "Enter your email and password."
        else:
            cooldown = None
            try:
                cooldown = check_login_cooldown(email)
            except Exception:
                current_app.logger.warning(
                    "Could not check the sign-in cooldown", exc_info=True
                )

            if cooldown and cooldown["locked"]:
                return _cooldown_response(
                    (
                        "Too many failed sign-in attempts. "
                        "Sign-in is temporarily paused."
                    ),
                    cooldown["retry_after"],
                )

            try:
                result = authenticate_account(email=email, password=password)
            except AccountError as exc:
                error = str(exc)
                cooldown_remaining = 0
                try:
                    failure = record_failed_login(
                        email=email,
                        ip_address=_client_ip(),
                        user_agent=_user_agent(),
                    )
                except Exception:
                    current_app.logger.warning(
                        "Could not record the failed sign-in", exc_info=True
                    )
                else:
                    if failure["locked"]:
                        cooldown_remaining = failure["retry_after"]
                        error = (
                            "Too many failed sign-in attempts. "
                            "Sign-in is temporarily paused."
                        )

                if cooldown_remaining:
                    return _cooldown_response(error, cooldown_remaining)
            else:
                try:
                    record_login_success(
                        email=email,
                        access_token=result.access_token,
                        refresh_token=result.refresh_token,
                        ip_address=_client_ip(),
                        user_agent=_user_agent(),
                    )
                except Exception:
                    current_app.logger.warning(
                        "Could not clear the sign-in attempt counter",
                        exc_info=True,
                    )

                if result.mfa_factor_id:
                    return _begin_mfa_challenge(
                        result,
                        remember=bool(request.form.get("remember")),
                    )
                session.clear()
                _store_auth_tokens(result)
                session["user"] = session_user(result.profile, result.email)
                session.permanent = bool(request.form.get("remember"))
                return redirect(url_for(dashboard_endpoint(session["user"])))

    return _login_template(error=error)
```

**Code: Registration validation** — `app/routes/auth.py`
```python
first_name = _field("first_name")
middle_name = _field("middle_name") or None
last_name = _field("last_name")
email = _field("email").lower()
contact = _field("contact")
region = _field("region")
province = _field("province")
city = _field("city")
barangay = _field("barangay")
street_address = _field("street_address")
password = request.form.get("password") or ""
confirm_password = request.form.get("confirm_password") or ""
accepted_terms = request.form.get("terms")

error = validate_profile_fields(
    first_name=first_name,
    last_name=last_name,
    contact=contact,
    region=region,
    province=province,
    city=city,
    barangay=barangay,
    street_address=street_address,
)

if error is None and (
    not EMAIL_PATTERN.match(email) or len(email) > EMAIL_MAX_LENGTH
):
    error = "Enter a valid email address."
if error is None:
    error = validate_password(password)
if error is None and password != confirm_password:
    error = "The passwords do not match."
if error is None and not accepted_terms:
    error = "Accept the terms to continue."
```

**Code: Credential verification** — `app/services/auth_service.py`
```python
def authenticate_account(*, email: str, password: str) -> AuthResult:
    """Sign in with email/password and return the matching active profile.

    Password verification happens inside Supabase Auth against the stored
    bcrypt hash; this app never hashes or stores credentials itself.
    """
    client = create_supabase_client()

    try:
        response = client.auth.sign_in_with_password(
            {"email": email, "password": password}
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc

    auth_user = getattr(response, "user", None)
    if auth_user is None or not getattr(auth_user, "id", None):
        raise AccountError("Incorrect email or password.")

    profile = _profile_for(auth_user.id, client)
    if profile is None:
        profile = _profile_for(auth_user.id, supabase)

    if profile is None:
        raise AccountError(
            "No profile is linked to this account. Contact an administrator."
        )

    if profile.is_archived:
        raise AccountError(_disabled_account_message())

    auth_session = getattr(response, "session", None)

    return AuthResult(
        profile=profile,
        email=getattr(auth_user, "email", None) or email,
        access_token=getattr(auth_session, "access_token", None),
        refresh_token=getattr(auth_session, "refresh_token", None),
        mfa_factor_id=_verified_totp_factor(auth_user),
    )
```

**Code: TOTP verification** — `app/services/auth_service.py`
```python
def complete_mfa_login(flask_session, *, code: str) -> AuthResult:
    """Verify the authenticator code for a pending password/Google login."""
    pending = flask_session.get("mfa_pending") or {}
    access_token = pending.get("access_token")
    refresh_token = pending.get("refresh_token")
    factor_id = pending.get("factor_id")
    user_id = pending.get("user_id")

    if not access_token or not refresh_token or not factor_id or not user_id:
        raise AccountError(
            "Your verification session expired. Sign in again."
        )

    code = (code or "").strip()
    if not (len(code) == 6 and code.isdigit()):
        raise AccountError(
            "Enter the 6-digit code from your authenticator app."
        )

    client = _session_client()
    try:
        auth_response = client.auth.set_session(access_token, refresh_token)
    except Exception as exc:
        raise AccountError(
            "Your verification session expired. Sign in again."
        ) from exc

    try:
        result = client.auth.mfa.challenge_and_verify(
            {"factor_id": factor_id, "code": code}
        )
    except Exception as exc:
        raise AccountError(_friendly_mfa_error(exc)) from exc
```

**Screenshot – Code**
- Capture the login/registration route block above, the `authenticate_account()` function, and the TOTP verification block.

**Placeholders**
```markdown
![Screenshot – UI: Login and registration](screenshots/01-user-authentication-ui.png)
![Screenshot – Code: Authentication routes and service](screenshots/01-user-authentication-code.png)
```

---

## 2. Role-Based Access Control (RBAC)

**Description:** Every account has an `analyst` or `admin` role. Analysts see only their own assessments and dashboards; administrators can manage users, security logs, audits, and all assessments. Access is enforced in three layers: route guards, database triggers, and Row Level Security (RLS) policies.

**Screenshot – UI**
- Capture the **sidebar/navigation as an administrator** showing Admin Dashboard, Users, Security Logs, Audit Log, and Insights.
- Capture the **sidebar/navigation as an analyst** showing the analyst dashboard and assessment pages.
- Optional: capture the **Admin → Users** page showing the role selector and archive/restore actions.

**Code: Route guards** — `app/routes/dashboard.py`
```python
def _current_user():
    return session.get("user")


def _is_admin(user) -> bool:
    return bool(user) and user.get("role") == "admin"


def _admin_guard():
    """Return the signed-in admin, a redirect response, or ``None``."""
    user = _current_user()
    if not user:
        return None, redirect(url_for("auth.login"))
    if not _is_admin(user):
        return None, redirect(url_for("dashboard.analyst"))
    return user, None
```

**Code: Role model** — `app/models/profile.py`
```python
ROLES = ("analyst", "admin")

# ...

@property
def is_admin(self) -> bool:
    return self.role == "admin" and not self.is_archived


def validate(self) -> None:
    """Validate required fields and the role value."""
    errors: dict[str, str] = {}

    required = {
        "first_name": self.first_name,
        "last_name": self.last_name,
        "contact": self.contact,
        "region": self.region,
        "province": self.province,
        "city": self.city,
        "barangay": self.barangay,
        "street_address": self.street_address,
    }
    for field_name, value in required.items():
        if not value or not str(value).strip():
            errors[field_name] = "This field is required."
        elif len(str(value)) > FIELD_LIMITS[field_name]:
            errors[field_name] = (
                f"Use at most {FIELD_LIMITS[field_name]} characters."
            )

    if self.role not in ROLES:
        errors["role"] = f"Role must be one of: {', '.join(ROLES)}."

    if errors:
        raise ProfileError("Profile validation failed.", errors)
```

**Code: Database RLS** — `supabase/migrations/20261107070002_create_profiles.sql`
```sql
alter table public.profiles enable row level security;

revoke all on table public.profiles from anon;
grant select, insert, update, delete on table public.profiles to authenticated;

-- Owners can read their own profile; admins can read every profile.
create policy "profiles_select_own_or_admin"
on public.profiles
for select
to authenticated
using (auth.uid() = id or public.is_admin());

-- Owners can update their own profile; admins can update any profile.
-- The trigger above still prevents non-admins from touching role/is_archived.
create policy "profiles_update_own_or_admin"
on public.profiles
for update
to authenticated
using (auth.uid() = id or public.is_admin())
with check (auth.uid() = id or public.is_admin());

-- Only admins can hard-delete. Prefer is_archived for normal removals.
create policy "profiles_delete_admin"
on public.profiles
for delete
to authenticated
using (public.is_admin());
```

**Screenshot – Code**
- Capture `_admin_guard()`, the `ROLES`/`is_admin` model code, and the RLS policy block.

**Placeholders**
```markdown
![Screenshot – UI: Admin and analyst navigation](screenshots/02-rbac-ui.png)
![Screenshot – Code: Route guards and RLS policies](screenshots/02-rbac-code.png)
```

---

## 3. Input Validation

**Description:** All user-supplied input is validated server-side before use. Profile names, contact details, and addresses are checked for presence, minimum/maximum length, and format. Email and password rules are enforced during registration. Scan URLs are validated for scheme, hostname, length, and public-address requirements. PSGC address codes are format-checked, and avatar uploads are validated by size and file signature.

**Screenshot – UI**
- Capture the **Register form** with an invalid field or validation error message.
- Capture the **Profile edit page** with a validation error (for example, an empty required field or an overlong value).
- Capture the **New Scan page** with an invalid URL error.
- Optional: capture the **avatar upload** area showing the accepted formats and 10 MB limit.

**Code: Profile validation** — `app/services/profile_service.py`
```python
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
EMAIL_MAX_LENGTH = 254
PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128


def _valid_contact(contact: str) -> bool:
    contact = (contact or "").strip()
    if EMAIL_PATTERN.match(contact):
        return True
    digits = re.sub(r"\D", "", contact)
    return 7 <= len(digits) <= 15


def validate_profile_fields(
    *,
    first_name: str,
    last_name: str,
    contact: str,
    region: str,
    province: str,
    city: str,
    barangay: str,
    street_address: str,
    middle_name: str | None = None,
) -> str | None:
    """Return a user-facing error message, or ``None`` when valid."""
    first_name = clean_text(first_name)
    middle_name = clean_text(middle_name)
    last_name = clean_text(last_name)
    contact = clean_text(contact)
    region = clean_text(region)
    province = clean_text(province)
    city = clean_text(city)
    barangay = clean_text(barangay)
    street_address = clean_text(street_address)

    if len(first_name) < 2:
        return "Enter your first name."
    if len(last_name) < 2:
        return "Enter your last name."
    if not _valid_contact(contact):
        return "Enter a valid contact number or email address."
    if not region or not province or not city or not barangay:
        return "Select your complete address."
    if not street_address:
        return "Enter your street address."

    values = {
        "first_name": first_name,
        "middle_name": middle_name,
        "last_name": last_name,
        "contact": contact,
        "region": region,
        "province": province,
        "city": city,
        "barangay": barangay,
        "street_address": street_address,
    }
    for field_name, value in values.items():
        if len(value) > FIELD_LIMITS[field_name]:
            return _too_long(field_name)

    return None


def validate_password(password: str) -> str | None:
    """Return an error message when a password is unacceptable."""
    password = password or ""
    if len(password) < PASSWORD_MIN_LENGTH:
        return f"Use at least {PASSWORD_MIN_LENGTH} characters for your password."
    if len(password) > PASSWORD_MAX_LENGTH:
        return (
            f"Use no more than {PASSWORD_MAX_LENGTH} characters "
            "for your password."
        )
    if "\x00" in password:
        return "Choose a different password."
    return None
```

**Code: Scan URL validation** — `app/services/scan_service.py`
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
```

**Code: PSGC code validation** — `app/services/psgc.py`
```python
_CODE_PATTERN = re.compile(r"^\d{9,10}$")


def _validate_code(code: str | None, label: str) -> str:
    code = (code or "").strip()
    if not _CODE_PATTERN.fullmatch(code):
        raise PsgcError(f"Select a valid {label}.")
    return code
```

**Code: Avatar validation** — `app/services/avatar_service.py`
```python
MAX_AVATAR_BYTES = 10 * 1024 * 1024

# (file signature, extension, MIME type) checked against the uploaded bytes.
_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
    (b"\xff\xd8\xff", "jpg", "image/jpeg"),
    (b"GIF87a", "gif", "image/gif"),
    (b"GIF89a", "gif", "image/gif"),
)


def _detect_type(data: bytes) -> tuple[str, str] | None:
    """Return ``(extension, mime)`` based on the file signature."""
    for signature, extension, mime in _SIGNATURES:
        if data.startswith(signature):
            return extension, mime

    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", "image/webp"

    return None


def upload_avatar(client: Client | None, profile: Profile, upload) -> Profile:
    """Validate an uploaded image, store it, and point the profile at it."""
    if upload is None or not (upload.filename or "").strip():
        raise AvatarError("Choose an image to upload.")

    data = upload.read(MAX_AVATAR_BYTES + 1)
    if not data:
        raise AvatarError("The selected file is empty.")

    if len(data) > MAX_AVATAR_BYTES:
        raise AvatarError("Profile pictures must be 10 MB or smaller.")

    detected = _detect_type(data)
    if detected is None:
        raise AvatarError("Upload a PNG, JPG, WEBP, or GIF image.")
```

**Screenshot – Code**
- Capture `validate_profile_fields()`, `validate_password()`, the scan URL validation block, and the avatar signature check.

**Placeholders**
```markdown
![Screenshot – UI: Validation error states](screenshots/03-input-validation-ui.png)
![Screenshot – Code: Validation functions](screenshots/03-input-validation-code.png)
```

---

## 4. Input Sanitization

**Description:** Inputs are normalized before storage or display. Control characters are removed, whitespace is collapsed, and text is capped at sensible maximum lengths. Output is HTML-escaped by Jinja2 autoescaping, PDF output is XML-escaped, and PostgREST search filters strip reserved characters before query construction.

**Screenshot – UI**
- Capture the **Profile edit page** after saving a value that contained extra spaces or special characters, showing the normalized saved value.
- Capture an **admin search results page** (Users, Security Logs, Audit, or Assessments) after searching with punctuation, showing that the search is handled safely.
- Optional: capture the **scan URL result** showing the normalized URL displayed by the system.

**Code: Text sanitization helpers** — `app/services/text.py`
```python
import re

# Control characters that should never reach storage or an HTML response.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_WHITESPACE = re.compile(r"\s+")

FIELD_LIMITS: dict[str, int] = {
    "first_name": 80,
    "middle_name": 80,
    "last_name": 80,
    "contact": 120,
    "region": 120,
    "province": 120,
    "city": 120,
    "barangay": 120,
    "street_address": 200,
}


def clean_text(value: str | None) -> str:
    """Strip control characters and collapse surrounding whitespace."""
    text = _CONTROL_CHARS.sub(" ", str(value or ""))
    return _WHITESPACE.sub(" ", text).strip()


def sanitize_text(value: str | None, max_length: int) -> str:
    """Return cleaned text capped at ``max_length`` characters."""
    return clean_text(value)[:max_length]
```

**Code: Model normalization** — `app/models/profile.py`
```python
from app.services.text import FIELD_LIMITS, sanitize_text


def _normalize(self) -> None:
    for field_name in (
        "first_name",
        "middle_name",
        "last_name",
        "contact",
        "region",
        "province",
        "city",
        "barangay",
        "street_address",
    ):
        value = getattr(self, field_name)
        if isinstance(value, str):
            value = sanitize_text(value, FIELD_LIMITS[field_name])
            setattr(self, field_name, value or None)

    if self.role:
        self.role = self.role.strip().lower()
```

**Code: Output escaping for PDFs** — `app/services/pdf_report.py`
```python
from xml.sax.saxutils import escape


def _text(value, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return escape(str(value))


def _paragraph(value, style: ParagraphStyle) -> Paragraph:
    return Paragraph(_text(value), style)
```

**Code: PostgREST search sanitization** — `app/services/assessment_store.py`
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

**Screenshot – Code**
- Capture `clean_text()`/`sanitize_text()`, `Profile._normalize()`, the PDF `_text()` escape helper, and one `_search_expression()` function.

**Placeholders**
```markdown
![Screenshot – UI: Normalized input and safe search](screenshots/04-input-sanitization-ui.png)
![Screenshot – Code: Sanitization helpers and output escaping](screenshots/04-input-sanitization-code.png)
```

---

## 5. SQL Injection Prevention

**Description:** DeceptiScan does not construct raw SQL from user input. All application data access goes through the Supabase PostgREST client using parameterized filters and payloads (`.eq()`, `.insert()`, `.update()`, `.rpc()`). Dynamic search expressions are stripped of reserved characters and length-capped. Database RLS adds a second layer of protection.

**Screenshot – UI**
- Capture an **admin search/filter screen** in action (Users, Security Logs, Audit Log, or Assessments) to show user search input being processed through the application.
- Optional: capture the **Security Logs** page showing filters and search.

**Code: Parameterized Supabase client** — `app/config/supabase.py`
```python
import os
from dotenv import load_dotenv
from supabase import create_client, Client

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
SUPABASE_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY")

if not SUPABASE_URL or not SUPABASE_KEY:
    raise RuntimeError("Supabase credentials are missing.")


def create_supabase_client(key: str | None = None) -> Client:
    """Create a fresh client."""
    return create_client(SUPABASE_URL, key or SUPABASE_KEY)


# Server-side data client. Prefer the service role key so trusted Flask
# handlers are not blocked by row level security; fall back to the public key.
supabase: Client = create_supabase_client(SUPABASE_SERVICE_KEY or SUPABASE_KEY)
```

**Code: Parameterized profile queries** — `app/models/profile.py`
```python
response = (
    _db(client)
    .table(TABLE)
    .select("*")
    .eq("id", str(profile_id))
    .limit(1)
    .execute()
)

response = (
    _db(client)
    .table(TABLE)
    .update(payload)
    .eq("id", str(profile_id))
    .execute()
)
```

**Code: Dynamic filter sanitization** — `app/services/security_store.py`
```python
_SEARCH_STRIP = re.compile(r"[%,()]")


def _search_expression(search: str) -> str | None:
    safe = _SEARCH_STRIP.sub(" ", search[:100]).strip()
    if not safe:
        return None
    pattern = f"%{safe}%"
    return (
        f"email.ilike.{pattern},"
        f"description.ilike.{pattern},"
        f"event_type.ilike.{pattern},"
        f"actor_name.ilike.{pattern},"
        f"ip_address.ilike.{pattern}"
    )
```

**Code: RLS as defense in depth** — `supabase/migrations/20261107070004_create_assessments.sql`
```sql
alter table public.assessments enable row level security;

revoke all on table public.assessments from anon;
grant select, insert, delete on table public.assessments to authenticated;

create policy "assessments_select_own_or_admin"
on public.assessments
for select
to authenticated
using (auth.uid() = user_id or public.is_admin());

create policy "assessments_insert_own_or_admin"
on public.assessments
for insert
to authenticated
with check (auth.uid() = user_id or public.is_admin());

create policy "assessments_delete_own_or_admin"
on public.assessments
for delete
to authenticated
using (auth.uid() = user_id or public.is_admin());
```

**Screenshot – Code**
- Capture the Supabase client setup, a `.eq()`/`.update()` query block, and `_search_expression()`.

**Placeholders**
```markdown
![Screenshot – UI: Search and filter processing](screenshots/05-sql-injection-prevention-ui.png)
![Screenshot – Code: Parameterized Supabase queries](screenshots/05-sql-injection-prevention-code.png)
```

---

## 6. Password Hashing

**Description:** DeceptiScan never stores plaintext passwords. Password values are forwarded only to Supabase Auth (GoTrue), which hashes them with bcrypt before storing them in `auth.users`. The application does not implement local password storage, password hashing, or password logging.

**Screenshot – UI**
- Capture the **Register page** password fields.
- Capture the **Login page** password field.
- Optional: capture the **Supabase Dashboard → Authentication → Users** list, showing that passwords are not exposed in the application.

**Code: Registration forwards the password to Supabase Auth** — `app/services/auth_service.py`
```python
def register_account(
    *,
    email: str,
    password: str,
    # ...
) -> RegistrationResult:
    """Create a Supabase Auth user and its profile.

    The plaintext password is only forwarded to Supabase Auth (GoTrue), which
    hashes it with bcrypt before storing it in ``auth.users``. DeceptiScan
    never persists or logs the password.
    """
    client = create_supabase_client()

    payload = _profile_payload(
        first_name=first_name,
        middle_name=middle_name,
        last_name=last_name,
        contact=contact,
        region=region,
        province=province,
        city=city,
        barangay=barangay,
        street_address=street_address,
    )

    try:
        response = client.auth.sign_up(
            {
                "email": email,
                "password": password,
                "options": {
                    "data": {
                        key: value
                        for key, value in payload.items()
                        if key != "role"
                    }
                },
            }
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc
```

**Code: Login verifies against the Supabase Auth hash** — `app/services/auth_service.py`
```python
def authenticate_account(*, email: str, password: str) -> AuthResult:
    """Sign in with email/password and return the matching active profile.

    Password verification happens inside Supabase Auth against the stored
    bcrypt hash; this app never hashes or stores credentials itself.
    """
    client = create_supabase_client()

    try:
        response = client.auth.sign_in_with_password(
            {"email": email, "password": password}
        )
    except Exception as exc:
        raise AccountError(_friendly_auth_error(exc)) from exc
```

**Screenshot – Code**
- Capture the `register_account()` docstring and `client.auth.sign_up(...)` block, plus the `authenticate_account()` docstring and `sign_in_with_password(...)` call.

**Placeholders**
```markdown
![Screenshot – UI: Password entry and Supabase Auth users](screenshots/06-password-hashing-ui.png)
![Screenshot – Code: Password forwarding to Supabase Auth](screenshots/06-password-hashing-code.png)
```

---

## 7. Rate Limiting

**Description:** Sign-in abuse is limited in two ways. The database records failed sign-ins per email and locks the account for 30 seconds after five failures within the attempt window. A per-client, in-memory sliding-window limiter also throttles sensitive endpoints (login, registration, MFA, scans, profile updates, admin actions, and PSGC lookups). Limited requests receive HTTP `429` with a `Retry-After` header.

**Screenshot – UI**
- Capture the **Login page** after repeated failed attempts, showing the "Too many failed sign-in attempts" message.
- Optional: capture the **Admin → Security Logs** page showing an `account_lockout` or critical alert event.
- Optional: capture the browser developer tools **Network** tab showing a `429` response with `Retry-After`.

**Code: Per-client sliding window** — `app/rate_limit.py`
```python
# endpoint -> (max requests, window in seconds)
RULES: dict[str, tuple[int, int]] = {
    "auth.login": (10, 60),
    "auth.register": (5, 300),
    "auth.complete_profile_submit": (5, 300),
    "auth.mfa_verify": (10, 300),
    "auth.mfa_cancel": (20, 60),
    "auth.logout": (20, 60),
    "dashboard.analyze_scan": (20, 60),
    "dashboard.update_user_role": (30, 60),
    "dashboard.archive_user": (30, 60),
    "dashboard.restore_user": (30, 60),
    "dashboard.security_acknowledge": (30, 60),
    "dashboard.security_disable_user": (30, 60),
    "dashboard.security_enable_user": (30, 60),
    "profile.save": (20, 60),
    "profile.save_avatar": (10, 300),
    "profile.delete_avatar": (10, 300),
    "profile.enroll_mfa": (10, 300),
    "profile.verify_mfa": (10, 300),
    "profile.disable_mfa_route": (10, 300),
    "profile.connect_google": (10, 300),
    "profile.disconnect_google": (10, 300),
    "address.regions": (120, 60),
    "address.provinces": (120, 60),
    "address.cities": (120, 60),
    "address.barangays": (120, 60),
}


def init_rate_limiting(app: Flask) -> None:
    @app.before_request
    def limit_sensitive_requests():
        if not app.config.get("RATE_LIMIT_ENABLED", True):
            return None

        endpoint = request.endpoint
        if not endpoint or endpoint == "static":
            return None

        rule = RULES.get(endpoint)
        if rule is None:
            return None

        limit, window = rule
        client = request.remote_addr or "unknown"
        key = (client, endpoint)
        now = time.monotonic()

        with _LOCK:
            bucket = _BUCKETS.get(key)
            if bucket is None:
                if len(_BUCKETS) >= _MAX_BUCKETS:
                    _prune(now, window)
                bucket = deque()
                _BUCKETS[key] = bucket

            cutoff = now - window
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(
                    1, math.ceil(bucket[0] + window - now)
                )
                return _too_many(retry_after)

            bucket.append(now)

        return None
```

**Code: Login cooldown response** — `app/routes/auth.py`
```python
def _cooldown_response(message, retry_after):
    response = make_response(
        _login_template(error=message, cooldown_remaining=retry_after)
    )
    response.status_code = 429
    response.headers["Retry-After"] = str(max(1, int(retry_after or 1)))
    response.headers["Cache-Control"] = "no-store"
    return response
```

**Code: Database-backed lockout** — `app/services/security_store.py`
```python
def check_login_cooldown(
    email: str, *, client: Client | None = None
) -> dict[str, Any]:
    """Return the cooldown state for an email address."""
    email = normalize_email(email)
    if not email:
        return {"locked": False, "retry_after": 0, "failed_count": 0}

    try:
        data = _rpc(
            "security_check_cooldown",
            {"p_email": email},
            client=client,
        )
    except Exception as exc:
        raise SecurityStoreError(_friendly_error(exc)) from exc

    return {
        "locked": bool(data.get("locked")),
        "retry_after": int(data.get("retry_after") or 0),
        "failed_count": int(data.get("failed_count") or 0),
    }
```

**Code: Lockout SQL** — `supabase/migrations/20261114000004_security_logs_lockout_only.sql`
```sql
    v_count := coalesce(v_count, 0) + 1;

    if v_count >= 5 then
        v_locked := v_now + interval '30 seconds';
        v_just_locked := true;
        v_retry := 30;
    else
        v_locked := null;
    end if;
```

**Screenshot – Code**
- Capture the `RULES` table and `limit_sensitive_requests()`, the `_cooldown_response()` helper, and the SQL threshold block.

**Placeholders**
```markdown
![Screenshot – UI: Login lockout and security log](screenshots/07-rate-limiting-ui.png)
![Screenshot – Code: Rate limiter and lockout RPCs](screenshots/07-rate-limiting-code.png)
```

---

## 8. HTTPS Encryption

**Description:** Production deployments enforce HTTPS. When `APP_ENV=production`, the application redirects insecure requests to HTTPS, sets HSTS on secure responses, and marks the session cookie `Secure`. `ProxyFix` can be enabled with `TRUST_PROXY=1` when TLS terminates at a reverse proxy. Certificate provisioning and TLS termination are handled by the deployment platform.

**Screenshot – UI**
- Capture the **browser address bar** showing the `https://` scheme and padlock icon for the deployed site.
- Capture **Browser DevTools → Application → Cookies** showing the session cookie with the `Secure`, `HttpOnly`, and `SameSite` flags.
- Optional: capture the **Network** tab showing the `Strict-Transport-Security` response header.

**Code: HTTPS enforcement and HSTS** — `app/security.py`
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

**Code: Proxy awareness** — `app/__init__.py`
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

**Code: HTTPS/session configuration** — `config.py`
```python
SESSION_COOKIE_SECURE = _env_bool(
    "SESSION_COOKIE_SECURE", is_production()
)
PREFERRED_URL_SCHEME = "https" if is_production() else "http"
FORCE_HTTPS = _env_bool("FORCE_HTTPS", is_production())
TRUST_PROXY = _env_bool("TRUST_PROXY", False)
```

**Screenshot – Code**
- Capture `enforce_https()`, the HSTS block in `apply_security_headers()`, the `ProxyFix` setup, and the HTTPS config flags.

**Placeholders**
```markdown
![Screenshot – UI: HTTPS padlock and secure cookie flags](screenshots/08-https-encryption-ui.png)
![Screenshot – Code: HTTPS enforcement and HSTS](screenshots/08-https-encryption-code.png)
```

---

## 9. Session Management

**Description:** Authenticated users receive a signed Flask session cookie named `deceptiscan_session`. The cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` in production. Sessions have a 30-day permanent lifetime when "remember me" is used, are cleared and repopulated on login to prevent fixation, and are destroyed on logout. CSRF tokens are bound to the session and required on state-changing requests.

**Screenshot – UI**
- Capture **Browser DevTools → Application → Cookies** showing the `deceptiscan_session` cookie and its flags.
- Capture the **Sign out confirmation dialog** in the dashboard top bar.
- Optional: capture the **Login page** with the "Remember me" option.

**Code: Session configuration** — `config.py` and `app/__init__.py`
```python
# config.py
SESSION_COOKIE_NAME = "deceptiscan_session"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = _env_bool(
    "SESSION_COOKIE_SECURE", is_production()
)
SESSION_REFRESH_EACH_REQUEST = True

# app/__init__.py
PERMANENT_SESSION_LIFETIME=timedelta(days=30),
SESSION_COOKIE_HTTPONLY=True,
SESSION_COOKIE_SAMESITE="Lax",
```

**Code: Session rotation on login/logout** — `app/routes/auth.py`
```python
# Successful password login
session.clear()
_store_auth_tokens(result)
session["user"] = session_user(result.profile, result.email)
session.permanent = bool(request.form.get("remember"))

# Successful MFA verification
session.clear()
_store_auth_tokens(result)
session["user"] = session_user(result.profile, result.email)
session.permanent = remember


@auth_bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
```

**Code: CSRF token bound to the session** — `app/security.py`
```python
SESSION_TOKEN_KEY = "_csrf_token"
FORM_FIELD_NAME = "csrf_token"
HEADER_NAMES = ("X-CSRFToken", "X-CSRF-Token")


def generate_csrf_token() -> str:
    """Return the session CSRF token, creating one when needed."""
    token = session.get(SESSION_TOKEN_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_TOKEN_KEY] = token
    return token


def _submitted_token() -> str | None:
    token = request.form.get(FORM_FIELD_NAME)
    if token:
        return token

    for header in HEADER_NAMES:
        token = request.headers.get(header)
        if token:
            return token

    return None


@app.before_request
def protect_from_csrf():
    if request.method in SAFE_METHODS:
        return None

    expected = session.get(SESSION_TOKEN_KEY)
    supplied = _submitted_token()

    if (
        not expected
        or not supplied
        or not hmac.compare_digest(str(expected), str(supplied))
    ):
        return _csrf_failure()

    return None
```

**Code: Sign-out form includes a CSRF token** — `app/templates/components/dashboard_topbar.html`
```html
<form method="post" action="{{ url_for('auth.logout') }}">
    {{ csrf_field() }}
    <button class="..." type="submit">Sign out</button>
</form>
```

**Screenshot – Code**
- Capture the session config flags, `session.clear()` login/logout blocks, and `generate_csrf_token()`/`protect_from_csrf()`.

**Placeholders**
```markdown
![Screenshot – UI: Session cookie flags and sign-out dialog](screenshots/09-session-management-ui.png)
![Screenshot – Code: Session configuration and CSRF](screenshots/09-session-management-code.png)
```

---

## 10. Error Handling

**Description:** Central error handlers return friendly, non-leaking HTML pages for browser requests and structured JSON for API requests. The system handles `400`, `401`, `403`, `404`, `405`, `413`, `429`, and `500` responses. Unexpected exceptions are logged server-side, while users see a generic message. Rate-limited responses include `Retry-After`, and uploads over the size limit receive a clear `413` message.

**Screenshot – UI**
- Capture the **custom 404 page** by visiting a non-existent path (for example, `/does-not-exist`).
- Optional: capture the **custom 500 page** in a staging environment.
- Optional: capture the **403/401 redirect behavior** by opening an admin page without signing in.

**Code: Central error handlers** — `app/errors.py`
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
            <a class="..." href="{{ url_for('main.home') }}">Back to home</a>
            {% if status_code == 401 %}
            <a class="..." href="{{ url_for('auth.login') }}">Sign in</a>
            {% endif %}
        </div>
    </div>
</section>
{% endblock %}
```

**Code: Route-level error handling example** — `app/routes/profile.py`
```python
try:
    profile = upload_avatar(client, profile, request.files.get("avatar"))
except AvatarError as exc:
    flash(str(exc), "error")
except Exception:
    current_app.logger.exception(
        "Could not upload avatar for profile %s", profile.id
    )
    flash(
        "Your profile picture could not be uploaded. Please try again.",
        "error",
    )
```

**Screenshot – Code**
- Capture `_MESSAGES`, `register_error_handlers()`, the shared error template, and one route-level `try/except` example.

**Placeholders**
```markdown
![Screenshot – UI: Custom 404/error page](screenshots/10-error-handling-ui.png)
![Screenshot – Code: Global error handlers](screenshots/10-error-handling-code.png)
```

---

## Screenshot Naming Guide

| # | Function | UI File | Code File |
|---|---|---|---|
| 1 | User Authentication | `01-user-authentication-ui.png` | `01-user-authentication-code.png` |
| 2 | Role-Based Access Control | `02-rbac-ui.png` | `02-rbac-code.png` |
| 3 | Input Validation | `03-input-validation-ui.png` | `03-input-validation-code.png` |
| 4 | Input Sanitization | `04-input-sanitization-ui.png` | `04-input-sanitization-code.png` |
| 5 | SQL Injection Prevention | `05-sql-injection-prevention-ui.png` | `05-sql-injection-prevention-code.png` |
| 6 | Password Hashing | `06-password-hashing-ui.png` | `06-password-hashing-code.png` |
| 7 | Rate Limiting | `07-rate-limiting-ui.png` | `07-rate-limiting-code.png` |
| 8 | HTTPS Encryption | `08-https-encryption-ui.png` | `08-https-encryption-code.png` |
| 9 | Session Management | `09-session-management-ui.png` | `09-session-management-code.png` |
| 10 | Error Handling | `10-error-handling-ui.png` | `10-error-handling-code.png` |
