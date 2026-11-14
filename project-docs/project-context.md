# DeceptiScan — Project Context

## Overview

DeceptiScan is a Flask web application that inspects domains and URLs for
lookalike patterns, phishing cues, and structural red flags, then explains the
risk in plain language. It ships a public marketing/landing page with a
client-side heuristic preview, plus an authenticated workspace with role-based
dashboards for analysts and administrators.

The project combines a functional authentication/profile backend, a server-side
URL scan API, and dashboard surfaces. The landing page has a browser-only
heuristic preview; the signed-in New Scan page (`/scan`) calls a Flask scan
service that combines URL parsing, regex heuristics, tldextract, dnspython,
HTTP inspection, and the optional VirusTotal API.

## Tech Stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3, Flask 3.1.3 |
| Templates | Jinja2 3.1.6 |
| Auth + data | Supabase 2.34.1 (`supabase-py`, `supabase_auth`) |
| Config | `python-dotenv` |
| Scanning | `urllib.parse`, `re`, `tldextract`, `dnspython`, `requests`, VirusTotal API |
| Assessment history | Supabase Postgres (`public.assessments`) |
| PDF reports | ReportLab 5.1.0 |
| Styling | Tailwind CSS 4.3.4 (`@tailwindcss/cli`) |
| Frontend | Vanilla JavaScript in `app/static/js` |
| Database | Supabase Postgres with RLS + triggers |

Runtime Python dependencies are pinned in `requirements.txt`. Front-end build
tooling lives in `package.json`.

## Repository Layout

```
deceptiscan/
├── app/
│   ├── __init__.py            # create_app() factory + blueprint registration
│   ├── config/supabase.py     # Supabase clients (public + service role)
│   ├── models/profile.py      # Profile domain object + query helpers
│   ├── routes/
│   │   ├── main.py            # GET /
│   │   ├── auth.py            # login, register, Google OAuth, logout
│   │   ├── address.py         # PSGC JSON proxy endpoints
│   │   ├── dashboard.py       # role-based dashboard routing
│   │   └── profile.py         # signed-in user's profile CRUD page
│   ├── services/
│   │   ├── auth_service.py      # Supabase Auth orchestration
│   │   ├── avatar_service.py    # profile picture storage (Supabase Storage)
│   │   ├── profile_service.py   # validation + session user payload
│   │   ├── psgc.py              # cached Philippine address lookups
│   │   ├── scan_service.py      # URL scan engine (DNS/HTTP/VirusTotal)
│   │   ├── assessment_store.py  # Supabase assessment history + stats
│   │   ├── audit_store.py       # Supabase admin audit trail
│   │   └── pdf_report.py        # ReportLab PDF generation
│   ├── static/
│   │   ├── css/{output.css, sidebar.css}
│   │   ├── src/input.css      # Tailwind entry point
│   │   ├── js/{home,auth,address,dashboard,scan}.js
│   │   └── images/DS-Logo.png
│   └── templates/
│       ├── base.html          # public site shell
│       ├── layouts/{auth,dashboard}.html
│       ├── components/{navbar,footer,dashboard_topbar,sidebar}.html
│       ├── pages/home.html
│       ├── auth/{login,register,complete_profile,_google_button}.html
│       ├── admin/{dashboard,users,scan,assessments,insights}.html
│       ├── analyst/{dashboard,scan,assessments,insights}.html
│       └── profile/edit.html
├── instance/                  # SQLite assessment DB (gitignored)
├── supabase/
│   ├── config.toml
│   └── migrations/
│       ├── 20261107070002_create_profiles.sql
│       ├── 20261107070003_create_profile_on_signup.sql
│       ├── 20261107070004_create_assessments.sql
│       ├── 20261114000001_admin_user_emails.sql
│       ├── 20261114000002_create_audit_logs.sql
│       └── 20261114000006_create_profile_avatars.sql
├── project-docs/              # this documentation set
├── app.py / run.py            # entry points
├── config.py                  # Flask Config object
├── requirements.txt
├── package.json
└── .env                       # local secrets (gitignored)
```

## Application Architecture

- **Application factory** — `app/__init__.py:create_app()` builds the Flask app,
  loads configuration, and registers five blueprints: `main`, `auth`,
  `address`, `dashboard`, `profile`.
- **Session model** — Authentication state is stored in Flask's signed cookie
  session. `session["user"]` holds a serializable dict (`id`, `name`, `email`,
  `initials`, `avatar_url`, `role`, `role_label`) built by
  `app/services/profile_service.py:session_user()`. Supabase access/refresh
  tokens are also stored in the session and restored per request by
  `supabase_for_session()`.
- **Supabase clients** — `app/config/supabase.py` exposes:
  - `create_supabase_client()` for fresh per-request clients.
  - `supabase` shared server-side client using `SUPABASE_SERVICE_KEY` when
    present, otherwise the public key.
- **Auth service** — `app/services/auth_service.py` handles email/password
  sign-up and sign-in, Google OAuth (PKCE with a Flask-session-backed storage
  adapter), profile auto-creation fallbacks, archived-account rejection, and
  friendly error mapping.
- **Profile model** — `app/models/profile.py` is a thin domain object around the
  `public.profiles` table with validation, `create/get/list_all/update/save`,
  hard-delete, and archive/restore helpers. Database RLS and triggers remain the
  source of truth for authorization. Login emails stay in `auth.users` and are
  read through the admin-only `admin_user_emails()` RPC (no duplication).
- **Admin user management** — `app/routes/dashboard.py` exposes `/admin/users`
  plus role/archive/restore POST endpoints. The directory loads all profiles
  through the admin's session client, joins login emails from `auth.users` and
  per-user assessment counts, and applies server-side search, role/status
  filters, and pagination. Guard rails block self role changes, self-archiving,
  and removing the last active admin.
- **Admin audit log** — `/admin/audit` renders the `public.audit_logs` trail
  with server-side search, category filters, and pagination through
  `app/services/audit_store.py`. The admin overview shows a recent-event panel
  with a shortcut to the full log.
- **Admin analysis views** — admins have dedicated `/admin/scan`,
  `/admin/assessments`, and `/admin/insights` pages with templates under
  `app/templates/admin/`. They reuse the scan engine and aggregate workspace
  data; the assessment history also resolves each row's owner from profiles and
  mirrored auth emails.
- **PSGC service** — `app/services/psgc.py` proxies the public PSGC API
  (`https://psgc.gitlab.io/api`) with an in-memory TTL cache for cascading
  region → province → city → barangay selects.
- **Scan service** — `app/services/scan_service.py` normalizes the URL with
  `urllib.parse`, runs regex heuristics with `re`, splits domains with
  `tldextract`, resolves records with `dnspython`, inspects the page and
  redirects with `requests`, and optionally cross-checks VirusTotal. It refuses
  private/loopback/reserved targets (SSRF guard) and returns a weighted,
  explainable risk score as JSON.
- **Assessment store** — `app/services/assessment_store.py` persists each scan
  in the Supabase `public.assessments` table using a client authenticated with
  the current user's session, so row level security scopes reads/writes. It
  powers the Overview metrics, Recent Assessments list, Risk Insights
  aggregates, and PDF exports. Admins can aggregate across all users. Apply
  `supabase/migrations/20261107070004_create_assessments.sql` before first use.
- **Audit store** — `app/services/audit_store.py` appends role, account,
  assessment, export, and system events to `public.audit_logs`. Writes use the
  signed-in user's session; only active administrators can read the trail.
  Apply `supabase/migrations/20261114000002_create_audit_logs.sql` before
  first use.
- **PDF reports** — `app/services/pdf_report.py` builds assessment and insights
  PDFs with ReportLab (Arial/DejaVu when available, Helvetica fallback).

## Routes

| Method | Path | Handler | Purpose |
| --- | --- | --- | --- |
| GET | `/` | `main.home` | Public landing page |
| GET/POST | `/login` | `auth.login` | Email/password + Google sign-in |
| GET/POST | `/register` | `auth.register` | Account registration |
| GET | `/auth/google` | `auth.google_login` | Start Google OAuth |
| GET | `/auth/callback` | `auth.oauth_callback` | OAuth code exchange |
| GET/POST | `/register/complete` | `auth.complete_profile*` | Collect missing Google profile fields |
| GET/POST | `/logout` | `auth.logout` | Clear session |
| GET | `/address/regions` | `address.regions` | PSGC regions |
| GET | `/address/provinces` | `address.provinces` | PSGC provinces/independent cities |
| GET | `/address/cities` | `address.cities` | PSGC cities/municipalities |
| GET | `/address/barangays` | `address.barangays` | PSGC barangays |
| GET | `/dashboard` | `dashboard.index` | Redirect by role |
| GET | `/scan` | `dashboard.scan` | Analyst New Scan page (admins redirect to `/admin/scan`) |
| POST | `/scan/analyze` | `dashboard.analyze_scan` | Run and persist a URL scan, returns JSON |
| GET | `/analyst/dashboard` | `dashboard.analyst` | Overview with live metrics (admins redirected) |
| GET | `/analyst/assessments` | `dashboard.assessments` | Analyst assessment history with risk filters (admins redirected) |
| GET | `/analyst/insights` | `dashboard.insights` | Analyst risk insights (admins redirected) |
| GET | `/admin/dashboard` | `dashboard.admin` | Admin console (analysts redirected) |
| GET | `/admin/scan` | `dashboard.admin_scan` | Admin New Scan page with recent workspace scans |
| GET | `/admin/assessments` | `dashboard.admin_assessments` | Workspace-wide assessment history with owners |
| GET | `/admin/insights` | `dashboard.admin_insights` | Workspace-wide risk insights |
| GET | `/admin/audit` | `dashboard.audit_log` | Audit trail with search/filter/pagination |
| GET | `/assessments/<id>/export.pdf` | `dashboard.assessment_export` | PDF report for one assessment |
| GET | `/insights/export.pdf` | `dashboard.insights_export` | PDF risk insights report |
| GET | `/admin/users` | `dashboard.users` | Live user directory with search/filter/pagination |
| POST | `/admin/users/<id>/role` | `dashboard.update_user_role` | Change a user's role |
| POST | `/admin/users/<id>/archive` | `dashboard.archive_user` | Archive (soft-delete) an account |
| POST | `/admin/users/<id>/restore` | `dashboard.restore_user` | Restore an archived account |
| GET/POST | `/profile/` | `profile.edit` / `profile.save` | View/update own profile |

## Data Model (`public.profiles`)

One row per authenticated user, keyed to `auth.users.id`.

Key columns: `id`, `role` (`analyst` | `admin`), `first_name`, `middle_name`,
`last_name`, `contact`, `region`, `province`, `city`, `barangay`,
`street_address`, `is_archived`, `created_at`.

Login emails are not duplicated here. The admin directory reads them from
`auth.users` through `public.admin_user_emails()`
(`20261114000001_admin_user_emails.sql`), a `SECURITY DEFINER` function that
returns rows only to active administrators.

Security enforced in `20261107070002_create_profiles.sql`:

- RLS: users read/insert/update only their own row; admins can manage all rows;
  only admins can hard-delete.
- `is_admin()` helper (`SECURITY DEFINER`) avoids recursive RLS lookups.
- `enforce_profile_privileges()` trigger prevents non-admins from changing
  `role` or `is_archived`, and blocks assigning non-analyst roles.
- `handle_new_user()` trigger (`20261107070003_...`) auto-creates a profile from
  sign-up metadata so accounts work even when email confirmation is enabled.

## Authentication Flows

1. **Email/password registration** — Form validates names, contact, complete
   address, email, password (≥ 8 chars), and terms. `register_account()` calls
   Supabase `sign_up` with profile fields as metadata; the signup trigger creates
   the profile. If confirmation is disabled, the client's JWT creates/reads the
   profile directly, with a service-role fallback.
2. **Email/password login** — `authenticate_account()` signs in, loads the
   profile, rejects archived accounts, and stores tokens + user payload.
3. **Google OAuth** — PKCE flow starts via Supabase; the callback exchanges the
   code. Existing users are signed in. New users without address/contact data
   are routed to `/register/complete` to finish their profile. Pending OAuth
   state is held in an in-process dict with a 15-minute TTL.
4. **Logout** — Clears the Flask session.

## Setup / Local Development

1. Create and activate a virtual environment, then install requirements:
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. Install front-end tooling and build CSS:
   ```powershell
   npm install
   npm run build:css      # or: npm run watch:css
   ```
3. Create `.env` with Supabase credentials:
   ```
   SUPABASE_URL=...
   SUPABASE_KEY=...
   SUPABASE_SERVICE_KEY=...   # optional but recommended for server-side fallbacks
   VIRUSTOTAL_API_KEY=...     # optional; enables VirusTotal intelligence
   SECRET_KEY=...
   OAUTH_REDIRECT_URL=...     # optional; defaults to the local callback URL
   ```
4. Apply the Supabase migrations in `supabase/migrations` (`supabase db push`
   or run the SQL in the Supabase SQL editor). The assessments feature requires
   `20261107070004_create_assessments.sql`.
5. Run the app:
   ```powershell
   python run.py    # http://127.0.0.1:5000
   ```

## Environment Variables

| Variable | Required | Purpose |
| --- | --- | --- |
| `SUPABASE_URL` | Yes | Supabase project URL |
| `SUPABASE_KEY` | Yes | Supabase anon/public key |
| `SUPABASE_SERVICE_KEY` | No | Service-role key for trusted server-side writes |
| `VIRUSTOTAL_API_KEY` | No | Enables VirusTotal lookups on the scan API |
| `SECRET_KEY` | No (dev default) | Flask session signing |
| `OAUTH_REDIRECT_URL` | No | Explicit Google OAuth redirect target |
| `PSGC_API_BASE_URL` | No | Override PSGC API base |
| `PSGC_CACHE_TTL` | No | PSGC cache TTL in seconds (default 86400) |
| `PSGC_TIMEOUT` | No | PSGC request timeout (default 10s) |


## Conventions

- Keep database authorization in Supabase (RLS + triggers); Python validation is
  only early feedback.
- Templates are Jinja2 with Tailwind utility classes; shared UI lives in
  `app/templates/components/`.
- Dashboards share `layouts/dashboard.html` and the single global
  `components/sidebar.html`, which adapts links to `user.role`.
- JavaScript is plain ES5/ES2015 IIFE modules in `app/static/js`.
