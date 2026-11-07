# Changelog

All notable changes to DeceptiScan are documented here. The project follows a
lightweight, commit-oriented history rather than strict semantic versioning.

## Unreleased (branch `rocky`)

### Added
- New Scan page (`app/templates/analyst/scan.html`) reachable from the global
  sidebar at `/scan`.
- Server-side scan service (`app/services/scan_service.py`) using `urllib.parse`,
  `re`, `tldextract`, `dnspython`, `requests`, and the optional VirusTotal API.
- `POST /scan/analyze` JSON endpoint with SSRF protections (private, loopback,
  and reserved targets are refused; redirect hops are validated).
- DNS, HTTP response, and VirusTotal intelligence panels on the scan page.
- Supabase assessment store (`app/services/assessment_store.py`) that persists
  every scan to `public.assessments`; powers history and aggregates.
- Migration `20261107070004_create_assessments.sql` with RLS (owners + admins)
  and indexes on user, date, and risk level.
- Live analyst Overview, Recent Assessments (`/analyst/assessments`), and Risk
  Insights (`/analyst/insights`) pages.
- ReportLab PDF reports for individual assessments
  (`/assessments/<id>/export.pdf`) and risk insights (`/insights/export.pdf`),
  with export actions on the New Scan and Risk Insights pages.
- New dependencies: `tldextract`, `dnspython`, `requests`, and `reportlab`.

### Changed
- Consolidated the admin and analyst sidebars into a single global component
  (`app/templates/components/sidebar.html`) with per-page active states.
- `layouts/dashboard.html` now includes the shared sidebar instead of branching
  by role.
- Analyst Overview metrics, risk distribution, recent assessments, and top
  signals are now computed from stored assessments.
- Sidebar "Recent assessments" and "Risk insights" now open dedicated pages
  instead of scrolling to dashboard sections.

### Removed
- `app/templates/admin/sidebar.html`
- `app/templates/analyst/sidebar.html`

## 2026-11-07

### 4ebc5cf — Collapsible sidebar
- Added desktop collapse/rail mode with `localStorage` persistence applied
  before first paint.
- Added mobile drawer with overlay, close button, and Escape-to-close.
- Added `app/static/css/sidebar.css` transitions and reduced-motion handling.

### 73ff177 — Profile
- Added the signed-in user profile page (`/profile/`, GET/POST).
- Added shared profile validation and session-user helpers
  (`app/services/profile_service.py`).
- Added `Profile` model with validation, create/get/list/update/delete, and
  archive/restore helpers.
- Added Supabase migrations for `public.profiles`, RLS policies, the
  `is_admin()` helper, and the privilege-guard trigger.
- Added profile edit template and updated dashboard user menu to link to it.

### cac6945 — Authentication: Google account integration
- Added Google OAuth via Supabase PKCE.
- Added a Flask-session-backed PKCE storage adapter.
- Added profile completion flow (`/register/complete`) for new Google users
  missing address/contact data.
- Added signup trigger migration to auto-create profiles from auth metadata.

### 9398d8e — Authentication
- Added email/password registration and sign-in backed by Supabase Auth.
- Added login, register, and Google button templates and auth layout.
- Added friendly auth error mapping, archived-account rejection, and
  session token handling.
- Added PSGC address service and `/address/*` JSON endpoints feeding cascading
  registration selects.

## 2026-11-04

### 02bfabb — Static designs (1)
- Expanded static design work for the public site and dashboard surfaces.

### 3b09cc5 — Static designs
- Added static page designs, layouts, and shared components (navbar, footer,
  dashboard top bar).

## 2026-11-04

### 609b796 — Initial commit
- Project scaffold: Flask app factory, configuration, Tailwind setup, base
  templates, and static asset structure.
