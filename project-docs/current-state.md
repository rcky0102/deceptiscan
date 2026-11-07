# DeceptiScan — Current State

_Last updated: 2026-11-07 (branch: `rocky`)_

## Summary

The application has a working authentication and profile backend backed by
Supabase, a complete public landing page, role-based dashboards (analyst and
admin), and a functional server-side URL scan API exposed through the New Scan
page. Dashboard metrics remain static sample data. The scan API combines URL
parsing, regex heuristics, tldextract, dnspython, HTTP inspection, and optional
VirusTotal intelligence.

## What Works

### Authentication & Accounts
- Email/password registration with server-side validation (names, contact,
  complete PSGC address, email, password ≥ 8 chars, terms acceptance).
- Email/password sign-in with friendly error messages and archived-account
  rejection.
- Google OAuth (PKCE) with new-user profile completion flow.
- Profile auto-creation on sign-up via Supabase trigger, with service-role
  fallbacks.
- Session-based auth storing Supabase tokens and a serializable user payload.
- Logout clears the session.

### Profile Management
- Signed-in users can view and update their own profile at `/profile/`.
- Validation shared between registration and profile editing.
- Reads/writes flow through a session-scoped Supabase client, so RLS applies.

### Address (PSGC)
- Cascading region → province → city → barangay selects on registration and
  profile forms.
- JSON proxy endpoints (`/address/*`) with in-memory TTL caching.
- Handles the NCR (no province level) and independent cities.

### Dashboards & Navigation
- `/dashboard` routes users to the admin or analyst dashboard by role.
- Analyst and admin routes are guarded against cross-role access.
- Responsive, collapsible sidebar with desktop rail mode and mobile drawer,
  persisted in `localStorage`.
- A single global sidebar (`components/sidebar.html`) is now shared by both
  roles. It shows common links (Overview, New scan, Back to site) plus
  role-specific links:
  - Admin: User management, System health, Audit log.
  - Analyst: Recent assessments, Risk insights.
- Top bar with contextual search (users vs. assessments), user menu, and logout
  confirmation dialog.

### Public Site
- Landing page with overview, detection, "how it works", risk tiers, and a
  client-side heuristic scan preview (no network requests).
- Responsive navigation and scroll interactions.

### Tooling
- Tailwind CSS v4 build pipeline (`npm run build:css`, `npm run watch:css`).
- Supabase migrations for the `profiles` table, RLS policies, privilege guard
  trigger, and signup profile trigger.

## Demo / Static Content (Not Yet Backed by Data)

- All dashboard metrics (assessment counts, risk distribution, system health,
  audit log entries) are hard-coded sample values.
- Admin "User management" table is static demo data; there is no CRUD UI wired
  to `Profile.list_all()` / `Profile.update()`.
- Analyst "Recent assessments", "Risk insights", and "Top signal categories" are
  static.
- Landing page scan produces a client-side preview only; results are not
  persisted or sent to a backend.
- New Scan results are not yet saved to an assessments table or shown in
  dashboard history.

## Known Gaps & Risks

- **Scan persistence** — the scan API works, but results are not stored and
  dashboard history remains static.
- **VirusTotal key** — lookups are skipped unless `VIRUSTOTAL_API_KEY` is set.
- **SSRF** — the scan API blocks private/loopback/reserved targets and validates
  redirects; review if you deploy behind unusual network topologies.
- **No automated tests** — no test suite or test runner configured.
- **CSRF** — forms do not use Flask-WTF/CSRF tokens.
- **Rate limiting** — no protection on auth or address endpoints.
- **Pending OAuth storage** — `_pending_oauth` is an in-process dict; it will not
  survive multiple workers or process restarts.
- **Admin functions** — role changes, archive/restore, and user management are
  available in the model/DB but not exposed in the UI.
- **Dashboard anchors** — role-specific anchors assume the matching dashboard
  sections exist; keep section IDs in sync when changing layouts.
- **Encoding** — some template titles/comments display UTF-8 dash characters
  oddly in certain terminals (cosmetic).

## Recent Change (Uncommitted)

Global sidebar consolidation:

- Added `app/templates/components/sidebar.html` — one role-aware sidebar.
- Updated `app/templates/layouts/dashboard.html` to include the single
  component instead of branching by role.
- Deleted `app/templates/admin/sidebar.html` and
  `app/templates/analyst/sidebar.html`.
- Added `id="overview"` to the analyst dashboard header for anchor navigation.
- `app/static/css/sidebar.css` has local modifications (see `git diff`).

Both dashboard templates render successfully with the shared sidebar.

## Suggested Next Steps

1. Wire the admin user directory to the `Profile` model (list, search, role
   change, archive/restore).
2. Build a server-side scan API and persist assessment history; replace demo
   dashboard data with real queries.
3. Add a test suite (pytest + Flask test client) covering auth, RBAC, profile,
   and PSGC endpoints.
4. Add CSRF protection (Flask-WTF) to all state-changing forms.
5. Move pending OAuth state to a durable/shared store (e.g., Redis or a signed
   token) for multi-worker deployments.
6. Add rate limiting and security headers.
7. Document Supabase email/SMTP and OAuth redirect configuration for each
   environment.
