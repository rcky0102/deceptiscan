# DeceptiScan — Current State

_Last updated: 2026-11-14 (branch: `rocky`)_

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
- Users can upload or remove a profile picture (PNG, JPG, WEBP, or GIF up to
  10 MB) stored in the public Supabase Storage `avatars` bucket. Avatars are
  shown on the profile page, top bar, and admin user lists.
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
- A single global sidebar (`components/sidebar.html`) is shared by both roles
  with active-state highlighting. Common links: Overview, New scan, Recent
  assessments, Risk insights, Back to site. Role-specific:
  - Admin: User management, System health, Audit log.
  - Analyst: no extra admin console links.
- Top bar with contextual titles/search, user menu, and logout dialog.

### Admin Analysis Views
- Dedicated admin templates under `app/templates/admin/` for New scan, Recent
  assessments, and Risk insights.
- `/admin/scan` runs the same scan engine and lists the latest workspace scans.
- `/admin/assessments` shows every user's assessments with an owner column,
  risk filters, the top-bar search, and PDF exports.
- `/admin/insights` aggregates workspace-wide risk distribution, 7-day activity,
  VirusTotal flags, and top signals with a PDF export.
- Analyst URLs redirect admins to the matching `/admin/*` pages (and vice
  versa), keeping each role on its own template set.

### Admin User Management
- `/admin/users` lists every profile (active and archived) from
  `public.profiles`, including email, role, status, join date, scan count, and
  last scan activity.
- Server-side search (name, email, contact, role), role filter, status filter,
  and pagination.
- Admins can promote/demote analysts and archive or restore accounts. Actions
  are persisted through the admin's session-scoped Supabase client, so RLS and
  the privilege-guard trigger still apply.
- Guard rails prevent self role changes, self-archiving, and removing the last
  active administrator.
- The admin overview now shows live user/analyst totals, recent accounts, and a
  link to the full directory.
- Login emails are read from `auth.users` through the admin-only
  `admin_user_emails()` RPC (migration
  `20261114000001_admin_user_emails.sql`), so they are not duplicated in
  `profiles`.

### Admin Audit Log
- Administrative activity is recorded to `public.audit_logs` (migration
  `20261114000002_create_audit_logs.sql`): role changes, archive/restore,
  scans, and PDF exports.
- The admin overview audit panel renders recent events from the table, with
  live category badges, timestamps, and an empty/error state.
- The full audit trail lives at `/admin/audit` with search, category filters,
  and pagination; the sidebar Audit log link opens it.
- RLS lets only active administrators read the trail; authenticated users can
  append events for their own activity.

### Analyst Overview (live)
- Metrics, risk distribution, recent assessments, and top signal categories are
  computed from stored assessments (no longer hard-coded).
- Empty states guide the user to run their first scan.

### Recent Assessments
- Full scan history at `/analyst/assessments` with risk-level filters and the
  top-bar search.
- Each row links to a downloadable PDF report.

### Risk Insights
- `/analyst/insights` aggregates total/average score, risk mix, VirusTotal
  flags, 7-day activity, and top signal categories.
- One-click PDF export of the insights report.

### Assessment Persistence & PDF
- Every completed scan is saved to Supabase (`public.assessments`) using the
  signed-in user's session, so RLS scopes each analyst to their own rows.
- Requires applying
  `supabase/migrations/20261107070004_create_assessments.sql` once.
- New Scan results expose an "Export PDF" action once saved.
- ReportLab generates per-assessment and insights PDFs.
- If the table is missing or the session cannot be restored, pages show an
  "Assessment storage unavailable" banner instead of failing.

### Public Site
- Landing page with overview, detection, "how it works", risk tiers, and a
  client-side heuristic scan preview (no network requests).
- Responsive navigation and scroll interactions.

### Tooling
- Tailwind CSS v4 build pipeline (`npm run build:css`, `npm run watch:css`).
- Supabase migrations for the `profiles` table, RLS policies, privilege guard
  trigger, and signup profile trigger.

## Demo / Static Content (Not Yet Backed by Data)

- Admin "System health" remains hard-coded sample values. The user directory,
  actions, and audit log are live.
- Landing page scan produces a client-side preview only; results are not
  persisted or sent to a backend (use the signed-in New Scan page for real,
  stored scans).

## Known Gaps & Risks

- **Supabase migration required** — assessment pages need the
  `public.assessments` migration applied and a valid user session (tokens) so
  RLS allows reads/writes. The admin directory also needs
  `20261114000001_admin_user_emails.sql` for login emails, and the audit panel
  needs `20261114000002_create_audit_logs.sql`.
- **VirusTotal key** — lookups are skipped unless `VIRUSTOTAL_API_KEY` is set.
- **SSRF** — the scan API blocks private/loopback/reserved targets and validates
  redirects; review if you deploy behind unusual network topologies.
- **No automated tests** — no test suite or test runner configured.
- **CSRF** — forms do not use Flask-WTF/CSRF tokens.
- **Rate limiting** — no protection on auth or address endpoints.
- **Pending OAuth storage** — `_pending_oauth` is an in-process dict; it will not
  survive multiple workers or process restarts.
- **Dashboard anchors** — role-specific anchors assume the matching dashboard
  sections exist; keep section IDs in sync when changing layouts.
- **Encoding** — some template titles/comments display UTF-8 dash characters
  oddly in certain terminals (cosmetic).

## Recent Changes (Uncommitted)

- Admin user management at `/admin/users`: live directory, search, filters,
  pagination, role changes, archiving, and restoring.
- Admin overview metrics and recent user table now read live data.
- Admin-only `admin_user_emails()` RPC so the directory reads login emails from
  `auth.users` without duplicating them in `profiles`.
- Admin audit trail in `public.audit_logs`; the overview audit panel now reads
  live role changes, archive/restore, scans, and exports.
- Dedicated `/admin/audit` page with search, category filters, and pagination.
- Admin sidebar now places User management directly after Overview.
- Global sidebar consolidation with active states per page.
- New Scan page backed by the Python scan API, with persisted results.
- Live Overview, Recent Assessments, and Risk Insights pages for analysts.
- PDF export for individual assessments and the insights report (ReportLab).
- Supabase-backed assessment store (`public.assessments` migration).

## Suggested Next Steps

1. Apply the audit-log, assessments, and admin-user-emails migrations in each
   Supabase environment (`supabase db push` or the SQL editor).
2. Add a test suite (pytest + Flask test client) covering auth, RBAC, profile,
   admin user management, audits, scans, assessments, and PDF export.
3. Add CSRF protection (Flask-WTF) to all state-changing forms.
4. Move pending OAuth state to a durable/shared store (e.g., Redis or a signed
   token) for multi-worker deployments.
5. Add rate limiting and security headers.
6. Document Supabase email/SMTP and OAuth redirect configuration for each
   environment.
