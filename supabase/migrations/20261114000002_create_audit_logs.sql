-- ============================================================================
-- public.audit_logs
-- Append-only audit trail for administrative and workspace activity.
-- ============================================================================

create table if not exists public.audit_logs (
    id          uuid primary key default gen_random_uuid(),
    actor_id    uuid references auth.users (id) on delete set null,
    actor_name  text not null default 'System',
    action      text not null,
    category    text not null default 'system',
    description text not null,
    target_id   uuid,
    target_name text,
    metadata    jsonb not null default '{}'::jsonb,
    created_at  timestamptz not null default now(),

    constraint audit_logs_action_not_blank
        check (btrim(action) <> ''),
    constraint audit_logs_description_not_blank
        check (btrim(description) <> ''),
    constraint audit_logs_category_check
        check (category in ('role', 'account', 'assessment', 'export', 'system'))
);

comment on table public.audit_logs is
    'Append-only trail of administrative actions, scans, and exports.';
comment on column public.audit_logs.actor_id is
    'The user who performed the action.';
comment on column public.audit_logs.category is
    'Event group: role, account, assessment, export, or system.';
comment on column public.audit_logs.target_id is
    'Optional id of the profile or assessment affected by the event.';

create index if not exists audit_logs_created_idx
    on public.audit_logs (created_at desc);
create index if not exists audit_logs_actor_created_idx
    on public.audit_logs (actor_id, created_at desc);
create index if not exists audit_logs_category_idx
    on public.audit_logs (category);

-- ----------------------------------------------------------------------------
-- Row level security
-- ----------------------------------------------------------------------------
alter table public.audit_logs enable row level security;

revoke all on table public.audit_logs from anon;
grant select, insert on table public.audit_logs to authenticated;
grant all on table public.audit_logs to service_role;

-- Only active administrators can read the audit trail.
drop policy if exists "audit_logs_select_admin" on public.audit_logs;
create policy "audit_logs_select_admin"
on public.audit_logs
for select
to authenticated
using (public.is_admin());

-- Users can append events for their own activity. The shared server-side
-- client uses the service role and therefore bypasses RLS when needed.
drop policy if exists "audit_logs_insert_self" on public.audit_logs;
create policy "audit_logs_insert_self"
on public.audit_logs
for insert
to authenticated
with check (actor_id = auth.uid());

-- Audit rows are immutable: no update or delete policies are defined.
