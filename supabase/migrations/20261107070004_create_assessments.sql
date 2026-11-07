-- ============================================================================
-- public.assessments
-- One row per URL scan, owned by the analyst who ran it.
-- ============================================================================

create table if not exists public.assessments (
    id                uuid primary key default gen_random_uuid(),
    user_id           uuid not null default auth.uid() references auth.users (id) on delete cascade,
    url               text not null,
    normalized_url    text,
    registered_domain text,
    host              text,
    score             integer not null default 0,
    level             text not null default 'low',
    risk_count        integer not null default 0,
    signals           jsonb not null default '[]'::jsonb,
    checks            jsonb not null default '[]'::jsonb,
    dns               jsonb not null default '{}'::jsonb,
    http              jsonb not null default '{}'::jsonb,
    virustotal        jsonb not null default '{}'::jsonb,
    created_at        timestamptz not null default now(),

    constraint assessments_score_check check (score between 0 and 100),
    constraint assessments_level_check check (level in ('high', 'medium', 'low'))
);

comment on table public.assessments is
    'URL scan results (domain/URL plus heuristic, DNS, HTTP, and VirusTotal findings).';
comment on column public.assessments.user_id is
    'The analyst who ran the scan.';
comment on column public.assessments.level is
    'Aggregated risk level: high, medium, or low.';

create index if not exists assessments_user_created_idx
    on public.assessments (user_id, created_at desc);
create index if not exists assessments_created_idx
    on public.assessments (created_at desc);
create index if not exists assessments_level_idx
    on public.assessments (level);

-- ----------------------------------------------------------------------------
-- Row level security
-- ----------------------------------------------------------------------------
alter table public.assessments enable row level security;

revoke all on table public.assessments from anon;
grant select, insert, delete on table public.assessments to authenticated;

-- Owners can read their own assessments; admins can read every assessment.
drop policy if exists "assessments_select_own_or_admin" on public.assessments;
create policy "assessments_select_own_or_admin"
on public.assessments
for select
to authenticated
using (auth.uid() = user_id or public.is_admin());

-- Owners can insert their own assessments; admins can insert for anyone.
drop policy if exists "assessments_insert_own_or_admin" on public.assessments;
create policy "assessments_insert_own_or_admin"
on public.assessments
for insert
to authenticated
with check (auth.uid() = user_id or public.is_admin());

-- Owners can delete their own assessments; admins can delete any.
drop policy if exists "assessments_delete_own_or_admin" on public.assessments;
create policy "assessments_delete_own_or_admin"
on public.assessments
for delete
to authenticated
using (auth.uid() = user_id or public.is_admin());

-- Assessments are immutable; no update policy is defined.
