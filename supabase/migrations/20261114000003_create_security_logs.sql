-- ============================================================================
-- Security logging and sign-in throttling
-- Failed sign-ins are tracked per email. Five failures trigger a 30-second
-- cooldown and a critical alert that administrators can review at
-- /admin/security. All writes go through SECURITY DEFINER functions so the
-- anonymous login page never needs direct table access.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- public.security_logs
-- Append-only security event trail with the details administrators need.
-- ----------------------------------------------------------------------------
create table if not exists public.security_logs (
    id              uuid primary key default gen_random_uuid(),
    event_type      text not null default 'security',
    severity        text not null default 'info',
    email           text,
    user_id         uuid references auth.users (id) on delete set null,
    actor_id        uuid references auth.users (id) on delete set null,
    actor_name      text not null default 'System',
    ip_address      text,
    user_agent      text,
    description     text not null,
    metadata        jsonb not null default '{}'::jsonb,
    is_acknowledged boolean not null default false,
    acknowledged_at timestamptz,
    acknowledged_by uuid references auth.users (id) on delete set null,
    created_at      timestamptz not null default now(),

    constraint security_logs_description_not_blank
        check (btrim(description) <> ''),
    constraint security_logs_severity_check
        check (severity in ('info', 'warning', 'critical'))
);

comment on table public.security_logs is
    'Append-only security trail for sign-in attempts, lockouts, and account actions.';
comment on column public.security_logs.event_type is
    'Event kind: login_failed, login_success, account_lockout, account_disabled, account_enabled, security_review.';
comment on column public.security_logs.severity is
    'Review priority: info, warning, or critical.';
comment on column public.security_logs.metadata is
    'Structured details such as attempt counts and cooldown windows.';

create index if not exists security_logs_created_idx
    on public.security_logs (created_at desc);
create index if not exists security_logs_severity_idx
    on public.security_logs (severity, created_at desc);
create index if not exists security_logs_event_type_idx
    on public.security_logs (event_type, created_at desc);
create index if not exists security_logs_email_idx
    on public.security_logs (lower(email), created_at desc);
create index if not exists security_logs_user_idx
    on public.security_logs (user_id, created_at desc);
create index if not exists security_logs_unreviewed_idx
    on public.security_logs (is_acknowledged, severity)
    where is_acknowledged = false;

alter table public.security_logs enable row level security;

revoke all on table public.security_logs from anon, authenticated;
grant select on table public.security_logs to authenticated;
grant all on table public.security_logs to service_role;

-- Only active administrators can read the security trail.
drop policy if exists "security_logs_select_admin" on public.security_logs;
create policy "security_logs_select_admin"
on public.security_logs
for select
to authenticated
using (public.is_admin());

-- ----------------------------------------------------------------------------
-- public.login_attempts
-- Current failed-attempt counter and cooldown per email address.
-- ----------------------------------------------------------------------------
create table if not exists public.login_attempts (
    email           text primary key,
    user_id         uuid references auth.users (id) on delete set null,
    failed_count    integer not null default 0,
    first_failed_at timestamptz not null default now(),
    last_failed_at  timestamptz not null default now(),
    locked_until    timestamptz,
    alert_sent_at   timestamptz,
    updated_at      timestamptz not null default now(),

    constraint login_attempts_email_not_blank
        check (btrim(email) <> ''),
    constraint login_attempts_failed_count_check
        check (failed_count >= 0)
);

alter table public.login_attempts enable row level security;

revoke all on table public.login_attempts from anon, authenticated;
grant all on table public.login_attempts to service_role;

-- ----------------------------------------------------------------------------
-- Internal lookup: resolve auth.users.id from an email address.
-- ----------------------------------------------------------------------------
create or replace function public.security_user_id_by_email(p_email text)
returns uuid
language sql
stable
security definer
set search_path = public
as $$
    select u.id
    from auth.users u
    where lower(u.email) = lower(btrim(p_email))
    limit 1;
$$;

revoke all on function public.security_user_id_by_email(text) from public;
grant execute on function public.security_user_id_by_email(text) to service_role;

-- ----------------------------------------------------------------------------
-- Check whether an email is currently in cooldown.
-- ----------------------------------------------------------------------------
create or replace function public.security_check_cooldown(p_email text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
    v_email  text := lower(btrim(coalesce(p_email, '')));
    v_locked timestamptz;
    v_count  integer := 0;
    v_retry  integer := 0;
begin
    if v_email = '' then
        return jsonb_build_object('locked', false, 'retry_after', 0, 'failed_count', 0);
    end if;

    select failed_count, locked_until
    into v_count, v_locked
    from public.login_attempts
    where email = v_email;

    if v_locked is not null and v_locked > now() then
        v_retry := greatest(
            1,
            ceil(extract(epoch from (v_locked - now())))::integer
        );
        return jsonb_build_object(
            'locked', true,
            'retry_after', v_retry,
            'failed_count', coalesce(v_count, 0)
        );
    end if;

    return jsonb_build_object(
        'locked', false,
        'retry_after', 0,
        'failed_count', coalesce(v_count, 0)
    );
end;
$$;

revoke all on function public.security_check_cooldown(text) from public;
grant execute on function public.security_check_cooldown(text)
    to anon, authenticated, service_role;

-- ----------------------------------------------------------------------------
-- Record a failed sign-in. The fifth failure within the window locks the
-- email for 30 seconds and creates a critical alert for administrators.
-- ----------------------------------------------------------------------------
create or replace function public.security_record_login_failure(
    p_email text,
    p_ip text default '',
    p_user_agent text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
    v_email        text := lower(btrim(coalesce(p_email, '')));
    v_now          timestamptz := now();
    v_count        integer := 0;
    v_first        timestamptz := v_now;
    v_last         timestamptz;
    v_locked       timestamptz;
    v_user_id      uuid;
    v_just_locked  boolean := false;
    v_retry        integer := 0;
begin
    if v_email = '' then
        return jsonb_build_object(
            'locked', false,
            'just_locked', false,
            'retry_after', 0,
            'failed_count', 0
        );
    end if;

    perform pg_advisory_xact_lock(hashtext(v_email));

    select failed_count, first_failed_at, last_failed_at, locked_until
    into v_count, v_first, v_last, v_locked
    from public.login_attempts
    where email = v_email
    for update;

    if v_locked is not null and v_locked > v_now then
        v_retry := greatest(
            1,
            ceil(extract(epoch from (v_locked - v_now)))::integer
        );
        return jsonb_build_object(
            'locked', true,
            'just_locked', false,
            'retry_after', v_retry,
            'failed_count', coalesce(v_count, 0)
        );
    end if;

    if not found then
        v_count := 0;
        v_first := v_now;
    elsif v_locked is not null then
        -- The previous cooldown has elapsed; give the account a fresh window.
        v_count := 0;
        v_first := v_now;
    elsif v_last is null or v_last < v_now - interval '15 minutes' then
        v_count := 0;
        v_first := v_now;
    end if;

    v_count := coalesce(v_count, 0) + 1;

    if v_count >= 5 then
        v_locked := v_now + interval '30 seconds';
        v_just_locked := true;
        v_retry := 30;
    else
        v_locked := null;
    end if;

    v_user_id := public.security_user_id_by_email(v_email);

    insert into public.login_attempts (
        email,
        user_id,
        failed_count,
        first_failed_at,
        last_failed_at,
        locked_until,
        alert_sent_at,
        updated_at
    )
    values (
        v_email,
        v_user_id,
        v_count,
        v_first,
        v_now,
        v_locked,
        case when v_just_locked then v_now else null end,
        v_now
    )
    on conflict (email) do update
    set user_id = excluded.user_id,
        failed_count = excluded.failed_count,
        first_failed_at = excluded.first_failed_at,
        last_failed_at = excluded.last_failed_at,
        locked_until = excluded.locked_until,
        alert_sent_at = case
            when excluded.locked_until is not null then excluded.alert_sent_at
            else login_attempts.alert_sent_at
        end,
        updated_at = excluded.updated_at;

    insert into public.security_logs (
        event_type,
        severity,
        email,
        user_id,
        ip_address,
        user_agent,
        description,
        metadata
    )
    values (
        'login_failed',
        'warning',
        v_email,
        v_user_id,
        left(coalesce(p_ip, ''), 64),
        left(coalesce(p_user_agent, ''), 512),
        format('Failed sign-in attempt %s of 5 for %s.', v_count, v_email),
        jsonb_build_object('attempts', v_count, 'threshold', 5)
    );

    if v_just_locked then
        insert into public.security_logs (
            event_type,
            severity,
            email,
            user_id,
            ip_address,
            user_agent,
            description,
            metadata
        )
        values (
            'account_lockout',
            'critical',
            v_email,
            v_user_id,
            left(coalesce(p_ip, ''), 64),
            left(coalesce(p_user_agent, ''), 512),
            format(
                '%s was locked for 30 seconds after %s failed sign-in attempts.',
                v_email,
                v_count
            ),
            jsonb_build_object(
                'attempts', v_count,
                'cooldown_seconds', 30,
                'locked_until', v_locked
            )
        );
    end if;

    return jsonb_build_object(
        'locked', v_just_locked,
        'just_locked', v_just_locked,
        'retry_after', v_retry,
        'failed_count', v_count
    );
end;
$$;

revoke all on function public.security_record_login_failure(text, text, text)
    from public;
grant execute on function public.security_record_login_failure(text, text, text)
    to anon, authenticated, service_role;

-- ----------------------------------------------------------------------------
-- Reset the counter after a successful password check. Callers must present
-- the authenticated user's JWT and may only reset their own email.
-- ----------------------------------------------------------------------------
create or replace function public.security_record_login_success(
    p_email text,
    p_ip text default '',
    p_user_agent text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
    v_actor uuid := auth.uid();
    v_email text;
    v_name  text;
begin
    if v_actor is null then
        raise exception 'Authentication required.' using errcode = '42501';
    end if;

    select lower(u.email),
           coalesce(
               nullif(
                   btrim(concat_ws(
                       ' ',
                       u.raw_user_meta_data ->> 'first_name',
                       u.raw_user_meta_data ->> 'last_name'
                   )),
                   ''
               ),
               lower(u.email)
           )
    into v_email, v_name
    from auth.users u
    where u.id = v_actor;

    if v_email is null then
        raise exception 'The signed-in account could not be found.'
            using errcode = '42501';
    end if;

    if lower(btrim(coalesce(p_email, ''))) <> v_email then
        raise exception 'You can only record your own sign-in.'
            using errcode = '42501';
    end if;

    delete from public.login_attempts where email = v_email;

    insert into public.security_logs (
        event_type,
        severity,
        email,
        user_id,
        actor_id,
        actor_name,
        ip_address,
        user_agent,
        description,
        metadata
    )
    values (
        'login_success',
        'info',
        v_email,
        v_actor,
        v_actor,
        v_name,
        left(coalesce(p_ip, ''), 64),
        left(coalesce(p_user_agent, ''), 512),
        format('%s signed in successfully.', v_email),
        '{}'::jsonb
    );

    return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.security_record_login_success(text, text, text)
    from public;
grant execute on function public.security_record_login_success(text, text, text)
    to authenticated, service_role;

-- ----------------------------------------------------------------------------
-- Record an administrator action from the Security Logs page.
-- ----------------------------------------------------------------------------
create or replace function public.security_record_admin_event(
    p_event_type text,
    p_severity text,
    p_email text,
    p_user_id uuid,
    p_description text,
    p_metadata jsonb default '{}'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
    v_actor uuid := auth.uid();
    v_name  text;
    v_severity text := lower(btrim(coalesce(p_severity, 'info')));
begin
    if v_actor is null or not public.is_admin() then
        raise exception 'Only administrators can record security events.'
            using errcode = '42501';
    end if;

    if p_event_type is null
       or p_event_type not in ('account_disabled', 'account_enabled', 'security_review') then
        raise exception 'Unsupported security event type.'
            using errcode = '22023';
    end if;

    if p_description is null or btrim(p_description) = '' then
        raise exception 'A security event needs a description.'
            using errcode = '22023';
    end if;

    if v_severity not in ('info', 'warning', 'critical') then
        v_severity := 'info';
    end if;

    select coalesce(
               nullif(
                   btrim(concat_ws(' ', p.first_name, p.middle_name, p.last_name)),
                   ''
               ),
               u.email
           )
    into v_name
    from auth.users u
    left join public.profiles p on p.id = u.id
    where u.id = v_actor;

    insert into public.security_logs (
        event_type,
        severity,
        email,
        user_id,
        actor_id,
        actor_name,
        description,
        metadata
    )
    values (
        p_event_type,
        v_severity,
        nullif(btrim(coalesce(p_email, '')), ''),
        p_user_id,
        v_actor,
        coalesce(v_name, 'Administrator'),
        p_description,
        coalesce(p_metadata, '{}'::jsonb)
    );

    return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.security_record_admin_event(
    text, text, text, uuid, text, jsonb
) from public;
grant execute on function public.security_record_admin_event(
    text, text, text, uuid, text, jsonb
) to authenticated, service_role;

-- ----------------------------------------------------------------------------
-- Mark every security alert as reviewed. Administrators only.
-- ----------------------------------------------------------------------------
create or replace function public.security_acknowledge_alerts()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
    v_actor uuid := auth.uid();
    v_name  text;
    v_count integer := 0;
begin
    if v_actor is null or not public.is_admin() then
        raise exception 'Only administrators can review security alerts.'
            using errcode = '42501';
    end if;

    select coalesce(
               nullif(
                   btrim(concat_ws(' ', p.first_name, p.middle_name, p.last_name)),
                   ''
               ),
               u.email
           )
    into v_name
    from auth.users u
    left join public.profiles p on p.id = u.id
    where u.id = v_actor;

    update public.security_logs
    set is_acknowledged = true,
        acknowledged_at = now(),
        acknowledged_by = v_actor
    where is_acknowledged = false;

    get diagnostics v_count = row_count;

    if v_count > 0 then
        insert into public.security_logs (
            event_type,
            severity,
            actor_id,
            actor_name,
            description,
            metadata
        )
        values (
            'security_review',
            'info',
            v_actor,
            coalesce(v_name, 'Administrator'),
            format('%s reviewed %s security alert(s).', coalesce(v_name, 'An administrator'), v_count),
            jsonb_build_object('reviewed', v_count)
        );
    end if;

    return jsonb_build_object('reviewed', v_count);
end;
$$;

revoke all on function public.security_acknowledge_alerts() from public;
grant execute on function public.security_acknowledge_alerts()
    to authenticated, service_role;
