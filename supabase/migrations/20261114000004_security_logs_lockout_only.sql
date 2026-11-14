-- ============================================================================
-- Only record a security event when the failed-sign-in threshold is reached.
-- The attempt counter still advances on every failure, but intermediate
-- "1 of 5", "2 of 5" rows are no longer written to public.security_logs.
-- ============================================================================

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
                'threshold', 5,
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

-- Remove the intermediate per-attempt rows created by the previous function.
delete from public.security_logs
where event_type = 'login_failed';
