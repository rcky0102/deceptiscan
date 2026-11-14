-- ============================================================================
-- Admin user emails
-- Read login emails straight from auth.users for the admin user directory
-- instead of duplicating them in public.profiles.
--
-- The function is SECURITY DEFINER so it can read the auth schema, but it only
-- returns rows when the caller is an active administrator (public.is_admin()).
-- ============================================================================

-- Restore the signup trigger in case an earlier build mirrored the email into
-- public.profiles. Keeping it free of the email column lets us drop that column
-- safely.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
    if new.raw_user_meta_data ? 'first_name'
       and new.raw_user_meta_data ? 'last_name'
       and new.raw_user_meta_data ? 'contact'
       and new.raw_user_meta_data ? 'region'
       and new.raw_user_meta_data ? 'province'
       and new.raw_user_meta_data ? 'city'
       and new.raw_user_meta_data ? 'barangay'
       and new.raw_user_meta_data ? 'street_address' then
        insert into public.profiles (
            id,
            role,
            first_name,
            middle_name,
            last_name,
            contact,
            region,
            province,
            city,
            barangay,
            street_address
        )
        values (
            new.id,
            'analyst',
            new.raw_user_meta_data ->> 'first_name',
            nullif(new.raw_user_meta_data ->> 'middle_name', ''),
            new.raw_user_meta_data ->> 'last_name',
            new.raw_user_meta_data ->> 'contact',
            new.raw_user_meta_data ->> 'region',
            new.raw_user_meta_data ->> 'province',
            new.raw_user_meta_data ->> 'city',
            new.raw_user_meta_data ->> 'barangay',
            new.raw_user_meta_data ->> 'street_address'
        )
        on conflict (id) do nothing;
    end if;

    return new;
end;
$$;

-- Clean up the previous email mirror if it was applied.
drop trigger if exists on_auth_user_email_updated on auth.users;
drop function if exists public.sync_profile_email();
drop index if exists public.profiles_email_idx;
alter table public.profiles drop column if exists email;

-- ----------------------------------------------------------------------------
-- Admin-only email lookup
-- ----------------------------------------------------------------------------
create or replace function public.admin_user_emails()
returns table (user_id uuid, email text)
language sql
stable
security definer
set search_path = public
as $$
    select u.id as user_id, u.email
    from auth.users u
    where public.is_admin();
$$;

comment on function public.admin_user_emails() is
    'Returns auth user emails to active administrators for the user directory.';

revoke all on function public.admin_user_emails() from public;
grant execute on function public.admin_user_emails() to authenticated, service_role;
