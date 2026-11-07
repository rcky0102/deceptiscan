-- ============================================================================
-- public.profiles
-- One profile per authenticated user, storing role and contact/address data.
-- Privileged columns (role, is_archived) are protected by a trigger below.
-- ============================================================================

create table if not exists public.profiles (
    id             uuid primary key default auth.uid() references auth.users (id) on delete cascade,
    role           text not null default 'analyst',
    first_name     text not null,
    middle_name    text,
    last_name      text not null,
    contact        text not null,
    region         text not null,
    province       text not null,
    city           text not null,
    barangay       text not null,
    street_address text not null,
    is_archived    boolean not null default false,
    created_at     timestamptz not null default now(),

    constraint profiles_role_check check (role in ('analyst', 'admin')),
    constraint profiles_first_name_not_blank check (btrim(first_name) <> ''),
    constraint profiles_last_name_not_blank check (btrim(last_name) <> ''),
    constraint profiles_contact_not_blank check (btrim(contact) <> ''),
    constraint profiles_region_not_blank check (btrim(region) <> ''),
    constraint profiles_province_not_blank check (btrim(province) <> ''),
    constraint profiles_city_not_blank check (btrim(city) <> ''),
    constraint profiles_barangay_not_blank check (btrim(barangay) <> ''),
    constraint profiles_street_address_not_blank check (btrim(street_address) <> '')
);

comment on table public.profiles is
    'Application profile for each authenticated user (analyst or admin).';
comment on column public.profiles.role is
    'Application role: analyst or admin.';
comment on column public.profiles.is_archived is
    'Soft-delete flag. Archived profiles are retained but treated as inactive.';
comment on column public.profiles.created_at is
    'Date and time the profile was created.';

create index if not exists profiles_role_idx on public.profiles (role);
create index if not exists profiles_is_archived_idx on public.profiles (is_archived);

-- ----------------------------------------------------------------------------
-- Helper: is the current user an active admin?
-- SECURITY DEFINER avoids recursive RLS lookups on public.profiles.
-- ----------------------------------------------------------------------------
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
    select exists (
        select 1
        from public.profiles p
        where p.id = auth.uid()
          and p.role = 'admin'
          and p.is_archived = false
    );
$$;

revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to authenticated, service_role;

-- ----------------------------------------------------------------------------
-- Guard privileged columns so users cannot promote/archive themselves.
-- Service role and trusted server-side calls are allowed through.
-- ----------------------------------------------------------------------------
create or replace function public.enforce_profile_privileges()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
    if auth.uid() is null or auth.role() = 'service_role' then
        return new;
    end if;

    if tg_op = 'INSERT' then
        if new.is_archived then
            raise exception 'A new profile cannot be archived.'
                using errcode = '42501';
        end if;

        if not public.is_admin() and new.role <> 'analyst' then
            raise exception 'Only administrators can assign the "%" role.', new.role
                using errcode = '42501';
        end if;

        return new;
    end if;

    -- UPDATE
    if new.id is distinct from old.id then
        raise exception 'A profile id cannot be changed.'
            using errcode = '42501';
    end if;

    if not public.is_admin() then
        if new.role is distinct from old.role then
            raise exception 'Only administrators can change a profile role.'
                using errcode = '42501';
        end if;

        if new.is_archived is distinct from old.is_archived then
            raise exception 'Only administrators can archive or restore a profile.'
                using errcode = '42501';
        end if;
    end if;

    return new;
end;
$$;

drop trigger if exists profiles_enforce_privileges on public.profiles;
create trigger profiles_enforce_privileges
before insert or update on public.profiles
for each row
execute function public.enforce_profile_privileges();

-- ----------------------------------------------------------------------------
-- Row level security
-- ----------------------------------------------------------------------------
alter table public.profiles enable row level security;

revoke all on table public.profiles from anon;
grant select, insert, update, delete on table public.profiles to authenticated;

-- Owners can read their own profile; admins can read every profile.
drop policy if exists "profiles_select_own_or_admin" on public.profiles;
create policy "profiles_select_own_or_admin"
on public.profiles
for select
to authenticated
using (auth.uid() = id or public.is_admin());

-- Owners can create their own profile; admins can create profiles for others.
drop policy if exists "profiles_insert_own_or_admin" on public.profiles;
create policy "profiles_insert_own_or_admin"
on public.profiles
for insert
to authenticated
with check (auth.uid() = id or public.is_admin());

-- Owners can update their own profile; admins can update any profile.
-- The trigger above still prevents non-admins from touching role/is_archived.
drop policy if exists "profiles_update_own_or_admin" on public.profiles;
create policy "profiles_update_own_or_admin"
on public.profiles
for update
to authenticated
using (auth.uid() = id or public.is_admin())
with check (auth.uid() = id or public.is_admin());

-- Only admins can hard-delete. Prefer is_archived for normal removals.
drop policy if exists "profiles_delete_admin" on public.profiles;
create policy "profiles_delete_admin"
on public.profiles
for delete
to authenticated
using (public.is_admin());
