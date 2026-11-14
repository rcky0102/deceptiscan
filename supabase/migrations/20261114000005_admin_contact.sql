-- ============================================================================
-- Administrator appeal contact
-- Disabled accounts are rejected before they have a usable session, so the
-- sign-in error needs a way to show the administrator's contact number.
-- The function is SECURITY DEFINER and exposes only the single active
-- administrator's contact number.
-- ============================================================================

create or replace function public.admin_contact()
returns table (contact text)
language sql
stable
security definer
set search_path = public
as $$
    select p.contact
    from public.profiles p
    where p.role = 'admin'
      and p.is_archived = false
    order by p.created_at
    limit 1;
$$;

comment on function public.admin_contact() is
    'Returns the active administrator''s contact number for account appeals.';

revoke all on function public.admin_contact() from public;
grant execute on function public.admin_contact() to anon, authenticated, service_role;
