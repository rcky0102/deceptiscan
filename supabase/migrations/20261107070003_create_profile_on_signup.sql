-- ============================================================================
-- Create a profile automatically when a Supabase Auth user signs up.
--
-- The registration form sends the profile fields as sign-up metadata, so the
-- profile exists even when email confirmation is enabled and the client has no
-- user session (and therefore cannot satisfy the profiles insert policy yet).
-- ============================================================================

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
    -- Only create profiles for sign-ups that supplied the required fields.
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

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row
execute function public.handle_new_user();
