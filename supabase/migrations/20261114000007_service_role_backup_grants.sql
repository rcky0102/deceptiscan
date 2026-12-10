-- Allow server-side backup/restore (service_role key) to read/write core tables.
-- Needed because some tables only granted privileges to authenticated.

grant usage on schema public to service_role;

grant select, insert, update, delete on table public.profiles to service_role;
grant select, insert, update, delete on table public.assessments to service_role;
grant select, insert, update, delete on table public.audit_logs to service_role;
grant select, insert, update, delete on table public.security_logs to service_role;
