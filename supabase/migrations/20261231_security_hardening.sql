-- Masdar security hardening (NOT applied yet — review, then apply to the Masdar project).
-- Safe for current data: every existing row already satisfies the new checks (verified 2026-12-31).
begin;

-- 1) masdar_members: no direct API access at all (RLS already blocks it; also drop the table grants).
revoke all on table public.masdar_members from anon, authenticated;

-- 2) Move the membership check out of the API-exposed "public" schema (removes /rest/v1/rpc/is_masdar_member).
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;
create or replace function private.is_masdar_member() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.masdar_members m
    where lower(m.email) = lower(coalesce(auth.jwt() ->> 'email', ''))
  );
$$;
revoke all on function private.is_masdar_member() from public, anon;
grant execute on function private.is_masdar_member() to authenticated;

drop policy if exists masdar_docs_select on public.masdar_docs;
drop policy if exists masdar_docs_insert on public.masdar_docs;
drop policy if exists masdar_docs_update on public.masdar_docs;
drop policy if exists masdar_docs_delete on public.masdar_docs;
create policy masdar_docs_select on public.masdar_docs for select to authenticated using (private.is_masdar_member());
create policy masdar_docs_insert on public.masdar_docs for insert to authenticated with check (private.is_masdar_member());
create policy masdar_docs_update on public.masdar_docs for update to authenticated using (private.is_masdar_member()) with check (private.is_masdar_member());
create policy masdar_docs_delete on public.masdar_docs for delete to authenticated using (private.is_masdar_member());
drop function if exists public.is_masdar_member();

-- 3) Server-side validation of what the browser can write.
alter table public.masdar_docs
  add constraint masdar_docs_col_chk check (col in ('settings','customers','suppliers','items','sales','salesReturns','issues','purchases','purchaseReturns','vouchers','counts','logs')),
  add constraint masdar_docs_id_chk check (id ~ '^[A-Za-z0-9_-]{1,100}$'),
  add constraint masdar_docs_data_chk check (jsonb_typeof(data) = 'object' and pg_column_size(data) <= 1048576);

-- 4) Row level security applies even to the table owner.
alter table public.masdar_docs force row level security;
alter table public.masdar_members force row level security;

commit;
