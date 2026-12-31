-- Masdar: personal accounts with server-side roles (owner / admin / staff).
-- Requires 20261231_security_hardening.sql first. Applied to Masdar 2026-12-31.
-- Accounts are created and changed only by the masdar-users Edge Function (service role).
begin;

-- 1) Members carry the auth user, the role and an on/off switch.
alter table public.masdar_members
  add column if not exists user_id uuid unique references auth.users(id) on delete cascade,
  add column if not exists name text,
  add column if not exists role text not null default 'staff',
  add column if not exists active boolean not null default true,
  add column if not exists username text unique,
  add column if not exists created_at timestamptz not null default now();
alter table public.masdar_members drop constraint if exists masdar_members_role_chk;
alter table public.masdar_members add constraint masdar_members_role_chk check (role in ('owner','admin','staff'));
alter table public.masdar_members drop constraint if exists masdar_members_email_lower_chk;
update public.masdar_members set email = lower(email);
alter table public.masdar_members add constraint masdar_members_email_lower_chk check (email = lower(email));
-- Whoever is a member today (the company account) becomes the owner.
update public.masdar_members set role = 'owner' where role = 'staff';
update public.masdar_members m set user_id = u.id from auth.users u where m.user_id is null and lower(u.email) = m.email;

-- 2) Role of the signed-in user (null = no access).
create or replace function private.masdar_role() returns text
language sql stable security definer set search_path = '' as $$
  select m.role from public.masdar_members m where m.user_id = auth.uid() and m.active limit 1;
$$;
create or replace function private.is_masdar_member() returns boolean
language sql stable security definer set search_path = '' as $$ select private.masdar_role() is not null; $$;
revoke all on function private.masdar_role() from public, anon;
grant execute on function private.masdar_role() to authenticated;

-- What staff may write. Settings, purchases (except receiving), purchase returns,
-- payment vouchers, stock counts and suppliers are admin/owner only.
create or replace function private.staff_may_insert(p_col text, p_data jsonb) returns boolean
language sql immutable set search_path = '' as $$
  select p_col in ('sales','salesReturns','issues','customers','items','logs')
      or (p_col = 'vouchers' and p_data ->> 'kind' = 'receipt');
$$;
create or replace function private.staff_may_update(p_col text, p_data jsonb) returns boolean
language sql immutable set search_path = '' as $$
  select p_col in ('sales','salesReturns','issues','customers','purchases')
      or (p_col = 'vouchers' and p_data ->> 'kind' = 'receipt');
$$;

-- 3) Row level security by role.
drop policy if exists masdar_docs_select on public.masdar_docs;
drop policy if exists masdar_docs_insert on public.masdar_docs;
drop policy if exists masdar_docs_update on public.masdar_docs;
drop policy if exists masdar_docs_delete on public.masdar_docs;
create policy masdar_docs_select on public.masdar_docs for select to authenticated
  using (private.masdar_role() is not null);
create policy masdar_docs_insert on public.masdar_docs for insert to authenticated
  with check (private.masdar_role() in ('owner','admin')
           or (private.masdar_role() = 'staff' and private.staff_may_insert(col, data)));
create policy masdar_docs_update on public.masdar_docs for update to authenticated
  using      ((private.masdar_role() = 'owner') or (private.masdar_role() = 'admin' and col <> 'logs')
           or (private.masdar_role() = 'staff' and private.staff_may_update(col, data)))
  with check ((private.masdar_role() = 'owner') or (private.masdar_role() = 'admin' and col <> 'logs')
           or (private.masdar_role() = 'staff' and private.staff_may_update(col, data)));
create policy masdar_docs_delete on public.masdar_docs for delete to authenticated
  using ((private.masdar_role() = 'owner') or (private.masdar_role() = 'admin' and col <> 'logs'));

-- 4) Rows never move; staff may only tick lines as received on a purchase.
create or replace function private.strip_recv(d jsonb) returns jsonb
language sql immutable set search_path = '' as $$
  select case when jsonb_typeof(d -> 'lines') = 'array'
    then jsonb_set(d, '{lines}', coalesce((select jsonb_agg(l - 'recvAt' - 'recvBy' order by i)
                                           from jsonb_array_elements(d -> 'lines') with ordinality as x(l, i)), '[]'::jsonb))
    else d end;
$$;
create or replace function private.masdar_docs_guard() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.col is distinct from old.col or new.id is distinct from old.id then
    raise exception 'masdar: a record cannot change its collection or id' using errcode = '42501';
  end if;
  if old.col = 'purchases' and private.masdar_role() = 'staff'
     and private.strip_recv(new.data) is distinct from private.strip_recv(old.data) then
    raise exception 'masdar: staff may only mark purchase lines as received' using errcode = '42501';
  end if;
  return new;
end $$;
drop trigger if exists masdar_docs_guard on public.masdar_docs;
create trigger masdar_docs_guard before update on public.masdar_docs
  for each row execute function private.masdar_docs_guard();

-- 5) Members: everyone reads their own row; owner/admin read all. No direct writes.
revoke all on table public.masdar_members from anon, authenticated;
grant select on table public.masdar_members to authenticated;
drop policy if exists masdar_members_select on public.masdar_members;
create policy masdar_members_select on public.masdar_members for select to authenticated
  using (user_id = auth.uid() or private.masdar_role() in ('owner','admin'));

commit;
