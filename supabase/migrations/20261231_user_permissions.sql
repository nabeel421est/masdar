-- Masdar: per-user permissions (sections x actions), enforced on the server.
-- Requires 20261231_user_roles.sql. members.perms = null means "use the role defaults".
alter table public.masdar_members add column if not exists perms jsonb;
alter table public.masdar_members drop constraint if exists masdar_members_perms_chk;
alter table public.masdar_members add constraint masdar_members_perms_chk check (perms is null or jsonb_typeof(perms) = 'object');

create or replace function private.role_default(p_role text) returns jsonb
language sql immutable set search_path = '' as $$
  select case p_role
    when 'admin' then '{"sales":["view","add","edit","delete"],"issues":["view","add","edit","delete"],"salesReturns":["view","add","edit","delete"],"purchases":["view","add","edit","delete"],"purchaseReturns":["view","add","edit","delete"],"receipts":["view","add","edit","delete"],"payments":["view","add","edit","delete"],"customers":["view","add","edit","delete"],"suppliers":["view","add","edit","delete"],"statement":["view"],"items":["view","add","edit","delete"],"stockCount":["view","add","edit","delete"],"receiving":["view","receive"],"prices":["view"],"dailyClose":["view"],"reports":["view"],"audit":["view"],"settings":["edit"],"backup":["export","import"],"users":["manage"]}'::jsonb
    when 'staff' then '{"sales":["view","add","edit"],"issues":["view","add","edit"],"salesReturns":["view","add","edit"],"receipts":["view","add","edit"],"customers":["view","add","edit"],"statement":["view"],"items":["view","add"],"receiving":["view","receive"],"dailyClose":["view"]}'::jsonb
    else '{}'::jsonb end;
$$;
create or replace function private.can(p_key text, p_act text) returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce((
    select case when m.role = 'owner' then true
                else coalesce((coalesce(m.perms, private.role_default(m.role)) -> p_key) ? p_act, false) end
    from public.masdar_members m where m.user_id = auth.uid() and m.active limit 1), false);
$$;
create or replace function private.perm_key(p_col text, p_data jsonb) returns text
language sql immutable set search_path = '' as $$
  select case p_col
    when 'vouchers' then case when p_data ->> 'kind' = 'payment' then 'payments' else 'receipts' end
    when 'counts' then 'stockCount'
    else p_col end;
$$;
create or replace function private.may_write(p_col text, p_data jsonb, p_act text) returns boolean
language sql stable security definer set search_path = '' as $$
  select case
    when p_col = 'logs' then (p_act = 'add' and private.masdar_role() is not null) or private.masdar_role() = 'owner'
    when p_col = 'settings' then private.can('settings', 'edit')
    when p_col = 'purchases' and p_act = 'edit' then private.can('purchases', 'edit') or private.can('receiving', 'receive')
    else private.can(private.perm_key(p_col, p_data), p_act) end;
$$;
revoke all on function private.can(text, text) from public, anon;
grant execute on function private.can(text, text) to authenticated;
revoke all on function private.may_write(text, jsonb, text) from public, anon;
grant execute on function private.may_write(text, jsonb, text) to authenticated;

drop policy if exists masdar_docs_insert on public.masdar_docs;
drop policy if exists masdar_docs_update on public.masdar_docs;
drop policy if exists masdar_docs_delete on public.masdar_docs;
create policy masdar_docs_insert on public.masdar_docs for insert to authenticated
  with check (private.may_write(col, data, 'add'));
create policy masdar_docs_update on public.masdar_docs for update to authenticated
  using (private.may_write(col, data, 'edit')) with check (private.may_write(col, data, 'edit'));
create policy masdar_docs_delete on public.masdar_docs for delete to authenticated
  using (private.may_write(col, data, 'delete'));

create or replace function private.masdar_docs_guard() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.col is distinct from old.col or new.id is distinct from old.id then
    raise exception 'masdar: a record cannot change its collection or id' using errcode = '42501';
  end if;
  if old.col = 'purchases' and auth.uid() is not null and not private.can('purchases', 'edit')
     and private.strip_recv(new.data) is distinct from private.strip_recv(old.data) then
    raise exception 'masdar: only marking purchase lines as received is allowed' using errcode = '42501';
  end if;
  return new;
end $$;

drop policy if exists masdar_members_select on public.masdar_members;
create policy masdar_members_select on public.masdar_members for select to authenticated
  using (user_id = auth.uid() or private.can('users', 'manage'));

drop function if exists private.staff_may_insert(text, jsonb);
drop function if exists private.staff_may_update(text, jsonb);
