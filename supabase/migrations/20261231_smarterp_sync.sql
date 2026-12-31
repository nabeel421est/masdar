-- Masdar → SmartERP: purchase sync queue (server side). Nothing is sent until the owner turns it on.
create extension if not exists pg_net;
create extension if not exists pg_cron;

-- 1) Settings (no secrets here: SmartERP credentials live in Edge Function secrets)
create table if not exists private.smarterp_config (
  id int primary key default 1 check (id = 1),
  enabled boolean not null default false,
  start_at timestamptz not null default now(),
  warehouse_id int not null default 1,
  purchase_type text not null default 'purchases',
  status text not null default 'received',
  currency text not null default 'BHD',
  pay_methods jsonb not null default '{"cash":2,"benefit":6,"transfer":1}',
  tax_names jsonb not null default '{"10":"10%","0":"0"}',
  ref_prefix text not null default 'MSD-',
  create_missing_items boolean not null default false,
  create_missing_suppliers boolean not null default false,
  last_run timestamptz,
  last_error text,
  updated_at timestamptz not null default now()
);
insert into private.smarterp_config (id) values (1) on conflict do nothing;

-- 2) Queue: one row per Masdar purchase
create table if not exists private.smarterp_queue (
  id bigserial primary key,
  col text not null,
  doc_id text not null,
  status text not null default 'pending' check (status in ('pending','processing','sent','error','review','skipped')),
  attempts int not null default 0,
  last_error text,
  remote_id text,
  remote_ref text,
  doc_hash text,
  sent_hash text,
  next_try_at timestamptz not null default now(),
  locked_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (col, doc_id)
);
create index if not exists smarterp_queue_status on private.smarterp_queue (status, next_try_at);

-- 3) Links between Masdar suppliers/items and SmartERP ids
create table if not exists private.smarterp_map (
  kind text not null check (kind in ('supplier','item')),
  local_id text not null,
  remote_id text not null,
  remote_name text,
  updated_at timestamptz not null default now(),
  primary key (kind, local_id)
);
alter table private.smarterp_config enable row level security;
alter table private.smarterp_queue enable row level security;
alter table private.smarterp_map enable row level security;
revoke all on private.smarterp_config, private.smarterp_queue, private.smarterp_map from public, anon, authenticated;
grant all on private.smarterp_config, private.smarterp_queue, private.smarterp_map to service_role;
grant usage, select on sequence private.smarterp_queue_id_seq to service_role;

-- 4) Enqueue on save. Never blocks a save: any error here is swallowed.
create or replace function private.smarterp_enqueue() returns trigger
language plpgsql security definer set search_path = '' as $$
declare cfg record; d jsonb; created timestamptz; h text; q record; has_q boolean;
begin
  begin
    select enabled, start_at into cfg from private.smarterp_config where id = 1;
    if not found or not cfg.enabled then return null; end if;
    if tg_op = 'DELETE' then
      if old.col <> 'purchases' then return null; end if;
      update private.smarterp_queue set status = 'review', last_error = 'deleted_in_masdar', updated_at = now()
        where col = old.col and doc_id = old.id and status = 'sent';
      delete from private.smarterp_queue where col = old.col and doc_id = old.id and status in ('pending','error','skipped');
      return null;
    end if;
    if new.col <> 'purchases' then return null; end if;
    d := new.data;
    created := case when (d ->> 'createdAt') ~ '^[0-9]{10,13}$' then to_timestamp((d ->> 'createdAt')::bigint / 1000.0) else now() end;
    h := md5(d::text);
    select id, status, doc_hash, sent_hash into q from private.smarterp_queue where col = new.col and doc_id = new.id;
    has_q := found;
    if not has_q then
      if created < cfg.start_at then return null; end if;
      insert into private.smarterp_queue (col, doc_id, doc_hash) values (new.col, new.id, h) on conflict do nothing;
    elsif q.status = 'sent' then
      if q.sent_hash is distinct from h then
        update private.smarterp_queue set status = 'review', last_error = 'edited_after_send', doc_hash = h, updated_at = now() where id = q.id;
      end if;
    elsif q.status in ('pending','error','review','skipped') and q.doc_hash is distinct from h then
      update private.smarterp_queue set status = 'pending', attempts = 0, last_error = null, doc_hash = h, next_try_at = now(), updated_at = now() where id = q.id;
    end if;
  exception when others then
    raise warning 'smarterp_enqueue: %', sqlerrm;
  end;
  return null;
end $$;
drop trigger if exists smarterp_enqueue on public.masdar_docs;
create trigger smarterp_enqueue after insert or update or delete on public.masdar_docs
  for each row execute function private.smarterp_enqueue();

-- 5) Token that lets the scheduler call the Edge Function (kept in the vault, never in code)
do $$ begin
  if not exists (select 1 from vault.secrets where name = 'masdar_cron_token') then
    perform vault.create_secret(encode(extensions.gen_random_bytes(32), 'hex'), 'masdar_cron_token');
  end if;
end $$;

-- 6) Owner/settings screen API (members with the "company settings: edit" permission)
create or replace function public.masdar_smarterp(p_action text, p_args jsonb default '{}'::jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare res jsonb; allowed text[] := array['enabled','start_at','warehouse_id','purchase_type','status','currency','pay_methods','tax_names','ref_prefix','create_missing_items','create_missing_suppliers'];
  k text; v jsonb;
begin
  if not private.can('settings', 'edit') then raise exception 'forbidden' using errcode = '42501'; end if;
  if p_action = 'overview' then
    select jsonb_build_object(
      'config', (select to_jsonb(c) - 'id' from private.smarterp_config c where id = 1),
      'counts', coalesce((select jsonb_object_agg(status, n) from (select status, count(*) n from private.smarterp_queue group by status) s), '{}'::jsonb),
      'rows', coalesce((select jsonb_agg(r order by r.sort, r.updated_at desc) from (
          select q.id, q.doc_id, q.status, q.attempts, q.last_error, q.remote_id, q.remote_ref, q.updated_at,
                 case q.status when 'error' then 0 when 'review' then 1 when 'processing' then 2 when 'pending' then 3 else 4 end sort,
                 d.data ->> 'no' as no, d.data ->> 'date' as date, d.data ->> 'partyName' as party
          from private.smarterp_queue q left join public.masdar_docs d on d.col = q.col and d.id = q.doc_id
          order by case q.status when 'sent' then 1 else 0 end, q.updated_at desc limit 100) r), '[]'::jsonb),
      'maps', coalesce((select jsonb_agg(to_jsonb(m)) from private.smarterp_map m), '[]'::jsonb)
    ) into res;
    return res;
  elsif p_action = 'set_config' then
    for k, v in select * from jsonb_each(p_args) loop
      if not (k = any(allowed)) then raise exception 'bad key %', k; end if;
    end loop;
    update private.smarterp_config set
      enabled = coalesce((p_args ->> 'enabled')::boolean, enabled),
      start_at = coalesce((p_args ->> 'start_at')::timestamptz, start_at),
      warehouse_id = coalesce((p_args ->> 'warehouse_id')::int, warehouse_id),
      purchase_type = coalesce(p_args ->> 'purchase_type', purchase_type),
      status = coalesce(p_args ->> 'status', status),
      currency = coalesce(p_args ->> 'currency', currency),
      pay_methods = coalesce(p_args -> 'pay_methods', pay_methods),
      tax_names = coalesce(p_args -> 'tax_names', tax_names),
      ref_prefix = coalesce(p_args ->> 'ref_prefix', ref_prefix),
      create_missing_items = coalesce((p_args ->> 'create_missing_items')::boolean, create_missing_items),
      create_missing_suppliers = coalesce((p_args ->> 'create_missing_suppliers')::boolean, create_missing_suppliers),
      updated_at = now() where id = 1;
    return jsonb_build_object('ok', true);
  elsif p_action = 'retry' then
    update private.smarterp_queue set status = 'pending', attempts = 0, last_error = null, next_try_at = now(), updated_at = now()
      where id = (p_args ->> 'id')::bigint and status in ('error','review','skipped');
    return jsonb_build_object('ok', found);
  elsif p_action = 'skip' then
    update private.smarterp_queue set status = 'skipped', updated_at = now() where id = (p_args ->> 'id')::bigint and status <> 'processing';
    return jsonb_build_object('ok', found);
  elsif p_action = 'mark_sent' then -- the owner fixed it in SmartERP by hand
    update private.smarterp_queue set status = 'sent', sent_hash = doc_hash, last_error = null, updated_at = now() where id = (p_args ->> 'id')::bigint and status in ('review','error');
    return jsonb_build_object('ok', found);
  elsif p_action = 'enqueue' then -- send one older purchase on request
    insert into private.smarterp_queue (col, doc_id, doc_hash)
      select 'purchases', d.id, md5(d.data::text) from public.masdar_docs d where d.col = 'purchases' and d.id = p_args ->> 'doc_id'
      on conflict (col, doc_id) do update set status = 'pending', attempts = 0, last_error = null, next_try_at = now(), updated_at = now()
        where private.smarterp_queue.status in ('error','review','skipped');
    return jsonb_build_object('ok', true);
  elsif p_action = 'set_map' then
    if p_args ->> 'remote_id' is null or p_args ->> 'remote_id' = '' then
      delete from private.smarterp_map where kind = p_args ->> 'kind' and local_id = p_args ->> 'local_id';
    else
      insert into private.smarterp_map (kind, local_id, remote_id, remote_name) values (p_args ->> 'kind', p_args ->> 'local_id', p_args ->> 'remote_id', p_args ->> 'remote_name')
        on conflict (kind, local_id) do update set remote_id = excluded.remote_id, remote_name = excluded.remote_name, updated_at = now();
    end if;
    return jsonb_build_object('ok', true);
  end if;
  raise exception 'bad action';
end $$;
revoke all on function public.masdar_smarterp(text, jsonb) from public, anon;
grant execute on function public.masdar_smarterp(text, jsonb) to authenticated;

-- 7) Edge Function API (service role only)
create or replace function public.masdar_smarterp_svc(p_action text, p_args jsonb default '{}'::jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare res jsonb;
begin
  if p_action = 'check_token' then
    return jsonb_build_object('ok', exists (select 1 from vault.decrypted_secrets where name = 'masdar_cron_token' and decrypted_secret = p_args ->> 'token'));
  elsif p_action = 'config' then
    return (select to_jsonb(c) from private.smarterp_config c where id = 1);
  elsif p_action = 'claim' then
    with picked as (
      select id from private.smarterp_queue
      where (status = 'pending' and next_try_at <= now()) or (status = 'error' and attempts < 6 and next_try_at <= now())
         or (status = 'processing' and locked_at < now() - interval '10 minutes')
      order by id limit greatest(1, least(coalesce((p_args ->> 'n')::int, 5), 20)) for update skip locked),
    upd as (
      update private.smarterp_queue q set status = 'processing', locked_at = now(), attempts = q.attempts + 1, updated_at = now()
      from picked where q.id = picked.id
      returning q.id, q.col, q.doc_id, q.attempts, q.remote_id, q.remote_ref, q.doc_hash)
    select coalesce(jsonb_agg(jsonb_build_object('id', u.id, 'col', u.col, 'doc_id', u.doc_id, 'attempts', u.attempts,
             'remote_id', u.remote_id, 'remote_ref', u.remote_ref, 'doc_hash', u.doc_hash, 'doc', d.data) order by u.id), '[]'::jsonb)
      into res from upd u left join public.masdar_docs d on d.col = u.col and d.id = u.doc_id;
    return res;
  elsif p_action = 'finish' then
    update private.smarterp_queue set
      status = p_args ->> 'status',
      last_error = p_args ->> 'error',
      remote_id = coalesce(p_args ->> 'remote_id', remote_id),
      remote_ref = coalesce(p_args ->> 'remote_ref', remote_ref),
      sent_hash = case when p_args ->> 'status' = 'sent' then coalesce(p_args ->> 'sent_hash', doc_hash) else sent_hash end,
      next_try_at = now() + make_interval(secs => coalesce((p_args ->> 'retry_in')::int, 0)),
      locked_at = null, updated_at = now()
    where id = (p_args ->> 'id')::bigint;
    return jsonb_build_object('ok', found);
  elsif p_action = 'maps' then
    return coalesce((select jsonb_object_agg(kind || ':' || local_id, remote_id) from private.smarterp_map), '{}'::jsonb);
  elsif p_action = 'set_map' then
    insert into private.smarterp_map (kind, local_id, remote_id, remote_name) values (p_args ->> 'kind', p_args ->> 'local_id', p_args ->> 'remote_id', p_args ->> 'remote_name')
      on conflict (kind, local_id) do update set remote_id = excluded.remote_id, remote_name = excluded.remote_name, updated_at = now();
    return jsonb_build_object('ok', true);
  elsif p_action = 'run_status' then
    update private.smarterp_config set last_run = now(), last_error = p_args ->> 'error' where id = 1;
    return jsonb_build_object('ok', true);
  end if;
  raise exception 'bad action';
end $$;
revoke all on function public.masdar_smarterp_svc(text, jsonb) from public, anon, authenticated;
grant execute on function public.masdar_smarterp_svc(text, jsonb) to service_role;

-- 8) Scheduler: every 2 minutes, only when turned on and there is work
create or replace function private.smarterp_tick() returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from private.smarterp_config where id = 1 and enabled) then return; end if;
  if not exists (select 1 from private.smarterp_queue where (status in ('pending','error') and next_try_at <= now() and attempts < 6)
                 or (status = 'processing' and locked_at < now() - interval '10 minutes')) then return; end if;
  perform net.http_post(
    url := 'https://jwlhwldrbxsxzqonceru.supabase.co/functions/v1/masdar-smarterp',
    headers := jsonb_build_object('Content-Type', 'application/json',
      'x-masdar-cron', (select decrypted_secret from vault.decrypted_secrets where name = 'masdar_cron_token')),
    body := '{"action":"run"}'::jsonb, timeout_milliseconds := 60000);
end $$;
select cron.unschedule('masdar-smarterp') where exists (select 1 from cron.job where jobname = 'masdar-smarterp');
select cron.schedule('masdar-smarterp', '*/2 * * * *', 'select private.smarterp_tick()');
