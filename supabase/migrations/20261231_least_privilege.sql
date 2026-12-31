-- Masdar: least privilege + shared rate limiting for the sign-in helper. Applied to Masdar 2026-12-31.
-- 1) The browser role only needs SELECT/INSERT/UPDATE/DELETE (all filtered by RLS).
--    TRUNCATE ignores RLS, so it must never be granted; REFERENCES/TRIGGER are not needed.
revoke truncate, references, trigger on table public.masdar_docs from authenticated, anon;
revoke truncate, references, trigger on table public.masdar_members from authenticated, anon;

-- 2) Attempt log used by the masdar-login function (service role only; not reachable from the API).
create table if not exists private.rate_hits (
  key text not null,
  at timestamptz not null default now()
);
create index if not exists rate_hits_key_at on private.rate_hits (key, at);
alter table private.rate_hits enable row level security;
revoke all on table private.rate_hits from public, anon, authenticated;
grant all on table private.rate_hits to service_role;
grant usage on schema private to service_role;

-- Counts recent attempts for a key, records this one, and drops entries older than a day.
create or replace function private.rate_hit(p_key text, p_window_seconds int) returns int
language plpgsql security definer set search_path = '' as $$
declare n int;
begin
  delete from private.rate_hits where at < now() - interval '1 day';
  select count(*) into n from private.rate_hits where key = p_key and at > now() - make_interval(secs => p_window_seconds);
  insert into private.rate_hits(key) values (p_key);
  return n;
end $$;
revoke all on function private.rate_hit(text, int) from public, anon, authenticated;
grant execute on function private.rate_hit(text, int) to service_role;

-- The API only serves the public schema, so the function gets a thin public entry point
-- that only the service role (the Edge Function) may execute.
create or replace function public.masdar_rate_hit(p_key text, p_window_seconds int) returns int
language sql security definer set search_path = '' as $$ select private.rate_hit(p_key, p_window_seconds); $$;
revoke all on function public.masdar_rate_hit(text, int) from public, anon, authenticated;
grant execute on function public.masdar_rate_hit(text, int) to service_role;
