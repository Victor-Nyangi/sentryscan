create table public.profiles (id uuid primary key, email text, stripe_customer_id text);

-- Intentional: public content. Should be reported as informational, not critical.
create policy "anyone can read"
  on public.profiles
  for select
  using (true);

-- VULN: write path accepts any row from any caller
create policy "anyone can write"
  on public.profiles
  for insert
  with check (true);

-- VULN: no `for` clause means FOR ALL, so this covers writes too
create policy "wide open"
  on public.profiles
  using (true);

-- VULN: RLS turned off outright
alter table public.payments disable row level security;

-- VULN: table created and RLS never enabled anywhere
create table public.audit_log (id bigserial primary key, actor uuid, detail jsonb);

-- VULN: blanket grant to the unauthenticated role
grant all on public.audit_log to anon;
