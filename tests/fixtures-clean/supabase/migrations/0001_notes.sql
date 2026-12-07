-- ALTER TABLE [ IF EXISTS ] [ ONLY ] name: both optional words must still be
-- read as enabling RLS on the named table, not on a table called "if"/"only".
create table public.notes (id uuid primary key, owner uuid references auth.users);
alter table if exists public.notes enable row level security;

create table public.jobs (id bigserial primary key, payload jsonb);
alter table only jobs enable row level security;

create policy "own notes" on public.notes
  for all to authenticated
  using (auth.uid() = owner)
  with check (auth.uid() = owner);

-- service_role bypasses RLS anyway, so `using (true)` scoped to it alone
-- grants nothing. Not a finding.
create policy "workers manage jobs" on public.jobs for all to service_role using (true);
create policy "admins" on public.jobs for all to postgres, supabase_admin using (true) with check (true);
