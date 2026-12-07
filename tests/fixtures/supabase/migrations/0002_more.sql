create table public.ledger (id bigserial primary key, amount numeric);
alter table only public.ledger enable row level security;

-- VULN: RLS turned off, written with IF EXISTS / ONLY
alter table if exists public.invoices disable row level security;
alter table only public.receipts disable row level security;

-- VULN: `using (true)` for real client roles stays critical, even when
-- service_role is in the list too
create policy "anon ledger" on public.ledger for all to anon using (true);
create policy "mixed ledger" on public.ledger for update to authenticated, service_role using (true);
