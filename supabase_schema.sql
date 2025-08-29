
-- Enable required extensions (may already be enabled)
create extension if not exists pgcrypto;
create extension if not exists pgjwt;

-- ===== ENUMS =====
do $$ begin
  create type txn_type as enum ('deposit','withdrawal','transfer_in','transfer_out');
exception when duplicate_object then null; end $$;

-- ===== TABLES =====

-- Profiles (1:1 with auth.users)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  created_at timestamptz default now()
);

-- Accounts
create table if not exists public.accounts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  account_number text unique not null,
  currency text not null default 'GHS',
  balance numeric(14,2) not null default 0,
  created_at timestamptz not null default now()
);

-- Transactions
create table if not exists public.transactions (
  id bigserial primary key,
  account_id uuid not null references public.accounts(id) on delete cascade,
  type txn_type not null,
  amount numeric(14,2) not null check (amount > 0),
  memo text,
  related_account text,
  initiated_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

-- Useful indexes
create index if not exists idx_accounts_user on public.accounts(user_id);
create index if not exists idx_tx_account_time on public.transactions(account_id, created_at desc);

-- ===== RLS =====
alter table public.accounts enable row level security;
alter table public.transactions enable row level security;
alter table public.profiles enable row level security;

-- A user can see/update only their own profile
create policy if not exists "Profile: owners read"
  on public.profiles for select to authenticated
  using (id = auth.uid());
create policy if not exists "Profile: owners upsert"
  on public.profiles for insert to authenticated
  with check (id = auth.uid());
create policy if not exists "Profile: owners update"
  on public.profiles for update to authenticated
  using (id = auth.uid())
  with check (id = auth.uid());

-- Accounts: users can view only their accounts
create policy if not exists "Accounts: owners read"
  on public.accounts for select to authenticated
  using (user_id = auth.uid());

-- No direct inserts/updates/deletes by clients; RPCs handle that
create policy if not exists "Accounts: block writes"
  on public.accounts for all to authenticated
  using (false) with check (false);

-- Transactions: owners can read their account transactions
create policy if not exists "Tx: owners read"
  on public.transactions for select to authenticated
  using (account_id in (select id from public.accounts where user_id = auth.uid()));

-- Block client-side writes (use RPC)
create policy if not exists "Tx: block writes"
  on public.transactions for all to authenticated
  using (false) with check (false);

-- ===== HELPERS =====

-- Generate a 10-digit account number starting with 77 (example)
create or replace function public.generate_account_number() returns text
language plpgsql as $$
declare acc text;
begin
  loop
    acc := '77' || lpad((floor(random()*1e8))::int::text, 8, '0');
    exit when not exists (select 1 from public.accounts where account_number = acc);
  end loop;
  return acc;
end; $$;

-- Create primary account for current user if missing, and return it
create or replace function public.create_primary_account_if_missing() returns public.accounts
language plpgsql security definer set search_path = public as $$
declare acct public.accounts;
begin
  select * into acct from public.accounts where user_id = auth.uid() limit 1;
  if acct.id is not null then
    return acct;
  end if;

  insert into public.accounts (user_id, account_number)
  values (auth.uid(), public.generate_account_number())
  returning * into acct;

  -- Optionally create a profile row
  insert into public.profiles (id) values (auth.uid())
  on conflict (id) do nothing;

  return acct;
end; $$;

-- ===== CORE MONEY MOVEMENT RPCs =====

-- Deposit into caller's primary account
create or replace function public.deposit(p_amount numeric, p_memo text default null)
returns public.accounts
language plpgsql security definer set search_path = public as $$
declare acct public.accounts;
begin
  if p_amount is null or p_amount <= 0 then
    raise exception 'Invalid amount';
  end if;

  select * into acct from public.accounts where user_id = auth.uid() order by created_at asc limit 1 for update;
  if acct.id is null then raise exception 'No account found for user'; end if;

  update public.accounts set balance = balance + p_amount where id = acct.id returning * into acct;
  insert into public.transactions(account_id, type, amount, memo, initiated_by)
  values (acct.id, 'deposit', p_amount, p_memo, auth.uid());

  return acct;
end; $$;

-- Withdraw from caller's primary account
create or replace function public.withdraw(p_amount numeric, p_memo text default null)
returns public.accounts
language plpgsql security definer set search_path = public as $$
declare acct public.accounts;
begin
  if p_amount is null or p_amount <= 0 then
    raise exception 'Invalid amount';
  end if;

  select * into acct from public.accounts where user_id = auth.uid() order by created_at asc limit 1 for update;
  if acct.id is null then raise exception 'No account found for user'; end if;
  if acct.balance < p_amount then raise exception 'Insufficient funds'; end if;

  update public.accounts set balance = balance - p_amount where id = acct.id returning * into acct;
  insert into public.transactions(account_id, type, amount, memo, initiated_by)
  values (acct.id, 'withdrawal', p_amount, p_memo, auth.uid());

  return acct;
end; $$;

-- Transfer from caller's primary account to another account number
create or replace function public.transfer(p_to_account_number text, p_amount numeric, p_memo text default null)
returns table (from_account public.accounts, to_account public.accounts)
language plpgsql security definer set search_path = public as $$
declare from_acct public.accounts; to_acct public.accounts;
begin
  if p_amount is null or p_amount <= 0 then raise exception 'Invalid amount'; end if;
  if p_to_account_number is null or length(p_to_account_number) < 6 then raise exception 'Invalid recipient account'; end if;

  select * into from_acct from public.accounts where user_id = auth.uid() order by created_at asc limit 1 for update;
  if from_acct.id is null then raise exception 'No account found for user'; end if;

  select * into to_acct from public.accounts where account_number = p_to_account_number limit 1 for update;
  if to_acct.id is null then raise exception 'Recipient account not found'; end if;
  if from_acct.id = to_acct.id then raise exception 'Cannot transfer to same account'; end if;
  if from_acct.balance < p_amount then raise exception 'Insufficient funds'; end if;

  -- Atomic balance updates
  update public.accounts set balance = balance - p_amount where id = from_acct.id returning * into from_acct;
  update public.accounts set balance = balance + p_amount where id = to_acct.id returning * into to_acct;

  insert into public.transactions(account_id, type, amount, memo, related_account, initiated_by)
    values (from_acct.id, 'transfer_out', p_amount, p_memo, to_acct.account_number, auth.uid());
  insert into public.transactions(account_id, type, amount, memo, related_account, initiated_by)
    values (to_acct.id, 'transfer_in', p_amount, p_memo, from_acct.account_number, auth.uid());

  return query select from_acct, to_acct;
end; $$;

-- ===== SECURITY NOTES =====
-- All RPCs are SECURITY DEFINER with search_path set to public.
-- They rely on auth.uid() and RLS to constrain access.
