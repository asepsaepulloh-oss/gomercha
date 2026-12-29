-- GoMerch Multi-Merchant & User Account Schema for Supabase (PostgreSQL)
-- Paste this into Supabase Dashboard -> SQL Editor -> Run
-- Safe to re-run even if earlier tables already exist.

create table if not exists public.app_users (
  id text primary key,
  email text not null unique,
  name text not null,
  password_hash text not null,
  merchant_id text,
  merchant_name text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists app_users_email_idx on public.app_users(email);

create table if not exists public.app_sessions (
  token_hash text primary key,
  user_id text not null references public.app_users(id) on delete cascade,
  expires_at bigint not null,
  created_at timestamptz not null default now()
);

create index if not exists app_sessions_user_idx on public.app_sessions(user_id);

create table if not exists public.merchants (
  merchant_id text primary key,
  owner_user_id text references public.app_users(id) on delete set null,
  merchant_name text,
  master_qris text,
  master_info jsonb,
  master_updated_at timestamptz,
  gobiz jsonb,
  webhook jsonb,
  updated_at timestamptz not null default now()
);

alter table public.merchants add column if not exists owner_user_id text;

create table if not exists public.api_keys (
  id text primary key,
  merchant_id text not null references public.merchants(merchant_id) on delete cascade,
  label text not null,
  prefix text not null,
  hash text not null unique,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);

create index if not exists api_keys_merchant_idx on public.api_keys(merchant_id);

create table if not exists public.qris_sessions (
  id text primary key,
  merchant_id text,
  qr_key text not null,
  amount bigint not null,
  base_amount bigint not null,
  source text not null default 'dashboard',
  reference_id text,
  qr_string text,
  status text not null default 'PENDING',
  created_ms bigint not null,
  created_at timestamptz not null,
  expires_at timestamptz not null,
  paid_at timestamptz,
  payment jsonb,
  webhook jsonb
);

create index if not exists qris_sessions_merchant_idx on public.qris_sessions(merchant_id, created_ms desc);
create index if not exists qris_sessions_ref_idx on public.qris_sessions(merchant_id, reference_id);

create table if not exists public.payment_claims (
  claim_key text primary key,
  merchant_id text not null,
  owner text not null,
  claimed_at bigint not null
);

-- Lock down all tables: only the server-side Supabase secret / service_role key can read/write.
alter table public.app_users enable row level security;
alter table public.app_sessions enable row level security;
alter table public.merchants enable row level security;
alter table public.api_keys enable row level security;
alter table public.qris_sessions enable row level security;
alter table public.payment_claims enable row level security;
