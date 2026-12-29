-- GoMerch Multi-Merchant Schema for Supabase (PostgreSQL)
-- Paste this into Supabase Dashboard -> SQL Editor -> Run

create table if not exists public.merchants (
  merchant_id text primary key,
  merchant_name text,
  master_qris text,
  master_info jsonb,
  master_updated_at timestamptz,
  gobiz jsonb,
  webhook jsonb,
  updated_at timestamptz not null default now()
);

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

-- Lock down all tables: only the server-side SUPABASE_SERVICE_ROLE_KEY can read/write.
alter table public.merchants enable row level security;
alter table public.api_keys enable row level security;
alter table public.qris_sessions enable row level security;
alter table public.payment_claims enable row level security;
