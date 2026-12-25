-- Enable UUID extension
create extension if not exists "pgcrypto";

-- Helper trigger for updated_at
create or replace function public.set_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- 1. PROFILES
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  business_name text not null default 'Lakshya Exhibition',
  whatsapp_number text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Auto-create profile when a user registers
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, full_name, business_name)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'full_name', ''),
    coalesce(new.raw_user_meta_data->>'business_name', 'Lakshya Exhibition')
  );
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 2. EXHIBITIONS (VENUES & 3D LAYOUTS)
create table public.exhibitions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  location text not null,
  start_date date not null,
  end_date date not null,
  layout_config jsonb not null default '{}'::jsonb,
  floorplan_image_url text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index idx_exhibitions_user_id on public.exhibitions(user_id);

-- 3. STALLS (BOOKINGS + PAYMENT SUMMARY)
create table public.stalls (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  exhibition_id uuid not null references public.exhibitions(id) on delete cascade,
  stall_code text not null,
  stall_type text not null default 'standard' check (stall_type in ('standard', 'premium', 'stage', 'highlight')),
  status text not null default 'available' check (status in ('available', 'booked', 'reserved')),
  owner_name text,
  brand_name text,
  category text,
  owner_phone text,
  total_amount numeric(10,2) not null default 0 check (total_amount >= 0),
  amount_paid numeric(10,2) not null default 0 check (amount_paid >= 0),
  balance_amount numeric(10,2) generated always as (greatest(total_amount - amount_paid, 0)) stored,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (exhibition_id, stall_code)
);
create index idx_stalls_user_id on public.stalls(user_id);
create index idx_stalls_exhibition_id on public.stalls(exhibition_id);

-- 4. STALL PAYMENTS (INSTALLMENT LEDGER)
create table public.stall_payments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  stall_id uuid not null references public.stalls(id) on delete cascade,
  amount numeric(10,2) not null check (amount > 0),
  payment_method text not null default 'upi' check (payment_method in ('upi', 'cash', 'bank_transfer', 'card')),
  reference_note text,
  paid_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);
create index idx_stall_payments_user_id on public.stall_payments(user_id);
create index idx_stall_payments_stall_id on public.stall_payments(stall_id);

-- 5. CUSTOMERS (SCANNED VIA GEMINI VISION OR MANUAL)
create table public.customers (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  exhibition_id uuid references public.exhibitions(id) on delete set null,
  full_name text not null,
  phone text not null,
  interest_category text,
  source text not null default 'camera_scan' check (source in ('camera_scan', 'manual', 'whatsapp')),
  created_at timestamptz not null default now()
);
create index idx_customers_user_id on public.customers(user_id);

-- 6. CALENDAR NOTES
create table public.calendar_notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  note_date date not null,
  title text not null default '',
  content text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index idx_calendar_notes_user_date on public.calendar_notes(user_id, note_date);

-- 7. WHATSAPP WEBHOOK EVENTS (IDEMPOTENCY / DEDUPLICATION)
create table public.whatsapp_events (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id) on delete cascade,
  wamid text not null unique,
  sender_id text not null,
  event_type text not null,
  status text not null default 'received',
  event_timestamp bigint,
  created_at timestamptz not null default now()
);
create index idx_whatsapp_events_user_id on public.whatsapp_events(user_id);

-- Apply updated_at triggers
create trigger trg_profiles_updated before update on public.profiles for each row execute function public.set_updated_at();
create trigger trg_exhibitions_updated before update on public.exhibitions for each row execute function public.set_updated_at();
create trigger trg_stalls_updated before update on public.stalls for each row execute function public.set_updated_at();
create trigger trg_calendar_notes_updated before update on public.calendar_notes for each row execute function public.set_updated_at();

-- =====================================================================
-- ROW LEVEL SECURITY (RLS) POLICIES — STRICT PER-USER ISOLATION
-- =====================================================================
alter table public.profiles enable row level security;
alter table public.exhibitions enable row level security;
alter table public.stalls enable row level security;
alter table public.stall_payments enable row level security;
alter table public.customers enable row level security;
alter table public.calendar_notes enable row level security;
alter table public.whatsapp_events enable row level security;

-- PROFILES (user can only view/edit own profile)
create policy "profiles_select_own" on public.profiles for select using ((select auth.uid()) = id);
create policy "profiles_update_own" on public.profiles for update using ((select auth.uid()) = id) with check ((select auth.uid()) = id);

-- EXHIBITIONS
create policy "exhibitions_select_own" on public.exhibitions for select using ((select auth.uid()) = user_id);
create policy "exhibitions_insert_own" on public.exhibitions for insert with check ((select auth.uid()) = user_id);
create policy "exhibitions_update_own" on public.exhibitions for update using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "exhibitions_delete_own" on public.exhibitions for delete using ((select auth.uid()) = user_id);

-- STALLS
create policy "stalls_select_own" on public.stalls for select using ((select auth.uid()) = user_id);
create policy "stalls_insert_own" on public.stalls for insert with check ((select auth.uid()) = user_id);
create policy "stalls_update_own" on public.stalls for update using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "stalls_delete_own" on public.stalls for delete using ((select auth.uid()) = user_id);

-- STALL PAYMENTS
create policy "payments_select_own" on public.stall_payments for select using ((select auth.uid()) = user_id);
create policy "payments_insert_own" on public.stall_payments for insert with check ((select auth.uid()) = user_id);
create policy "payments_update_own" on public.stall_payments for update using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "payments_delete_own" on public.stall_payments for delete using ((select auth.uid()) = user_id);

-- CUSTOMERS
create policy "customers_select_own" on public.customers for select using ((select auth.uid()) = user_id);
create policy "customers_insert_own" on public.customers for insert with check ((select auth.uid()) = user_id);
create policy "customers_update_own" on public.customers for update using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "customers_delete_own" on public.customers for delete using ((select auth.uid()) = user_id);

-- CALENDAR NOTES
create policy "notes_select_own" on public.calendar_notes for select using ((select auth.uid()) = user_id);
create policy "notes_insert_own" on public.calendar_notes for insert with check ((select auth.uid()) = user_id);
create policy "notes_update_own" on public.calendar_notes for update using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "notes_delete_own" on public.calendar_notes for delete using ((select auth.uid()) = user_id);

-- WHATSAPP EVENTS (users can read only their own events; service role writes inbound webhooks)
create policy "wa_events_select_own" on public.whatsapp_events for select using ((select auth.uid()) = user_id);