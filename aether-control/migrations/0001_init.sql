-- Action Ledger — durable multi-tenant schema (Postgres 16).
--
-- Инварианты, которые живут в этой схеме, а не в приложении:
--   * `idempotency_keys` (PK org_id, key) — единственная защита от повторного
--     исполнения, переживающая рестарт и параллельные запросы;
--   * `receipts` (unique org_id, action_id) — один receipt на действие;
--   * RLS по `app.org_id` включён на каждой tenant-таблице, поэтому запрос без
--     установленного tenant'а видит ноль строк (fail-closed);
--   * деньги — bigint в центах, ни одного float.

create table if not exists orgs (
  id text primary key,
  name text not null,
  slug text not null unique,
  plan_code text not null default 'free',
  stripe_customer_id text,
  created_at timestamptz not null default now()
);

create table if not exists users (
  id text primary key,
  org_id text not null references orgs(id) on delete cascade,
  email text not null,
  role text not null check (role in ('owner','admin','developer','viewer')),
  created_at timestamptz not null default now(),
  unique (org_id, email)
);

create table if not exists api_keys (
  id text primary key,
  org_id text not null references orgs(id) on delete cascade,
  name text not null,
  prefix text not null,
  hash text not null,
  role text not null check (role in ('owner','admin','developer','viewer')),
  last_used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists api_keys_org_idx on api_keys (org_id);

create table if not exists agents (
  id text not null,
  org_id text not null references orgs(id) on delete cascade,
  name text not null,
  description text not null default '',
  created_at timestamptz not null default now(),
  primary key (org_id, id)
);

create table if not exists policies (
  id text not null,
  org_id text not null references orgs(id) on delete cascade,
  name text not null,
  scope text not null default '',
  version text not null,
  mode text not null check (mode in ('shadow','enforce')),
  owner text not null,
  allowed_actions text[] not null default '{}',
  allowed_models text[] not null default '{}',
  max_cost_1m_tokens_cents bigint not null default 0,
  max_latency_budget_ms bigint not null default 0,
  require_route boolean not null default false,
  auto_approve_limit_cents bigint not null default 0,
  hard_cap_cents bigint not null default 0,
  forbid_irreversible boolean not null default false,
  forbid_duplicates boolean not null default true,
  rules text[] not null default '{}',
  updated_at timestamptz not null default now(),
  primary key (org_id, id)
);
-- Неизменяемая история политик: snapshot подписан (signed_at/signature) и не
-- перезаписывается; изменение политики всегда добавляет версию.
create table if not exists policy_versions (
  org_id text not null references orgs(id) on delete cascade,
  policy_id text not null,
  version text not null,
  snapshot jsonb not null,
  signed_at timestamptz,
  signature text,
  created_at timestamptz not null default now(),
  primary key (org_id, policy_id, version),
  foreign key (org_id, policy_id) references policies(org_id, id) on delete cascade
);

create table if not exists actions (
  id text primary key,
  org_id text not null references orgs(id) on delete cascade,
  task_id bigint not null default 0,
  agent_id text not null,
  workflow text not null default '',
  policy_id text not null,
  policy_version text not null,
  action text not null,
  target text not null,
  amount_cents bigint not null check (amount_cents >= 0),
  effect text not null check (effect in ('reversible','irreversible')),
  basis text[] not null default '{}',
  idempotency_key text not null,
  route jsonb,
  route_rule text,
  verdict text not null check (verdict in ('allow','deny','escalate')),
  rule text not null check (length(rule) > 0),
  status text not null check (status in ('approved','pending','executed','blocked','recovered','failed')),
  risk text not null default 'low',
  proof text,
  human_decision jsonb,
  created_at timestamptz not null default now(),
  executed_at timestamptz
);
create index if not exists actions_org_created_idx on actions (org_id, created_at desc, id desc);
create index if not exists actions_org_status_idx on actions (org_id, status);
-- Повтор запроса на создание ищет исходное действие по ключу идемпотентности.
create index if not exists actions_org_key_idx on actions (org_id, idempotency_key);

-- Терминальный статус последней записи журнала: Executed/Denied/Escalated/Failed/Recovered.
create table if not exists action_journal (
  id bigserial primary key,
  action_id text not null references actions(id) on delete cascade,
  agent text not null,
  agent_index int not null,
  attempt int not null,
  status text not null,
  reason text not null,
  at timestamptz not null default now()
);
create index if not exists action_journal_action_idx on action_journal (action_id, id);

-- Единственная защита, которая переживает рестарт: PK (org_id, key).
create table if not exists idempotency_keys (
  org_id text not null references orgs(id) on delete cascade,
  key text not null,
  action_id text not null,
  burned_at timestamptz not null default now(),
  primary key (org_id, key)
);

create table if not exists receipts (
  id text primary key,
  org_id text not null references orgs(id) on delete cascade,
  action_id text not null references actions(id) on delete cascade,
  spec text not null,
  payload jsonb not null,
  digest text not null,
  signature text,
  key_id text,
  issued_at timestamptz not null default now(),
  unique (org_id, action_id)
);
create index if not exists receipts_org_idx on receipts (org_id, issued_at desc);

create table if not exists approvals (
  org_id text not null references orgs(id) on delete cascade,
  idempotency_key text not null,
  approver text not null,
  decision text not null check (decision in ('approved','rejected')),
  reason text not null default '',
  at timestamptz not null default now(),
  primary key (org_id, idempotency_key)
);

create table if not exists usage_events (
  id bigserial primary key,
  org_id text not null references orgs(id) on delete cascade,
  action_id text not null,
  kind text not null check (kind in ('executed','blocked','duplicated','escalated','approved')),
  amount_cents bigint not null default 0,
  latency_ms bigint not null default 0,
  occurred_at timestamptz not null default now()
);
create index if not exists usage_events_org_time_idx on usage_events (org_id, occurred_at);

create table if not exists subscriptions (
  org_id text primary key references orgs(id) on delete cascade,
  plan_code text not null,
  current_period_end timestamptz,
  stripe_customer_id text,
  updated_at timestamptz not null default now()
);

create table if not exists invoices (
  id text primary key,
  org_id text not null references orgs(id) on delete cascade,
  period_start date not null,
  period_end date not null,
  amount_cents bigint not null check (amount_cents >= 0),
  status text not null default 'open',
  stripe_invoice_id text,
  created_at timestamptz not null default now()
);

create table if not exists audit_events (
  id bigserial primary key,
  org_id text not null references orgs(id) on delete cascade,
  actor text not null,
  entity_type text not null,
  entity_id text not null,
  action text not null,
  payload jsonb,
  at timestamptz not null default now()
);
create index if not exists audit_events_org_time_idx on audit_events (org_id, at desc);

-- ─── Row Level Security ─────────────────────────────────────────────────────
-- Каждая транзакция обязана выполнить
--   select set_config('app.org_id', $1, true);
-- Без него `current_setting(..., true)` возвращает NULL, сравнение — NULL,
-- и политика не пропускает ни одной строки. Это fail-closed.

do $$
declare
  t text;
begin
  foreach t in array array[
    'users','api_keys','agents','policies','policy_versions','actions',
    'idempotency_keys','receipts','approvals','usage_events','subscriptions',
    'invoices','audit_events'
  ] loop
    execute format('alter table %I enable row level security', t);
    execute format('alter table %I force row level security', t);
    execute format(
      'create policy tenant_isolation on %I using (org_id = current_setting(''app.org_id'', true)) with check (org_id = current_setting(''app.org_id'', true))',
      t
    );
  end loop;
end
$$;

-- action_journal не имеет org_id: изоляция идёт через родительское действие.
alter table action_journal enable row level security;
alter table action_journal force row level security;
create policy tenant_isolation on action_journal
  using (
    exists (
      select 1 from actions a
      where a.id = action_journal.action_id
        and a.org_id = current_setting('app.org_id', true)
    )
  )
  with check (
    exists (
      select 1 from actions a
      where a.id = action_journal.action_id
        and a.org_id = current_setting('app.org_id', true)
    )
  );

alter table orgs enable row level security;
alter table orgs force row level security;
create policy tenant_isolation on orgs
  using (id = current_setting('app.org_id', true))
  with check (id = current_setting('app.org_id', true));

