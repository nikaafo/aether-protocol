-- Self-serve billing: subscription status/trial, invoice kind and idempotency,
-- and a daily usage rollup for the dashboard.
alter table subscriptions add column if not exists status text not null default 'active';
alter table subscriptions add column if not exists trial_ends_at timestamptz;

alter table invoices add column if not exists kind text not null default 'subscription';
create unique index if not exists invoices_org_kind_period_uidx
  on invoices (org_id, kind, period_start, period_end);

create table if not exists usage_daily (
  org_id text not null references orgs(id) on delete cascade,
  day date not null,
  executed bigint not null default 0,
  blocked bigint not null default 0,
  duplicated bigint not null default 0,
  escalated bigint not null default 0,
  primary key (org_id, day)
);
alter table usage_daily enable row level security;
alter table usage_daily force row level security;
drop policy if exists tenant_isolation on usage_daily;
create policy tenant_isolation on usage_daily
  using (org_id = current_setting('app.org_id', true))
  with check (org_id = current_setting('app.org_id', true));

-- The trial sweep needs to read all subscriptions without a tenant. It sets
-- `app.billing_sweep='on'` inside its transaction; writes still require org_id.
drop policy if exists tenant_isolation on subscriptions;
create policy tenant_isolation on subscriptions
  using (
    org_id = current_setting('app.org_id', true)
    or current_setting('app.billing_sweep', true) = 'on'
  )
  with check (org_id = current_setting('app.org_id', true));
