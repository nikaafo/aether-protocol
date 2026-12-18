-- Issuer public keys. JWKS must be readable without a tenant: these are public
-- verification keys, never secrets, so this table is intentionally not under
-- RLS. `org_id` is null for deployment-wide keys.
create table if not exists signing_keys (
  key_id text primary key,
  org_id text,
  public_hex text not null,
  created_at timestamptz not null default now(),
  retired_at timestamptz
);

create index if not exists signing_keys_created_idx
  on signing_keys (created_at);
