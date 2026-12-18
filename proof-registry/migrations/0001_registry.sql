-- Internet Evidence Layer: proof artifacts, attestations and API keys.
create table if not exists proof_artifacts (
  id text primary key,
  org_id text not null,
  profile text not null,
  profile_version text not null,
  subject_type text not null default 'artifact',
  subject_id text not null,
  public boolean not null default false,
  payload jsonb not null,
  digest text not null,
  signature text not null,
  key_id text not null,
  public_key_hex text not null,
  status text not null default 'claimed'
    check (status in ('claimed','attested','verified','disputed','retracted')),
  created_at timestamptz not null default now()
);
create index if not exists proof_artifacts_org_idx on proof_artifacts (org_id, created_at desc);
create index if not exists proof_artifacts_public_idx on proof_artifacts (public, status, created_at desc);

create table if not exists proof_attestations (
  id text primary key,
  artifact_id text not null references proof_artifacts(id) on delete cascade,
  verifier text not null,
  status text not null check (status in ('verified','disputed')),
  comment text not null default '',
  key_id text not null,
  public_key_hex text not null,
  signature text not null,
  created_at timestamptz not null default now(),
  unique (artifact_id, verifier, status)
);
create index if not exists proof_attestations_artifact_idx on proof_attestations (artifact_id, created_at);

-- Minimal API-key table until shared identity lands. Keys are stored as SHA-256
-- hashes; the raw key is shown once by the operator that creates it.
create table if not exists proof_api_keys (
  id text primary key,
  org_id text not null,
  name text not null default '',
  prefix text not null,
  hash text not null unique,
  role text not null default 'developer',
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists proof_api_keys_org_idx on proof_api_keys (org_id) where revoked_at is null;

-- RLS: normal reads are tenant-scoped. Public registry reads set
-- app.proof_public='on' inside a transaction.
alter table proof_artifacts enable row level security;
alter table proof_artifacts no force row level security;
drop policy if exists proof_artifacts_org on proof_artifacts;
create policy proof_artifacts_org on proof_artifacts
  using (
    org_id = current_setting('app.org_id', true)
    or current_setting('app.proof_public', true) = 'on'
  )
  with check (org_id = current_setting('app.org_id', true));

alter table proof_attestations enable row level security;
alter table proof_attestations no force row level security;
drop policy if exists proof_attestations_org on proof_attestations;
create policy proof_attestations_org on proof_attestations
  using (
    exists (
      select 1 from proof_artifacts a
      where a.id = proof_attestations.artifact_id
        and (
          a.org_id = current_setting('app.org_id', true)
          or current_setting('app.proof_public', true) = 'on'
        )
    )
  )
  with check (
    exists (
      select 1 from proof_artifacts a
      where a.id = proof_attestations.artifact_id
        and a.org_id = current_setting('app.org_id', true)
    )
  );

alter table proof_api_keys enable row level security;
alter table proof_api_keys no force row level security;
drop policy if exists proof_api_keys_auth on proof_api_keys;
create policy proof_api_keys_auth on proof_api_keys
  using (
    org_id = current_setting('app.org_id', true)
    or current_setting('app.api_key_auth', true) = 'on'
  )
  with check (org_id = current_setting('app.org_id', true));
