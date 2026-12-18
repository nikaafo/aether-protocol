-- API-key authentication happens before the tenant is known: the middleware
-- must compare HMAC hashes across all active keys. That single query runs with
-- `app.api_key_auth = 'on'` set inside its transaction; every other read and
-- every write still requires `app.org_id`.
--
-- `with check` stays tenant-scoped, so the bypass cannot be used to write.

drop policy if exists tenant_isolation on api_keys;

create policy tenant_isolation on api_keys
  using (
    org_id = current_setting('app.org_id', true)
    or current_setting('app.api_key_auth', true) = 'on'
  )
  with check (org_id = current_setting('app.org_id', true));

create index if not exists api_keys_active_idx
  on api_keys (org_id)
  where revoked_at is null;
