-- Retention (docs/RETENTION.md): legal hold на организацию + доступ фоновой
-- очистке к списку организаций.
--
-- `legal_hold = true` — автоматическое удаление данных организации
-- запрещено (действия, журнал, чеки, метрики, ключи и audit-события
-- сохраняются), пока флаг не снят. Флаг действует на уровне организации.
alter table orgs add column if not exists legal_hold boolean not null default false;

-- Retention sweep читает (id, plan_code, legal_hold) по всем организациям в
-- одной транзакции с `app.retention_sweep='on'`; записи по-прежнему меняются
-- только в tenant-транзакции (`app.org_id`).
drop policy if exists tenant_isolation on orgs;
create policy tenant_isolation on orgs
  using (
    id = current_setting('app.org_id', true)
    or current_setting('app.retention_sweep', true) = 'on'
  )
  with check (id = current_setting('app.org_id', true));
