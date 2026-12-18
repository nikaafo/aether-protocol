# Data Retention — Aether

> Status: canonical policy · 2026-12-15 · owner: founders
> **Единый источник цифр по срокам хранения.** Код: `aether-control/src/retention.rs`
> (фоновая очистка `purge_expired`), значения тарифов: `saas-core/src/plans.rs`,
> операционные процедуры: `docs/RETENTION-RUNBOOK.md`.
> Если другой документ противоречит этой таблице — прав этот файл, остальные правятся.

## 1. Сроки по типам данных

| Данные | Free | Pilot | Annual | Enterprise |
|---|---|---|---|---|
| Действия (`actions`), журнал (`action_journal`), подписанные чеки (`receipts`), метрики (`usage_events`), согласования (`approvals`), сожжённые ключи идемпотентности (`idempotency_keys`) | **30 дней** | **90 дней** | **365 дней** | **по Order** (по умолчанию автоматически не удаляются) |
| Audit / security log (`audit_events`) | **12 месяцев (365 дней)** | 12 месяцев | 12 месяцев | 12 месяцев (или по Order) |
| Аккаунт, подписки, счета (`orgs`, `subscriptions`, `invoices`) | срок договора + обязательное хранение (налоговый/бухгалтерский учёт) | то же | то же | то же |
| Бэкапы (volume Postgres / `pg_dump`) | **35 дней** | 35 дней | 35 дней | 35 дней (или по Order) |
| Обращения в поддержку | 12 месяцев | 12 месяцев | 12 месяцев | 12 месяцев |

- **Legal hold** (`orgs.legal_hold = true`, миграция `0006_retention.sql`): автоматическое удаление всех строк выше для организации запрещено, пока флаг не снят.
- **Enterprise**: срок согласуется в Order (например 12 или 24 месяца); по умолчанию — без автоматического удаления.

## 2. Как это исполняется

- Ежедневная фоновая задача в `aether-control` (`main.rs`, период `CONTROL_RETENTION_SWEEP_SECS`, по умолчанию 86400 с) вызывает `ActionStore::purge_expired`:
  - срок для данных действия — `retention_days` тарифа из `saas-core`, перекрывается `CONTROL_RETENTION_DAYS`;
  - удаляются `action_journal`, `receipts`, `actions`, `usage_events`, `approvals`, `idempotency_keys` старше срока;
  - `audit_events` — старше `CONTROL_AUDIT_RETENTION_DAYS` (по умолчанию 365);
  - в организацию пишется audit-событие `retention.purged` со счётчиками; организации с `legal_hold` пропускаются (в отчёте `legalHold: true`);
  - повторный запуск идемпотентен (второй прогон ничего не удаляет).
- Тесты: `cargo test -p aether-control --test retention` (in-memory: истёк → удалено, свежее → на месте, legal hold, идемпотентность, окно аудита); `aether-control/tests/pg_store.rs::retention_purges_expired_actions_and_respects_legal_hold` (Postgres, нужен `DATABASE_URL`).
- Legal hold в Postgres: `ActionStore::set_legal_hold(org_id, bool)` (пишет audit `legal_hold.set`) или SQL `update orgs set legal_hold = true where id = '<org>'` в tenant-транзакции.

## 3. Удаление по запросу / при расторжении

- Сначала экспорт: чеки и журнал (`GET /v1/actions/:id/bundle`, выгрузки audit), при необходимости `pg_dump` строк организации.
- Удаление — в течение **30 дней** с даты подтверждённого запроса или расторжения (кроме legal hold и обязательного хранения).
- Процедура и команды: `docs/RETENTION-RUNBOOK.md`. Факт удаления логируется, по запросу выдаётся подтверждение.

## 4. История изменений

- 2026-12-15: цифры сведены к одной таблице (Free 30 / Starter·Pilot 90 / Growth·Annual 365 / Enterprise by Order; audit 12 мес; бэкапы 35 дней; удаление 30 дней). Раньше в `DPA.md`, `docs/legal/ledger/RETENTION.md`, `cabinet-spec.md`, `pricing-tiers.md`, `docs/business/ladder.json`, демо-кабинете и `saas-core` были разные значения (7/30/90, 30/365/730, 14/90/365/730); они приведены к этой таблице.
