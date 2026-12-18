-- Generic-webhook connector on a policy (docs/CONNECTOR.md).
--
-- После реального исполнения (`execute`, не shadow) control plane делает POST
-- на `connector_url` и пишет результат в журнал действия (`status='connector'`).
-- Deny/duplicate коннектор не вызывают. Пусто = коннектора нет.
alter table policies add column if not exists connector_url text not null default '';
