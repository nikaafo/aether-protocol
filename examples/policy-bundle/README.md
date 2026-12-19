# Policy bundle — подписанный, иначе не грузится

`aether-control` принимает политику из файла только с валидной Ed25519-подписью.
Неподписанный bundle, чужая подпись или изменённый лимит = **отказ старта**
(это S1 в [`docs/security/threat-model.md`](../../docs/security/threat-model.md)).

```bash
CONTROL_ADDR=127.0.0.1:8081 \
CONTROL_POLICY_BUNDLE=examples/policy-bundle/bundle.json \
CONTROL_POLICY_PUBLIC_KEY=66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3 \
  cargo run --bin aether-control
```

| Файл | Что это |
| --- | --- |
| `bundle.json` | Подписанный bundle: `refunds-limit-v3` (enforce) и `irreversible-deny-v1` (**enforce**, а не shadow — гейт пилота из threat-model §5) |

## Демо-ключ

Секрета в репозитории нет: seed выводится из публичной фразы.

```
seed       = sha256("aether-demo-signing-key-v1")      # 32 байта hex
key_id     = "aether-demo-2026"
public key = 66dab217a3ebf510eab576e25405499c70beb64bfe1ab526e0c348fe13f2b9e3
```

Тем же ключом подписаны примеры receipts в [`examples/policy-gate/receipts`](../policy-gate/receipts).
Проверено в CI: Rust (`policy_bundle_gate`, `signed_receipts`), Python (`test_receipt.py`,
`test_policy_gate.py`), TypeScript (`receipt.test.ts`) — все три реализации дают
**одни и те же байты подписи** на одном и том же receipt.

## Подписать свой bundle

```bash
cargo run -p aether-control --bin aether-policy-sign -- \
  --key "$(openssl rand -hex 32)" --key-id acme-policy-2026 \
  --in unsigned.json --out signed.json

# проверить, не загружая сервис
cargo run -p aether-control --bin aether-policy-sign -- \
  --verify --public-key <64 hex> --in signed.json
```

Подпись покрывает канонический JSON всего bundle без `signature` — то же правило,
что у receipt (spec §3.2), поэтому проверять можно любой реализацией.
