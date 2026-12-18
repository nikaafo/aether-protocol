# HashiCorp Vault — dev-конфиг для локального bootstrap секретов edge.
# НЕ для production: storage "file" + no TLS; в проде используйте
# Consul/HA + unseal-ключа (см. terraform/vault.tf и README.md).
#
# Запуск: vault server -config=vault-config.hcl
storage "file" {
  path = "./vault-data"
}

listener "tcp" {
  address     = "127.0.0.1:8200"
  tls_disable = true
}

ui = true
api_proxy_ignore_redirects = true