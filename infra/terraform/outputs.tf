# Выходные значения для CI/оператора: как обращаться к edge.
output "namespace" {
  value = kubernetes_namespace.aether.name
}

output "edge_service_endpoint" {
  value       = "http://<service-ip>:9000" # IP Service edge (см. kubectl get svc)
  description = "Внутренний endpoint edge в кластере (ClusterIP). Внешний — через ingress."
}

output "vault_edge_secrets_path" {
  value       = "secret/edge/*"
  description = "Монтирование секретов edge в Vault (read-only для pod'ов)."
}

output "vault_edge_role" {
  value = vault_approle_auth_backend_role.edge.role_name
}