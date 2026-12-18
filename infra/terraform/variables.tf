# Переменные Terraform. Значения — в terraform.tfvars / CI env (не в git).
variable "cloud_provider" {
  type        = string
  description = "kind | gke | eks | generic — какой кластер использовать"
  default     = "kind"
}

variable "kubeconfig_path" {
  type        = string
  description = "Путь к kubeconfig (пусто = системный ~/.kube/config)"
  default     = ""
}

variable "vault_addr" {
  type        = string
  description = "Адрес HashiCorp Vault (по умолчанию dev-сервер :8200)"
  default     = "http://127.0.0.1:8200"
}

variable "edge_image" {
  type        = string
  description = "Образ edge (тот же infra/Dockerfile). Для CI ставьте :<commit-sha>"
  default     = "ghcr.io/aether-protocol/aether-edge:latest"
}

variable "edge_replicas" {
  type        = number
  description = "Число реплик edge (production: ≥2)"
  default     = 2
}