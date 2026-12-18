# Terraform providers.
# Провайдеры выбираются переменными в terraform.tfvars / CI:
#   cloud_provider = "kind" | "gke" | "eks" | "generic"
# По умолчанию — локальный kind (для разработки/демо), без cloud-креденшалов.
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    kind = {
      source  = "kbst/kind"
      version = "~> 1.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.0"
    }
    vault = {
      source  = "hashicorp/vault"
      version = "~> 4.0"
    }
  }
}

provider "kind" {
  # kbst/kind: управляет локальным kind-кластером через Terraform
  # (опционально; в проде используется настоящий облачный кластер).
  enabled = var.cloud_provider == "kind"
}

provider "kubernetes" {
  # Управляет ресурсами в уже существующем кластере:
  # kubeconfig из env KUBECONFIG / ~/.kube/config.
  # Для GKE/EKS используйте соответствующий kubeconfig/имя кластера.
  config_path = var.kubeconfig_path != "" ? var.kubeconfig_path : null
}

provider "vault" {
  # Для bootstrap секретов edge (см. infra/vault/).
  # Адрес по умолчанию — http://127.0.0.1:8200 (dev-сервер Vault).
  address = var.vault_addr
}