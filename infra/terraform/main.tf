# Основные ресурсы: Kubernetes namespace + edge Deployment/Service/ConfigMap.
# Секреты сюда НЕ попадают (создаются через Vault bootstrap или kubectl).
#
# Запуск:
#   cd infra/terraform
#   terraform init && terraform plan && terraform apply
# (провайдер kubernetes использует текущий kubeconfig).

# Источник правды — YAML-манифесты в infra/k8s/*.yaml. Terraform применяет их
# декларативно через `kubernetes_manifest` (yamldecode), без kubectl-побочек:
# это idempotent-подход, аналог `kubectl apply -f` с отслеживанием state.

# Namespace aether (объявление здесь, в манифесте не дублируется).
resource "kubernetes_namespace" "aether" {
  metadata {
    name = "aether"
    labels = {
      app  = "aether"
      tier = "edge"
    }
  }
}

# Применение YAML-манифестов кластера (ConfigMap, Service, Deployment,
# ServiceMonitor). Каждый манифест — отдельный ресурс kubernetes_manifest,
# что даёт идемпотентность и корректный lifecycle (create/update/delete).

resource "kubernetes_manifest" "edge_configmap" {
  manifest   = yamldecode(file("${path.root}/../k8s/edge-configmap.yaml"))
  depends_on = [kubernetes_namespace.aether]
}

resource "kubernetes_manifest" "edge_service" {
  manifest   = yamldecode(file("${path.root}/../k8s/edge-service.yaml"))
  depends_on = [kubernetes_manifest.edge_configmap]
}

resource "kubernetes_manifest" "edge_deployment" {
  manifest   = yamldecode(file("${path.root}/../k8s/edge-deployment.yaml"))
  depends_on = [kubernetes_manifest.edge_configmap]
}

# ServiceMonitor требует наличие CRD prometheus-operator в кластере.
# Если CRD нет — закомментируйте этот ресурс (манифест вручную).
resource "kubernetes_manifest" "edge_servicemonitor" {
  manifest   = yamldecode(file("${path.root}/../k8s/prometheus-servicemonitor.yaml"))
  depends_on = [kubernetes_manifest.edge_deployment]
}

output "applied_manifests" {
  value = [
    "namespace.yaml",
    "edge-configmap.yaml",
    "edge-service.yaml",
    "edge-deployment.yaml",
    "prometheus-servicemonitor.yaml",
  ]
}