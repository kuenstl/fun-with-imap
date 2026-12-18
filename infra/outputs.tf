output "registry_endpoint" {
  description = "Push images to <registry_endpoint>/<name>:<tag>."
  value       = scaleway_registry_namespace.main.endpoint
}

output "default_domain" {
  description = "Scaleway's own domain of the container; CNAME target for a custom domain."
  value       = trimprefix(scaleway_container.mcp.public_endpoint, "https://")
}

output "public_url" {
  description = "Base URL the server must be configured with."
  value       = var.custom_domain != "" ? "https://${var.custom_domain}" : scaleway_container.mcp.public_endpoint
}

output "connector_url" {
  description = "URL to enter as a custom connector in Claude."
  value       = "${var.custom_domain != "" ? "https://${var.custom_domain}" : scaleway_container.mcp.public_endpoint}/mcp"
}
