locals {
  # The container's own domain is only known once it exists, and the server
  # must know its public URL (OAuth metadata, token audience). With a custom
  # domain the URL is known up front; otherwise it is fed back in through
  # var.public_url on a second apply.
  public_url = (
    var.custom_domain != "" ? "https://${var.custom_domain}" :
    var.public_url != "" ? var.public_url :
    "https://unset.invalid"
  )
}

resource "scaleway_registry_namespace" "main" {
  name        = var.name
  description = "Images for the ${var.name} MCP server"
  is_public   = false
}

resource "scaleway_container_namespace" "main" {
  name        = var.name
  description = "IMAP/SMTP MCP server for Claude"
}

resource "scaleway_container" "mcp" {
  name         = "mcp"
  description  = "Remote MCP server for one World4You mailbox"
  namespace_id = scaleway_container_namespace.main.id
  image        = "${scaleway_registry_namespace.main.endpoint}/${var.name}:${var.image_tag}"
  port         = 8080
  protocol     = "http1"

  # Authentication is done by the server itself (OAuth), so the endpoint is public.
  privacy                = "public"
  https_connections_only = true

  # Scale to zero when idle; one instance is plenty for one user.
  min_scale          = 0
  max_scale          = 1
  cpu_limit          = 140
  memory_limit_bytes = 256 * 1024 * 1024
  timeout            = 120

  environment_variables = {
    PUBLIC_URL       = local.public_url
    IMAP_HOST        = var.imap_host
    IMAP_PORT        = "993"
    SMTP_HOST        = var.smtp_host
    SMTP_PORT        = "587"
    MAIL_USER        = var.mail_user
    MAIL_FROM_NAME   = var.mail_from_name
    SEND_ENABLED     = tostring(var.send_enabled)
    TOKEN_GENERATION = tostring(var.token_generation)
  }

  secret_environment_variables = {
    MAIL_PASSWORD      = var.mail_password
    AUTH_PASSWORD_HASH = var.auth_password_hash
    SIGNING_KEY        = var.signing_key
  }

  startup_probe {
    http {
      path = "/healthz"
    }
    failure_threshold = 30
    interval          = "2s"
    timeout           = "1s"
  }
}

resource "scaleway_container_domain" "custom" {
  count        = var.custom_domain != "" ? 1 : 0
  container_id = scaleway_container.mcp.id
  hostname     = var.custom_domain
}
