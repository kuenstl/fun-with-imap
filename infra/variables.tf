variable "region" {
  description = "Scaleway region."
  type        = string
  default     = "fr-par"
}

variable "name" {
  description = "Base name for the registry, namespace and container."
  type        = string
  default     = "fun-with-imap"
}

variable "image_tag" {
  description = "Tag of the image to deploy (the commit SHA in CI)."
  type        = string
}

variable "custom_domain" {
  description = "Optional own hostname, e.g. mail-mcp.example.at. It needs a CNAME record pointing at the container's default domain (output default_domain) before it can be bound."
  type        = string
  default     = ""
}

variable "public_url" {
  description = "Public base URL when no custom domain is used. Unknown before the first apply; the deploy workflow reads it from the outputs and applies a second time."
  type        = string
  default     = ""
}

variable "imap_host" {
  type    = string
  default = "imap.world4you.com"
}

variable "smtp_host" {
  type    = string
  default = "smtp.world4you.com"
}

variable "mail_user" {
  description = "Mailbox login, normally the full email address."
  type        = string
}

variable "mail_from_name" {
  description = "Display name used when sending."
  type        = string
  default     = ""
}

variable "send_enabled" {
  description = "Whether the send_message tool may send mail."
  type        = bool
  default     = true
}

variable "token_generation" {
  description = "Increase to revoke every issued OAuth token."
  type        = number
  default     = 1
}

variable "mail_password" {
  description = "Mailbox password."
  type        = string
  sensitive   = true
}

variable "auth_password_hash" {
  description = "Argon2 hash of the owner password for the consent page (fun-with-imap hash-password)."
  type        = string
  sensitive   = true
}

variable "signing_key" {
  description = "At least 32 random characters used to sign OAuth tokens."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.signing_key) >= 32
    error_message = "signing_key must be at least 32 characters."
  }
}
