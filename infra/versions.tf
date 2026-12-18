terraform {
  required_version = ">= 1.8"

  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "~> 2.95"
    }
  }

  # State lives in a Scaleway Object Storage bucket (S3 compatible). The
  # bucket name is passed at init time: -backend-config="bucket=<name>".
  # Credentials come from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY, set to
  # the Scaleway API key.
  backend "s3" {
    key    = "fun-with-imap.tfstate"
    region = "fr-par"
    endpoints = {
      s3 = "https://s3.fr-par.scw.cloud"
    }
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
    skip_s3_checksum            = true
  }
}

# Credentials and project come from SCW_ACCESS_KEY, SCW_SECRET_KEY and
# SCW_DEFAULT_PROJECT_ID.
provider "scaleway" {
  region = var.region
  zone   = "${var.region}-1"
}
