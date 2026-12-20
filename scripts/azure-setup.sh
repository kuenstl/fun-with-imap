#!/usr/bin/env bash
# One-time Azure setup for fun-with-imap: resource group, Container Apps
# environment, the container app with its secrets, and the identity GitHub
# Actions deploys with (OIDC, no stored Azure secret).
#
# Usage, after `az login`:
#   set -a; . ./.env; set +a        # MAIL_USER, MAIL_PASSWORD, AUTH_PASSWORD_HASH
#   SUBSCRIPTION=<name or id> scripts/azure-setup.sh
#
# Secrets go to Azure only, never to GitHub. A new SIGNING_KEY is generated
# unless one is set. Re-running updates the app's settings and secrets.
set -euo pipefail

: "${SUBSCRIPTION:?set SUBSCRIPTION}"
: "${MAIL_USER:?}" "${MAIL_PASSWORD:?}" "${AUTH_PASSWORD_HASH:?}"
LOCATION="${LOCATION:-italynorth}"
RG="${RG:-rg-fun-with-imap}"
ENV_NAME="${ENV_NAME:-cae-fun-with-imap}"
APP="${APP:-fun-with-imap}"
REPO="${REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
SIGNING_KEY="${SIGNING_KEY:-$(openssl rand -base64 48 | tr -d '\n')}"
SEND_ENABLED="${SEND_ENABLED:-false}"

az account set --subscription "$SUBSCRIPTION"
SUB_ID="$(az account show --query id -o tsv)"
TENANT_ID="$(az account show --query tenantId -o tsv)"

az provider register -n Microsoft.App --wait
az group create -n "$RG" -l "$LOCATION" -o none
# No Log Analytics workspace: it would be the only part that costs money.
# `az containerapp logs show` still streams the console log.
if ! az containerapp env show -g "$RG" -n "$ENV_NAME" -o none 2>/dev/null; then
  az containerapp env create -g "$RG" -n "$ENV_NAME" -l "$LOCATION" --logs-destination none -o none
fi
ENV_ID="$(az containerapp env show -g "$RG" -n "$ENV_NAME" --query id -o tsv)"
DOMAIN="$(az containerapp env show -g "$RG" -n "$ENV_NAME" --query properties.defaultDomain -o tsv)"

# Keep the running image on re-runs; a placeholder until the first deploy.
IMAGE="$(az containerapp show -g "$RG" -n "$APP" --query 'properties.template.containers[0].image' -o tsv 2>/dev/null \
  || echo mcr.microsoft.com/k8se/quickstart:latest)"

# The app definition goes through a private temporary file, so no secret
# appears on a command line.
body="$(mktemp)"
trap 'rm -f "$body"' EXIT
chmod 600 "$body"
ENV_ID="$ENV_ID" FQDN="$APP.$DOMAIN" IMAGE="$IMAGE" LOCATION="$LOCATION" \
SIGNING_KEY="$SIGNING_KEY" SEND_ENABLED="$SEND_ENABLED" python3 -I - > "$body" <<'PY'
import json, os
e = os.environ
plain = {
    "PUBLIC_URL": "https://" + e["FQDN"],
    "PORT": "8080",
    "IMAP_HOST": e.get("IMAP_HOST", "imap.world4you.com"),
    "IMAP_PORT": "993",
    "SMTP_HOST": e.get("SMTP_HOST", "smtp.world4you.com"),
    "SMTP_PORT": "587",
    "MAIL_USER": e["MAIL_USER"],
    "SEND_ENABLED": e["SEND_ENABLED"],
    "SEND_RATE_PER_HOUR": e.get("SEND_RATE_PER_HOUR", "20"),
    "TOKEN_GENERATION": e.get("TOKEN_GENERATION", "1"),
}
if e.get("MAIL_FROM_NAME"):
    plain["MAIL_FROM_NAME"] = e["MAIL_FROM_NAME"]
secrets = {
    "mail-password": ("MAIL_PASSWORD", e["MAIL_PASSWORD"]),
    "auth-password-hash": ("AUTH_PASSWORD_HASH", e["AUTH_PASSWORD_HASH"]),
    "signing-key": ("SIGNING_KEY", e["SIGNING_KEY"]),
}
print(json.dumps({
    "location": e["LOCATION"],
    "properties": {
        "managedEnvironmentId": e["ENV_ID"],
        "configuration": {
            "activeRevisionsMode": "Single",
            "ingress": {"external": True, "targetPort": 8080, "transport": "http", "allowInsecure": False},
            "secrets": [{"name": n, "value": v} for n, (_, v) in secrets.items()],
        },
        "template": {
            "containers": [{
                "name": "mcp",
                "image": e["IMAGE"],
                "resources": {"cpu": 0.25, "memory": "0.5Gi"},
                "env": [{"name": k, "value": v} for k, v in plain.items()]
                     + [{"name": var, "secretRef": n} for n, (var, _) in secrets.items()],
            }],
            # Scale to zero: costs nothing while idle, within the free grant otherwise.
            "scale": {"minReplicas": 0, "maxReplicas": 1,
                      "rules": [{"name": "http", "http": {"metadata": {"concurrentRequests": "50"}}}]},
        },
    },
}))
PY
az rest --method put -o none \
  --url "https://management.azure.com/subscriptions/$SUB_ID/resourceGroups/$RG/providers/Microsoft.App/containerApps/$APP?api-version=2024-03-01" \
  --body @"$body"

# Deploy identity for GitHub Actions: OIDC from the `production` environment
# only, allowed to manage this resource group and nothing else.
SP_NAME="github-$APP-deploy"
CLIENT_ID="$(az ad app list --display-name "$SP_NAME" --query '[0].appId' -o tsv)"
if [[ -z "$CLIENT_ID" ]]; then
  CLIENT_ID="$(az ad app create --display-name "$SP_NAME" --query appId -o tsv)"
  az ad sp create --id "$CLIENT_ID" -o none
fi
# GitHub's OIDC subject names owner and repository with their numeric IDs.
SUBJECT="$(gh api "repos/$REPO" -q '"repo:\(.owner.login)@\(.owner.id)/\(.name)@\(.id):environment:production"')"
CRED="{
  \"name\": \"github-production\",
  \"issuer\": \"https://token.actions.githubusercontent.com\",
  \"subject\": \"$SUBJECT\",
  \"audiences\": [\"api://AzureADTokenExchange\"]
}"
CRED_ID="$(az ad app federated-credential list --id "$CLIENT_ID" --query "[?name=='github-production'].id" -o tsv)"
if [[ -z "$CRED_ID" ]]; then
  az ad app federated-credential create --id "$CLIENT_ID" --parameters "$CRED" -o none
else
  az ad app federated-credential update --id "$CLIENT_ID" --federated-credential-id "$CRED_ID" --parameters "$CRED" -o none
fi
az role assignment create --assignee "$CLIENT_ID" --role Contributor \
  --scope "/subscriptions/$SUB_ID/resourceGroups/$RG" -o none

# GitHub: the environment (main branch only) and plain repository variables
# (the deploy job's `if` cannot see environment variables). No secrets.
gh api -X PUT "repos/$REPO/environments/production" --input - -o /dev/null <<'JSON'
{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
gh api -X POST "repos/$REPO/environments/production/deployment-branch-policies" \
  -f name=main -f type=branch -o /dev/null 2>/dev/null || true
for kv in "AZURE_CLIENT_ID=$CLIENT_ID" "AZURE_TENANT_ID=$TENANT_ID" "AZURE_SUBSCRIPTION_ID=$SUB_ID" \
          "AZURE_RESOURCE_GROUP=$RG" "AZURE_CONTAINER_APP=$APP"; do
  gh variable set "${kv%%=*}" --repo "$REPO" --body "${kv#*=}"
done

echo "Connector URL: https://$APP.$DOMAIN/mcp"
