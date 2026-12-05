#!/usr/bin/env bash
set -euo pipefail

# Configure via environment variables before deploying:
#   export GCP_PROJECT="your-gcp-project-id"
#   export GCP_REGION="us-central1"
#   export CLOUD_RUN_SERVICE="ckks-hal-sso"
#   # Optional: export GCP_ACCOUNT="you@example.org"

PROJECT="${GCP_PROJECT:?Set GCP_PROJECT to your Google Cloud project ID}"
REGION="${GCP_REGION:-us-central1}"
SERVICE="${CLOUD_RUN_SERVICE:-ckks-hal-sso}"

echo "Deploying $SERVICE to Cloud Run ($PROJECT / $REGION)..."
if [[ -n "${GCP_ACCOUNT:-}" ]]; then
  gcloud config set account "$GCP_ACCOUNT"
fi
gcloud config set project "$PROJECT"

gcloud run deploy "$SERVICE" \
  --source . \
  --region "$REGION" \
  --platform managed \
  --allow-unauthenticated \
  --memory 2Gi \
  --cpu 2 \
  --port 8080 \
  --max-instances 3
