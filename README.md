# CMS Core API (GCP-ready baseline)

This repository contains:

1. `cms_core`: in-memory CMS domain logic (auth, content modeling, workflow, scheduling, takeovers).
2. `api`: FastAPI service layer exposing runtime endpoints.
3. Deployment artifacts for Google Cloud Run (`Dockerfile`, `cloudbuild.yaml`, and `deploy/cloudrun-service.yaml`).

## Local run

```bash
python3 -m pip install -r requirements.txt
uvicorn api.main:app --host 0.0.0.0 --port 8080
```

Health checks:

- `GET /healthz`
- `GET /readyz`

## API highlights

- `POST /auth/login`
- `POST /auth/logout/{token}`
- `POST /roles`
- `POST /channels`
- `GET /channels/{channel_id}/playout?at=`
- `POST /takeover-types`
- `GET /audit-log`

## Deploy to GCP Cloud Run

### Option A: Cloud Build pipeline

```bash
gcloud builds submit --config cloudbuild.yaml .
```

This pipeline builds a container image, pushes it to Artifact Registry, and deploys to Cloud Run.

### Option B: Manual deploy

```bash
PROJECT_ID="your-project"
REGION="us-central1"
IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/cms/cms-core-api:latest"

# Build + push
docker build -t "$IMAGE" .
docker push "$IMAGE"

# Deploy
gcloud run deploy cms-core-api \
  --image "$IMAGE" \
  --region "$REGION" \
  --platform managed \
  --allow-unauthenticated \
  --port 8080
```

## Important production note

The current persistence model is in-memory only. For production durability and multi-instance correctness,
replace in-memory dictionaries with persistent stores (e.g. Cloud SQL/Firestore/Redis) and external session state.

## Visual preview prototype

A static visual mock of a possible CMS console is available at `ui/index.html` for product/design review.
