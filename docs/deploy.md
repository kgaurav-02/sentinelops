# Deployment Guide (Prepare Only)

SentinelOps splits into two deployment targets:

1. **Frontend (`frontend/`)** — static React + Vite + TypeScript app (**Vercel**).
2. **Backend API (`backend/`)** — FastAPI container (**Fly.io** or **Railway**) with a Docker-capable host for the exploit sandbox.

> **Important:** Vercel serverless functions cannot run Docker containers. Do **not** deploy the exploit sandbox to Vercel.

---

## 1. Frontend on Vercel

1. Import the GitHub repository into Vercel.
2. Set **Root Directory** to `frontend`.
3. Build settings:
   - **Framework Preset:** Vite
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
4. Environment variables:
   - `VITE_API_BASE_URL` = your deployed backend URL (e.g. `https://sentinelops-api.fly.dev`)
5. Deploy. Note that **Offline Replay** works immediately even without a backend URL.

---

## 2. Backend API on Fly.io or Railway

> **Sandbox Requirement:** Running `SANDBOX_MODE=docker` requires access to a Docker daemon (e.g., a dedicated VM/host running Docker Engine or Docker-in-Docker). Managed PaaS containers without a Docker socket must either attach a remote Docker host or set `SANDBOX_MODE=disabled` (disabling live exploit execution).

### Option A: Fly.io (API)
1. Install `flyctl` and sign in (`fly auth login`).
2. From `backend/`:
   ```bash
   fly launch --dockerfile Dockerfile.api --no-deploy
   ```
3. Set secrets (never commit these):
   ```bash
   fly secrets set \
     ANTHROPIC_API_KEY=<your-key> \
     ANTHROPIC_MODEL=<your-model> \
     CORS_ALLOWED_ORIGINS=https://<your-vercel-app>.vercel.app \
     ENABLE_LIVE_LLM=true \
     SANDBOX_TIMEOUT_SECONDS=15
   ```
4. Deploy with `fly deploy`.

### Option B: Railway (API)
1. Create a new project from the GitHub repo and set **Root Directory** to `backend`.
2. Railway auto-detects `Dockerfile.api`.
3. Set the same environment variables as above in the Railway dashboard (`PORT=8000` if required).
4. Deploy and copy the generated public URL into Vercel's `VITE_API_BASE_URL`.

---

## 3. Sandbox Image Build
On your Docker-capable backend host:
```bash
cd backend
docker build -f Dockerfile.sandbox -t sentinelops-sandbox:latest .
```

## 4. What I Need from You to Deploy
- GitHub repo URL (if pushing remotely).
- Vercel account + deployed frontend URL (for `CORS_ALLOWED_ORIGINS`).
- Fly.io or Railway account + deployed backend URL (for `VITE_API_BASE_URL`).
- Confirm whether you want a Docker-capable VM for live `SANDBOX_MODE=docker` or `SANDBOX_MODE=disabled` for hosted API.
- Your `ANTHROPIC_API_KEY` and `ANTHROPIC_MODEL` entered directly in the cloud dashboard (never in chat/git).
