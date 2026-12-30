# Deployment Guide

You can deploy **both** SentinelOps services on **Railway** from the GitHub repository (`https://github.com/kgaurav-02/sentinelops`), or use **Vercel + Fly.io/Railway**.

> **Important Sandbox Note:** Standard Railway containers do **not** provide a Docker daemon socket (`/var/run/docker.sock`). On hosted Railway without a separate Docker-capable VM (`DOCKER_HOST`), set **`SANDBOX_MODE=disabled`** on the backend service. **Offline Replay** in the frontend works completely client-side with zero backend or Docker dependency.

---

## Option 1: Both Frontend & Backend on Railway (Recommended)

Create **one Railway project** with **two services** connected to `kgaurav-02/sentinelops`:

### Service 1: Backend API (`sentinelops-api`)
1. **New Service → GitHub Repo → `kgaurav-02/sentinelops`**.
2. **Settings → Root Directory:** `backend`
3. **Settings → Dockerfile Path:** `Dockerfile.api` *(respects Railway's `$PORT` automatically)*
4. **Variables** *(enter secrets only in Railway dashboard — never commit)*:
   ```dotenv
   APP_ENV=production
   SANDBOX_MODE=disabled
   SANDBOX_TIMEOUT_SECONDS=15
   LLM_PROVIDER=gemini
   GEMINI_API_KEY=<your-gemini-key>
   GEMINI_MODEL=gemini-3.5-flash-lite
   ENABLE_LIVE_LLM=true
   CORS_ALLOWED_ORIGINS=https://<your-frontend-railway-domain>.up.railway.app
   ```
   *(Use `LLM_PROVIDER=none` if you want deterministic templates only.)*
5. **Settings → Networking → Generate Domain** and copy the public URL (e.g. `https://sentinelops-api.up.railway.app`).

### Service 2: Frontend (`sentinelops-frontend`)
1. **New Service → GitHub Repo → `kgaurav-02/sentinelops`**.
2. **Settings → Root Directory:** `frontend` *(auto-detects `frontend/Dockerfile`)*
3. **Variables** *(note: `VITE_API_BASE_URL` is read at Docker **build time** by Vite)*:
   ```dotenv
   VITE_API_BASE_URL=https://<your-backend-railway-domain>.up.railway.app
   ```
4. **Settings → Networking → Generate Domain** and copy the public URL.
5. Go back to **Service 1 (`sentinelops-api`)** and confirm `CORS_ALLOWED_ORIGINS` matches the exact frontend URL (with `https://`, no trailing slash). Redeploy if you changed it.

---

## Option 2: Frontend on Vercel + Backend on Fly.io or Railway

### Frontend on Vercel
1. Import `kgaurav-02/sentinelops` into Vercel.
2. Set **Root Directory** to `frontend` (`npm run build`, output `dist`).
3. Set `VITE_API_BASE_URL` to your backend URL and deploy.

### Backend API on Fly.io
1. Install `flyctl` and sign in (`fly auth login`).
2. From `backend/`:
   ```bash
   fly launch --dockerfile Dockerfile.api --no-deploy
   fly secrets set \
     LLM_PROVIDER=gemini \
     GEMINI_API_KEY=<your-key> \
     GEMINI_MODEL=gemini-3.5-flash-lite \
     CORS_ALLOWED_ORIGINS=https://<your-vercel-app>.vercel.app \
     SANDBOX_MODE=disabled
   fly deploy
   ```

---

## Live Docker Sandbox Host (Optional)
To run real exploit containers (`SANDBOX_MODE=docker`), deploy the backend on a Docker-capable VM with Docker Engine installed and build the sandbox image there:
```bash
cd backend
docker build -f Dockerfile.sandbox -t sentinelops-sandbox:latest .
```
