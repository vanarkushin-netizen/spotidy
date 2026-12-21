
## Spotidy API server

GitHub Pages serves only the static website; it cannot run Python. Deploy this API separately on a Python host.

### Environment variables
- `JWT_SECRET`: long random secret; keep private.
- `OWNER_SETUP_KEY`: one-time secret used to register the reserved `MrManto` owner account. Never put this value in index.html or commit it to GitHub.
- `CORS_ORIGINS`: comma-separated allowed website origins, for example `https://YOUR_GITHUB_NAME.github.io`.
- `SPOTIDY_DATA_DIR`: persistent writable directory for SQLite and uploaded music.

### Run locally
```bash
python -m pip install -r requirements.txt
uvicorn server:app --host 0.0.0.0 --port 8000
```
Open `/docs` on the API host to inspect endpoints.

### Important deployment notes
Use a host with a persistent disk mounted at `SPOTIDY_DATA_DIR`. Without persistent storage, the SQLite database and uploaded audio may be lost when the host restarts or redeploys. Keep the owner setup key and JWT secret in the hosting provider's secret/environment settings, not in this repository.
