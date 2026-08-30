# ThreatLens

ThreatLens is a modular threat intelligence feed integrator built with FastAPI, MongoDB, Motor, APScheduler, and a plain HTML/Chart.js analyst dashboard.

## Quick start

1. Start MongoDB locally.
2. Create a virtual environment and install dependencies:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

3. Copy `.env.example` to `.env` and set the API keys for the feeds you want to enable. OTX, AbuseIPDB, and MISP are bulk-feed connectors; VirusTotal provides indicator enrichment.
4. Run the server:

```powershell
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000. Refresh all feeds from the dashboard or `POST /ingest`; individual feeds use `POST /ingest/{source}`. APScheduler repeats all connector jobs every `REFRESH_INTERVAL_HOURS`.

## Architecture

- `app/models.py`: normalized IoC, connector result, and ingestion log contracts.
- `app/connectors/`: OTX, AbuseIPDB, MISP bulk adapters, and VirusTotal enrichment adapter.
- `app/services/normalization.py`: shared canonical indicator and threat-label normalization.
- `app/services/ingestion.py`: canonical upsert, source accumulation, confidence boosting, and logging.
- `app/routes/`: paginated/filterable IoCs, stats, and manual ingestion endpoints.
- `app/frontend/`: dashboard served by FastAPI.

IoCs are deduplicated by their normalized `indicator`. A repeated indicator keeps the strongest classification, combines all source names, retains raw source payloads, and raises confidence by up to 15 points as corroboration grows.

## API examples

- `GET /iocs?page=1&page_size=25&type=ip&min_confidence=70`
- `GET /iocs?q=example.com&source=alienvault_otx`
- `GET /iocs/{id}`
- `POST /iocs/{id}/enrich/virustotal`
- `GET /stats`
- `POST /ingest/otx`
- `POST /ingest`
- `GET /docs`

VirusTotal is query-oriented: use the enrichment endpoint to look up an existing indicator and merge its reputation data. AbuseIPDB pulls its blacklist, while MISP uses `/events/restSearch` to extract supported attributes. Scheduled and refresh-all jobs run the three bulk connectors; VirusTotal enrichment is on demand.
