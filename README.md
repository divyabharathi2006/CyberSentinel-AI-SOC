<!-- cinematic-vfx-2026:begin -->
<p align="center"><img src="./readme-vfx/cinematic-2026.svg" width="100%" alt="Project-specific animated artwork" /></p>

## The defensive operations desk

| Monitor | Analyze | Investigate |
| :--- | :--- | :--- |
| Event intake and monitoring | Security analytics | Defensive investigation workflows |

> The SOC panel above is illustrative. It does not display real alerts, monitored systems or production telemetry.

Read the existing architecture, setup and security documentation before running the project.

<!-- cinematic-vfx-2026:end -->


<div align="center">

<img src="./img_git/Banner.png" width="100%" alt="CyberSentinel AI SOC Banner"/>

<br/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=900&size=30&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=950&lines=%3E+CYBERSENTINEL+AI+SOC;%3E+SECURITY+OPERATIONS+CENTER;%3E+THREAT+DETECTION+%7C+EVENT+ANALYTICS;%3E+DEFENSIVE+SECURITY+ENGINEERING;%3E+MONITOR.+DETECT.+INVESTIGATE." alt="Animated CyberSentinel title"/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=17&duration=2500&pause=800&color=00FF9C&center=true&vCenter=true&width=850&lines=%5BSYSTEM+ONLINE%5D;%5BDEFENSIVE+MONITORING+ACTIVE%5D;%5BTHREAT+ANALYTICS+INITIALIZED%5D;%5BSOC+ENVIRONMENT+READY%5D" alt="Animated system status"/>

### `// NEXT-GENERATION DEFENSIVE SECURITY OPERATIONS`

<img src="https://img.shields.io/badge/SYSTEM-CYBERSENTINEL-00F7FF?style=for-the-badge&labelColor=020617"/>
<img src="https://img.shields.io/badge/STATUS-DEFENSIVE_SOC-00FF9C?style=for-the-badge&labelColor=020617"/>
<img src="https://img.shields.io/badge/PLATFORM-SECURITY_ANALYTICS-8A2BE2?style=for-the-badge&labelColor=020617"/>

<br/>

<img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
<img src="https://img.shields.io/badge/Flask-REST_API-black?style=for-the-badge&logo=flask"/>
<img src="https://img.shields.io/badge/Kafka-Event_Streaming-231F20?style=for-the-badge&logo=apachekafka"/>
<img src="https://img.shields.io/badge/Docker-Containerized-2496ED?style=for-the-badge&logo=docker&logoColor=white"/>

<br/>

<img src="https://img.shields.io/badge/PostgreSQL-Database-4169E1?style=flat-square&logo=postgresql&logoColor=white"/>
<img src="https://img.shields.io/badge/Elasticsearch-Search-005571?style=flat-square&logo=elasticsearch"/>
<img src="https://img.shields.io/badge/Machine_Learning-Isolation_Forest-8A2BE2?style=flat-square"/>
<img src="https://img.shields.io/badge/Security-Defensive_SOC-00A86B?style=flat-square"/>
<img src="https://img.shields.io/badge/Testing-pytest-0A9EDC?style=flat-square&logo=pytest"/>

<br/><br/>

**A defensive Security Operations Center platform for authorized security-event collection, detection, investigation, and incident tracking.**

<br/>

[Overview](#01--project-overview) •
[Features](#02--core-capabilities) •
[Architecture](#04--system-architecture) •
[Installation](#06--installation) •
[API](#10--api-reference) •
[Security](#13--security-engineering)

<br/>

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:020617,50:0F172A,100:003B49&height=5&section=header" width="100%"/>

</div>

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B01%5D+PROJECT+OVERVIEW;%3E+INITIALIZING+CYBERSENTINEL..." alt="Project overview animation"/>

</div>

# `01` // PROJECT OVERVIEW

## What is CyberSentinel AI SOC?

**CyberSentinel AI SOC** is a defensive Security Operations Center application designed to support authorized security-event collection, normalization, detection, triage, investigation, and incident tracking.

The platform combines deterministic detection rules with an optional Machine Learning anomaly signal powered by Isolation Forest.

It provides a centralized SOC interface for reviewing events, investigating alerts, tracking incidents, analyzing network-related activity, and maintaining security audit records.

### `> CORE OBJECTIVES`

- `01` Centralized security-event ingestion.
- `02` Structured event normalization.
- `03` Rule-based threat detection.
- `04` Optional ML anomaly detection.
- `05` Security alert investigation.
- `06` Incident lifecycle management.
- `07` Threat intelligence enrichment.
- `08` Real-time event processing.
- `09` Analyst-focused monitoring and reporting.

> **IMPORTANT:** Use only in systems and environments you are authorized to monitor. CyberSentinel is a defensive monitoring and analyst-support application, not an exploitation, malware, credential collection, scanning, or automated response tool.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B02%5D+CORE+CAPABILITIES;%3E+LOADING+SECURITY+MODULES..." alt="Core capabilities animation"/>

</div>

# `02` // CORE CAPABILITIES

<table>
<tr>
<td width="50%" valign="top">

### ◈ SECURITY OPERATIONS

- SOC dashboard.
- Security event monitoring.
- Event normalization.
- Alert investigation.
- Incident lifecycle tracking.
- Analyst notes and evidence.
- Attack timelines.
- Security reports.

</td>
<td width="50%" valign="top">

### ◈ THREAT DETECTION

- Brute-force detection.
- Post-failure-success correlation.
- Network port fan-out detection.
- Configured process indicators.
- Static phishing-link indicators.
- Cached malicious file-hash detections.
- Optional Isolation Forest anomaly detection.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### ◈ EVENT PROCESSING

- REST API ingestion.
- JSON and JSONL support.
- CSV and text-file ingestion.
- Syslog file ingestion.
- Optional UDP syslog.
- Kafka-backed event processing.
- Worker health and lag monitoring.
- Dead-letter topic.

</td>
<td width="50%" valign="top">

### ◈ SECURITY INTELLIGENCE

- Optional VirusTotal enrichment.
- IP, domain and file-hash indicators.
- Elasticsearch indexing.
- Logstash integration.
- Kibana analyst-search guidance.
- MITRE ATT&CK mappings.
- Transparent risk scoring.
- Authenticated Socket.IO alerts.

</td>
</tr>
</table>

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B03%5D+TECHNOLOGY+STACK;%3E+TECHNOLOGIES+DETECTED..." alt="Technology stack animation"/>

</div>

# `03` // TECHNOLOGY STACK

| Category | Technologies |
|---|---|
| Programming Language | Python 3.12+ |
| Backend | Flask REST API |
| Frontend | Responsive Dark SOC Interface |
| Local Database | SQLite |
| Shared Database | PostgreSQL |
| ORM | SQLAlchemy |
| Database Migrations | Flask-Migrate |
| Authentication | JWT |
| Authorization | Role-Based Access Control |
| Machine Learning | Scikit-learn |
| Anomaly Detection | Isolation Forest |
| Event Streaming | Apache Kafka |
| Search & Analytics | Elasticsearch |
| Processing Pipeline | Logstash |
| Analyst Search | Kibana |
| Real-Time Updates | Socket.IO |
| Containerization | Docker Compose |
| Threat Intelligence | Optional VirusTotal API |
| Testing | pytest |
| Code Quality | Ruff |

<div align="center">

<img src="https://skillicons.dev/icons?i=python,flask,postgres,sqlite,docker,kafka,elasticsearch,sklearn,git,github" alt="Technology icons"/>

</div>

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B04%5D+SYSTEM+ARCHITECTURE;%3E+MAPPING+EVENT+PIPELINE..." alt="Architecture animation"/>

</div>

# `04` // SYSTEM ARCHITECTURE

<div align="center">

<img src="./img_git/Banner_1.png" width="95%" alt="CyberSentinel AI SOC System Architecture"/>

**`CYBERSENTINEL SYSTEM ARCHITECTURE`**

</div>

### `> EVENT PROCESSING ARCHITECTURE`

```text
             AUTHORIZED LOG SOURCES
                       |
                       v
          +--------------------------+
          | REST API / FILE UPLOAD   |
          | OPTIONAL UDP SYSLOG      |
          +------------+-------------+
                       |
                       v
          +--------------------------+
          | VALIDATION & NORMALIZE   |
          +------------+-------------+
                       |
                       v
          +--------------------------+
          |       EVENT STORE        |
          | SQLite / PostgreSQL      |
          +------------+-------------+
                       |
             +---------+---------+
             |                   |
             v                   v
      Elasticsearch         Kafka Pipeline
             |                   |
             v                   v
      Logstash / Kibana    Worker Processing
             |                   |
             +---------+---------+
                       |
                       v
          +--------------------------+
          |   DETECTION ENGINE       |
          |                          |
          | Deterministic Rules      |
          | Isolation Forest         |
          | Time-Window Correlation  |
          +------------+-------------+
                       |
                       v
          +--------------------------+
          | RISK SCORE & EVIDENCE    |
          | OPTIONAL THREAT INTEL    |
          +------------+-------------+
                       |
                       v
          +--------------------------+
          | ALERTS & INCIDENTS       |
          | ANALYST INVESTIGATION    |
          +------------+-------------+
                       |
                       v
          +--------------------------+
          | AUDIT TRAIL & REPORTS    |
          +--------------------------+
                       |
                       v
          +--------------------------+
          | FLASK API / SOC DASHBOARD|
          | AUTHENTICATED SOCKET.IO  |
          +--------------------------+
```

**Architecture documentation:**

- [Architecture Documentation](docs/architecture.md)
- [SOC Workflow](docs/soc-workflow.md)
- [Real-Time Pipeline](docs/real-time-pipeline.md)

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B05%5D+SOC+DASHBOARD;%3E+ANALYST+OPERATIONS+ACTIVE..." alt="SOC dashboard animation"/>

</div>

# `05` // SECURITY OPERATIONS DASHBOARD

CyberSentinel provides a centralized analyst interface for reviewing security activity.

### `> SOC OPERATIONS`

| Module | Functionality |
|---|---|
| Dashboard | Security counts, trends and top sources |
| Events | Search and inspect normalized events |
| Alerts | Review, assign, annotate and update alerts |
| Incidents | Track investigations and incident states |
| Reports | Export event, alert and incident reports |
| Network Monitoring | Review network-related telemetry |
| ML Analytics | Review anomaly detection results |
| System Health | Inspect application and pipeline health |
| Settings | Runtime and detection configuration |

### `> SOC INVESTIGATION WORKFLOW`

```text
[01] EVENT COLLECTION
          |
          v
[02] EVENT NORMALIZATION
          |
          v
[03] DETECTION & CORRELATION
          |
          v
[04] ALERT GENERATION
          |
          v
[05] ANALYST TRIAGE
          |
          v
[06] INCIDENT CREATION
          |
          v
[07] EVIDENCE & INVESTIGATION
          |
          v
[08] AUDIT TRAIL & REPORTING
```

A detection rule match or anomaly score is an investigation lead, not proof of malicious activity. Analysts must validate findings against trusted telemetry.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B06%5D+INSTALLATION;%3E+INITIALIZING+DEPLOYMENT..." alt="Installation animation"/>

</div>

# `06` // INSTALLATION

## System Requirements

- Python 3.12 or later.
- Windows 10/11 with PowerShell and VS Code for direct local development.
- SQLite for local development.
- PostgreSQL and ELK are optional locally.
- Docker Desktop with Compose v2 for the complete container stack.
- Several GB of available RAM for the complete Docker stack.

Elasticsearch reserves a 512 MB JVM heap and has a 1 GB container limit in the documented Compose environment.

## `A` — Windows Installation (SQLite)

### Step 1 — Clone Repository

```powershell
git clone <YOUR_REPOSITORY_URL>
cd <YOUR_PROJECT_DIRECTORY>
```

### Step 2 — Create Virtual Environment

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step 3 — Install Dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

### Step 4 — Configure Environment

```powershell
Copy-Item .env.example .env
```

Edit `.env` and replace both secret placeholders with different random values.

Generate a secure random value:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Keep the application and JWT secrets separate.

### Step 5 — Initialize Database

For the initial migration repository:

```powershell
python -m flask --app run.py db init
python -m flask --app run.py db migrate -m "Initial schema"
python -m flask --app run.py db upgrade
```

Leave `DATABASE_URL` unset or commented out for SQLite.

Default database:

```text
instance\cybersentinel.db
```

### Step 6 — Create Administrator

```powershell
$env:CYBERSENTINEL_ADMIN_USERNAME = "soc-admin"
$env:CYBERSENTINEL_ADMIN_EMAIL = "soc-admin@example.invalid"
$env:CYBERSENTINEL_ADMIN_PASSWORD = "Set-A-Unique-Long-Password-123"

python scripts\seed_database.py

Remove-Item Env:CYBERSENTINEL_ADMIN_PASSWORD
```

Choose a unique password satisfying the project requirements:

- At least 12 characters.
- Uppercase letters.
- Lowercase letters.
- At least one digit.

No default account or password is seeded.

### Step 7 — Start CyberSentinel

```powershell
python run.py
```

Open:

```text
http://127.0.0.1:5000
```

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B07%5D+DEMO+%26+TEST+TELEMETRY;%3E+GENERATING+SAMPLE+EVENTS..." alt="Demo telemetry animation"/>

</div>

# `07` // DEMO & TEST TELEMETRY

## Generate and Ingest Demo Events

After signing in:

1. Open **Settings**.
2. Select **Generate and ingest demo**.
3. Confirm the operation.
4. Open **Events**.
5. Review generated detection results under **Alerts**.

The default scenario includes:

- Normal baseline events.
- Repeated failed logins.
- Network port fan-out.
- Endpoint indicator.

Synthetic telemetry uses reserved example IP addresses and synthetic host/account names.

## Generate Sample Logs

Generate a JSONL file without ingesting it:

```powershell
python scripts\generate_sample_logs.py
```

## Train the Optional ML Model

```powershell
python scripts\train_model.py
```

## Generate and Immediately Ingest Sample Events

Authenticate first:

```powershell
$login = Invoke-RestMethod `
 -Method Post `
 -Uri http://127.0.0.1:5000/api/auth/login `
 -ContentType "application/json" `
 -Body '{"username":"soc-admin","password":"YOUR_PASSWORD"}'

$env:CYBERSENTINEL_TOKEN = $login.access_token

python scripts\generate_sample_logs.py --ingest-url http://127.0.0.1:5000

Remove-Item Env:CYBERSENTINEL_TOKEN
```

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B08%5D+DOCKER+DEPLOYMENT;%3E+CONTAINER+ENVIRONMENT+INITIALIZED..." alt="Docker deployment animation"/>

</div>

# `08` // DOCKER COMPOSE DEPLOYMENT

## PostgreSQL + ELK + Kafka

The complete container stack includes:

- Flask application.
- PostgreSQL.
- Elasticsearch.
- Logstash.
- Kibana.
- Kafka.
- Event-processing worker.

### Step 1 — Configure Environment

```powershell
Copy-Item .env.example .env
```

Replace all secret and PostgreSQL password placeholders.

Keep `DATABASE_URL` configured in `.env`. Compose overrides its host to the PostgreSQL service.

### Step 2 — Start Services

```powershell
docker compose up --build -d
```

Check service status:

```powershell
docker compose ps
```

### Step 3 — Access Services

| Service | URL |
|---|---|
| CyberSentinel SOC | http://localhost:5000 |
| Elasticsearch | http://localhost:9200 |
| Kibana | http://localhost:5601 |
| PostgreSQL | localhost:5432 |
| Kafka | localhost:9094 |
| UDP Syslog | localhost:1514 |

PostgreSQL is published only on loopback.

### Step 4 — Create Administrator

From the project root:

```powershell
$env:CYBERSENTINEL_ADMIN_USERNAME = "soc-admin"
$env:CYBERSENTINEL_ADMIN_EMAIL = "soc-admin@example.invalid"
$env:CYBERSENTINEL_ADMIN_PASSWORD = "Set-A-Unique-Long-Password-123"

python scripts\seed_database.py

Remove-Item Env:CYBERSENTINEL_ADMIN_PASSWORD
```

### Step 5 — Train Model Inside Container

```powershell
docker compose exec app python scripts/train_model.py
```

### Step 6 — Monitor Logs

```powershell
docker compose logs -f app worker kafka elasticsearch logstash kibana
```

### Step 7 — Stop Services

```powershell
docker compose down
```

> **WARNING:** `docker compose down -v` deletes database, Kafka, and Elasticsearch volumes. Use it only when intentionally discarding lab data.

### Kafka Pipeline Monitoring

REST event and file-upload endpoints acknowledge Kafka-backed batches with HTTP `202 Accepted`.

Monitor:

- **System Health**
- **Settings → Event pipeline**
- Authenticated `GET /api/pipeline/status`

Invalid records are retained in:

```text
cybersentinel.events.dlq
```

See [Real-Time Pipeline Documentation](docs/real-time-pipeline.md) for message formats, scaling notes, and backup-first reset procedures.

> The Compose ELK environment is loopback-bound and disables Elasticsearch security to keep the lab lightweight. Do not expose it to untrusted networks or treat it as production infrastructure.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B09%5D+CONFIGURATION;%3E+LOADING+ENVIRONMENT+VARIABLES..." alt="Configuration animation"/>

</div>

# `09` // CONFIGURATION

Configuration reference:

[.env.example](.env.example)

| Environment Variable | Purpose |
|---|---|
| `SECRET_KEY` | Application signing secret |
| `JWT_SECRET_KEY` | Separate JWT signing secret |
| `DATABASE_URL` | SQLite or PostgreSQL connection |
| `ELASTICSEARCH_URL` | Optional Elasticsearch target |
| `ELASTICSEARCH_USERNAME` | Elasticsearch username |
| `ELASTICSEARCH_PASSWORD` | Elasticsearch password |
| `ELASTICSEARCH_INDEX` | Event index name |
| `KAFKA_BOOTSTRAP_SERVERS` | Kafka broker list |
| `KAFKA_EVENTS_TOPIC` | Event ingestion topic |
| `KAFKA_DEAD_LETTER_TOPIC` | Invalid-record topic |
| `KAFKA_CONSUMER_GROUP` | Consumer group |
| `KAFKA_WORKER_HEARTBEAT_SECONDS` | Worker heartbeat |
| `KAFKA_MAX_HEALTHY_LAG` | Queue lag threshold |
| `THREAT_INTEL_API_KEY` | Optional VirusTotal API key |
| `JWT_ACCESS_TOKEN_MINUTES` | Bearer token lifetime |
| `MAX_CONTENT_LENGTH` | Request body limit |
| `ENABLE_SYSLOG` | Optional UDP syslog receiver |
| `SYSLOG_HOST` | Syslog bind address |
| `SYSLOG_PORT` | Syslog port |
| `CORS_ORIGINS` | Explicit browser origins |

### `> IMPORTANT DEFAULTS`

- JWT access token: 30 minutes.
- Maximum request body: 1 MiB.
- UDP syslog: opt-in and loopback-bound by default.
- Empty CORS configuration: same-origin only.

**Never commit `.env`, database files, model artifacts, or credentials.**

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B10%5D+API+REFERENCE;%3E+API+GATEWAY+READY..." alt="API reference animation"/>

</div>

# `10` // API REFERENCE

All API routes use JSON error objects where applicable:

```json
{
  "success": false,
  "error": {
    "code": "ERROR_CODE",
    "message": "Error description"
  }
}
```

Except for login and health, APIs require:

```http
Authorization: Bearer <token>
```

Analysts and Security Managers have write access to operational workflows. Only Admin can create users.

## Authentication Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/login` | Authenticate and receive bearer token |
| POST | `/api/auth/logout` | Record sign-out |
| GET | `/api/auth/me` | Current user and role |

## Event Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET, POST | `/api/events` | Search or ingest events |
| GET | `/api/events/<id>` | Retrieve normalized event |
| POST | `/api/events/upload` | Upload JSON, JSONL, CSV, LOG or TXT |

## Alert Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET, PATCH | `/api/alerts` | Search and update alerts |
| GET, PATCH | `/api/alerts/<id>` | Inspect, assign, annotate and update status |
| POST | `/api/alerts/<id>/incidents` | Create linked incident |

## Incident Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET, POST | `/api/incidents` | Search or create incidents |
| GET, PATCH | `/api/incidents/<id>` | Inspect and update incident |

## Dashboard & Intelligence

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/dashboard/summary` | SOC counts, sources and trends |
| GET | `/api/threat-intel/<indicator>` | Cached/provider enrichment |

## Reporting & Administration

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/reports?type=alerts&format=json` | Export reports |
| GET | `/api/users` | List users |
| POST | `/api/users` | Create user |
| GET | `/api/audit-logs` | Read audit records |
| GET | `/api/health` | Application and dependency health |
| GET | `/api/pipeline/status` | Kafka and worker status |

Reports support JSON, CSV, and PDF formats.

See [API Documentation](docs/api.md) for request examples.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B11%5D+MACHINE+LEARNING;%3E+ISOLATION+FOREST+ENGINE+ACTIVE..." alt="Machine learning animation"/>

</div>

# `11` // MACHINE LEARNING & DETECTION ENGINE

CyberSentinel combines deterministic detection rules with an optional Machine Learning anomaly signal.

## Deterministic Detection

The detection engine includes:

- Brute-force detection.
- Post-failure-success correlation.
- Network port fan-out.
- Configured process indicators.
- Static phishing-link indicators.
- Cached malicious file-hash detections.

## Isolation Forest

The optional ML pipeline uses:

```text
scikit-learn IsolationForest
```

Model training:

```powershell
python scripts/train_model.py
```

The training process:

1. Uses validated numeric features.
2. Trains an Isolation Forest model.
3. Uses deterministic synthetic baseline events when no dataset is supplied.
4. Accepts analyst-provided CSV datasets using `--dataset path.csv`.
5. Saves a versioned joblib artifact and metadata.
6. Records model metadata in the relational store.

### Model Artifacts

```text
app/
└── ml/
    └── models/
        └── artifacts/
            ├── metadata.json
            └── model artifact
```

Artifacts are ignored by Git. Train separately in each deployment environment and protect them as operational data.

### ML Limitations

- Synthetic holdout probes are smoke tests, not accuracy claims.
- No supervised classifier is trained without labeled data.
- Missing or incompatible model artifacts are reported as unavailable.
- Deterministic detections continue when the optional model is unavailable.

Documentation:

- [ML Documentation](docs/ml.md)

> An anomaly score is not proof of an attack. Validate every finding against trusted telemetry.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B12%5D+RISK+SCORING;%3E+ANALYST+INVESTIGATION+MODULE..." alt="Risk scoring animation"/>

</div>

# `12` // RISK SCORING & INVESTIGATION

The application provides a transparent 0–100 risk breakdown.

Risk analysis supports:

- Detection evidence.
- Event context.
- Time-window correlation.
- Alert lifecycle.
- Incident tracking.
- Analyst investigation notes.
- Evidence association.
- ATT&CK mappings where context supports them.

The system is designed to support analyst decisions, not automatically determine that an event is malicious.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B13%5D+SECURITY+ENGINEERING;%3E+SECURITY+CONTROLS+VERIFIED..." alt="Security engineering animation"/>

</div>

# `13` // SECURITY ENGINEERING

Security capabilities documented in CyberSentinel include:

| Security Area | Implementation |
|---|---|
| Authentication | JWT authentication |
| Authorization | Role-based permissions |
| Password Security | Password hashing |
| Token Management | Expiring JWTs |
| Login Protection | Login throttling |
| Audit Integrity | Append-only hash-chained audit records |
| Event Validation | Validated ingestion formats |
| Network Ingestion | Optional UDP syslog |
| Indicator Enrichment | Optional VirusTotal |
| Service Monitoring | Health and pipeline monitoring |
| Access Control | Authenticated API and Socket.IO |

### `> IMPORTANT SECURITY PRACTICES`

- Use different high-entropy application and JWT secrets.
- Protect database credentials.
- Keep API keys out of source control.
- Restrict network exposure.
- Monitor worker health and queue lag.
- Back up databases and persistent volumes.
- Validate telemetry before operational use.

### Audit Chain Limitation

The current audit chain detects changes to ordered audit rows but is not externally anchored or immutable storage. A privileged database administrator could rewrite the entire chain.

### Production Deployment Requirements

The documented Docker Compose ELK environment is intended for lightweight lab use.

A production deployment requires additional configuration, including:

- TLS.
- Authenticated ELK access.
- Secret management.
- Network policies.
- Database and volume backups.
- Appropriate resource sizing.
- Shared Socket.IO message queue for multi-worker deployments.
- Token revocation strategy.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B14%5D+TESTING+%26+CODE+QUALITY;%3E+RUNNING+QUALITY+CHECKS..." alt="Testing animation"/>

</div>

# `14` // TESTING & CODE QUALITY

Run the test suite:

```powershell
pytest
```

Run Ruff:

```powershell
ruff check app scripts tests
```

Compile Python modules:

```powershell
python -m compileall -q app scripts tests run.py
```

### `> TEST COVERAGE AREAS`

The test suite covers:

- Authentication and RBAC.
- Event normalization.
- Event ingestion.
- Detection rules.
- Risk scoring.
- ML features and fallback.
- Incident management.
- Threat indicator validation.
- Report generation.
- Audit-chain integrity.

Elasticsearch and provider network calls are optional and are not mocked as successful in production paths.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=FFB000&center=true&vCenter=true&width=850&lines=%5B15%5D+LIMITATIONS+%26+OPERATIONS;%3E+READ+BEFORE+DEPLOYMENT..." alt="Limitations animation"/>

</div>

# `15` // LIMITATIONS & OPERATIONAL NOTES

CyberSentinel has the following documented limitations:

1. No default user, database migration, threat feed, or trained model artifact is included.
2. Rule thresholds and process indicators are demonstrative starting points.
3. Rule thresholds should be tuned against authorized environment baselines.
4. Geolocation and impossible-travel analytics are not implemented.
5. Generic URL/hash scanning is not implemented.
6. Asset inventory UI is not implemented.
7. Alert retention is not implemented.
8. Automated response is not implemented.
9. No response action is run against endpoints or accounts.
10. Large enterprise telemetry volumes require background aggregation and Elasticsearch-backed analytics.
11. External threat enrichment depends on provider connectivity and policy approval.
12. Socket.IO updates are designed for a single application process unless additional shared infrastructure is configured.
13. PostgreSQL and Elasticsearch downtime are reflected in health/status.
14. Kafka and worker availability are required for ready event ingestion in Kafka-enabled mode.

An unavailable enrichment result is not evidence that an indicator is clean.

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B16%5D+TROUBLESHOOTING;%3E+DIAGNOSTIC+MODE+ACTIVE..." alt="Troubleshooting animation"/>

</div>

# `16` // TROUBLESHOOTING

| Problem | Recommended Action |
|---|---|
| Missing `SECRET_KEY` or `JWT_SECRET_KEY` | Configure different random values in `.env` |
| Login returns invalid credentials | Create an administrator using the seed script |
| ML unavailable | Run `python scripts/train_model.py` |
| Elasticsearch unavailable | Check Docker logs, RAM and Elasticsearch URL |
| Database health unavailable | Verify `DATABASE_URL`, credentials and migrations |
| SQLite write failure | Check write permissions for `instance\` |
| Elasticsearch container fails | Allocate sufficient Docker Desktop memory |
| Kafka pipeline not processing | Check broker, worker health and consumer lag |

### `> DIAGNOSTIC COMMANDS`

```powershell
docker compose ps
docker compose logs -f app
docker compose logs -f worker
docker compose logs -f elasticsearch
docker compose logs -f kafka
```

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B17%5D+PROJECT+DOCUMENTATION;%3E+KNOWLEDGE+BASE+LOADED..." alt="Documentation animation"/>

</div>

# `17` // PROJECT DOCUMENTATION

| Documentation | Description |
|---|---|
| [Architecture](docs/architecture.md) | System components and architecture |
| [SOC Workflow](docs/soc-workflow.md) | SOC investigation lifecycle |
| [API Documentation](docs/api.md) | API endpoints and request examples |
| [ML Documentation](docs/ml.md) | ML feature schema and anomaly detection |
| [Real-Time Pipeline](docs/real-time-pipeline.md) | Kafka event processing |

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=800&size=22&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=850&lines=%5B18%5D+PROJECT+SCOPE;%3E+RESPONSIBLE+DEFENSIVE+SECURITY..." alt="Project scope animation"/>

</div>

# `18` // PROJECT SCOPE & RESPONSIBLE USE

CyberSentinel AI SOC is a defensive security monitoring and analyst-support application.

It is intended for authorized event collection, security analysis, alert investigation, and incident tracking.

It does not claim to be:

- A complete enterprise SIEM replacement.
- A penetration-testing framework.
- An exploitation platform.
- A malware execution environment.
- An automated incident-response system.
- A guarantee of threat detection accuracy.

All monitoring must be performed in environments where authorization has been granted.

---

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:020617,50:0F172A,100:003B49&height=5&section=footer" width="100%"/>

<br/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=900&size=24&duration=2200&pause=700&color=00F7FF&center=true&vCenter=true&width=950&lines=%3E+DEFEND.+DETECT.+INVESTIGATE.;%3E+SECURITY+IS+A+CONTINUOUS+PROCESS.;%3E+CYBERSENTINEL+AI+SOC;%3E+END+OF+TRANSMISSION..." alt="Animated closing message"/>

<br/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=15&duration=2400&pause=800&color=00FF9C&center=true&vCenter=true&width=750&lines=%5BSYSTEM+SHUTDOWN+SEQUENCE%5D;%5BLOGS+PRESERVED%5D;%5BEVIDENCE+RETAINED%5D;%5BSOC+SESSION+COMPLETED%5D" alt="Animated system shutdown"/>

### `END OF TRANSMISSION // CYBERSENTINEL AI SOC`

**DEFENSIVE SECURITY • INTELLIGENCE • INVESTIGATION**

<sub>Built with Python · Flask · Machine Learning · Kafka · Elasticsearch</sub>

<br/>

<img src="https://img.shields.io/badge/PROJECT-CYBERSENTINEL%20AI%20SOC-00F7FF?style=for-the-badge&labelColor=020617"/>
<img src="https://img.shields.io/badge/MODE-DEFENSIVE-00FF9C?style=for-the-badge&labelColor=020617"/>

<br/><br/>

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:003B49,50:0F172A,100:020617&height=5&section=footer" width="100%"/>

</div>
