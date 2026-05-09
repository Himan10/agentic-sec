# Detection Rule Management Platform

## Problem & Solution

**The Challenge**: FinSecured, a mid-sized fintech SOC, manages 200+ detection rules across three SIEM platforms (Splunk SPL, Microsoft Sentinel KQL, Elastic Security) with a lean five-person team. Their pain points include: scattered rules in different formats, lack of centralized visibility, difficulty testing rules before deployment, and inability to track MITRE ATT&CK coverage.

**My Approach**: I chose to implement **Path A (Rule Inventory & Catalog System)** as the foundation, enhanced with **Path B (Rule Testing Framework)** and **Path C (Rule Format Converter)** to deliver a comprehensive solution. Rather than solving one problem in isolation, I built an integrated platform that addresses the core workflow: ingest → catalog → analyze → test → convert.

**Why This Approach**: Modern SOCs need more than just a rule database—they need actionable intelligence. By combining inventory management with testing and conversion capabilities, detection-rules-platform enables SOC teams to not only organize their rules but also validate them against real data and standardize formats across platforms. The MITRE ATT&CK Navigator integration provides visual coverage gaps, helping teams prioritize rule development.

## Key Features

- **Multi-Format Rule Ingestion** - Parse from Sigma (YAML), Sentinel (KQL/YAML), and Elastic (TOML) formats
- **Intelligent Catalog** - Searchable database with multiple filter options (severity, MITRE technique/tactic, format, tags, etc.)
- **Rule Testing Framework** - Test rules against sample datasets with TP/FP/TN/FN metrics and performance analysis
- **LLM-Powered Conversion** - Convert rules to Sigma format with validation and caching
- **Duplicate Detection** - Identify overlapping rules using text similarity and logic analysis
- **MITRE ATT&CK Coverage** - Visual heatmap with clickable techniques showing associated rules
- **Rule Classification** - Atomic vs. Composite detection logic analysis
- **SOC Comments** - Capture false positive reports, tuning notes, and feedback

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         Frontend                                │
│                    React + TypeScript + Vite                    │
│                      TailwindCSS for styling                    │
│                                                                 │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐            │
│  │  Rules   │ │ Analysis │ │ Testing  │ │Conversion│            │
│  │  Page    │ │  Page    │ │  Page    │ │  Page    │            │
│  └──────────┘ └──────────┘ └──────────┘ └──────────┘            │
└─────────────────────────┬───────────────────────────────────────┘
                          │ HTTP/REST API
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│                         Backend                                 │
│                    FastAPI (Python 3.11+)                       │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │                    API Routes                           │    │
│  │  /rules  /analysis  /testing  /comments  /conversions   │    │
│  └─────────────────────────────────────────────────────────┘    │
│                          │                                      │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │                    Services                             │    │
│  │  ClassificationService  DuplicateService  TestRunner    │    │
│  └─────────────────────────────────────────────────────────┘    │
│                          │                                      │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │                    Parsers                              │    │
│  │  SigmaParser  SentinelParser  ElasticParser             │    │
│  └─────────────────────────────────────────────────────────┘    │
│                          │                                      │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │              LLM Integration (Optional)                 │    │
│  │         Rule Conversion & Classification                │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────┬───────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│                        Database                                 │
│                     SQLite (SQLAlchemy)                         │
│                                                                 │
│  Tables: rules, rule_classifications, rule_comments,            │
│          sigma_conversions                                      │
└─────────────────────────────────────────────────────────────────┘
```

### Architecture Overview

**Three-Tier Web Application**: detection-rules-platform follows a clean separation of concerns with a React frontend, FastAPI backend and SQLite database.

**Parser Layer**: The core ingestion pipeline uses a factory pattern with format-specific parsers (SigmaParser, SentinelParser, ElasticParser). Each parser handles the nuances of its format YAML vs TOML structure, different metadata fields, and varying MITRE ATT&CK representation. The `ParserFactory` automatically detects format based on file extension and structure, enabling seamless multi-format ingestion.

**Service Layer**: Business logic is encapsulated in specialized services: `IngestionService` orchestrates the parsing and database operations, `ClassificationService` uses LLM to analyze rule complexity (atomic vs composite detection logic), `DuplicateService` implements TF-IDF similarity matching to identify overlapping rules, and `TestRunner` executes Sigma rules against JSON event datasets using the pySigma library.

**Repository Pattern**: Database access is abstracted through `RuleRepository`, which provides clean interfaces for filtering, searching, and aggregating rules. This pattern makes it easy to swap SQLite for PostgreSQL in production while keeping business logic unchanged. The repository implements advanced filtering with 11 parameters, full-text search, and efficient MITRE ATT&CK coverage aggregation.

**Caching Strategy**: LLM operations are expensive, so Sigma conversions and rule classifications are cached in dedicated tables (`sigma_conversions`, `rule_classifications`). Before calling the LLM, the system checks if a conversion/classification already exists based on rule content hash. This dramatically reduces API costs and latency in testing workflows.

### Design Decisions & Trade-offs

**SQLite over PostgreSQL**: I chose SQLite for simplicity and portability the entire database is a single file that works out-of-the-box without installation. This aligns with the assessment's "depth over breadth" philosophy.

**LLM Integration for Rule Conversion**: Rather than building format-specific converters with hundreds of edge cases, I leverage an LLM to translate rules to Sigma format. The prompt includes format specifications and examples and the system validates the output YAML structure. Trade-off: Requires API access and has per-rule cost, but it handles complex logic better than regex-based converters. The caching layer mitigates repeated costs.

**Monorepo with Separate Frontend/Backend**: Keeping both layers in one repository simplifies development and deployment while maintaining clear boundaries. The frontend proxy configuration (`vite.config.ts`) routes `/api` calls to the backend during development.

**Testing Framework Design**: Instead of building a full SIEM emulator, I focused on Sigma rules (which have a Python executor) and provide a "bring your own events" model. Users supply JSON datasets (e.g., Windows event logs) and the system matches Sigma detection logic against them, reporting TP/FP/TN/FN metrics. This approach is pragmatic it validates detection logic without simulating entire SIEM backends. For KQL/SPL rules, they must first be converted to Sigma for testing.

## Tech Stack

| Layer | Technology |
|-------|------------|
| Frontend | React 18, TypeScript, Vite, TailwindCSS |
| Backend | Python 3.11+, FastAPI, SQLAlchemy, Pydantic |
| Database | SQLite |
| LLM | OpenAI-compatible API (optional) |

## Directory Structure

```
detection-rules-platform/
├── backend/
│   ├── app/
│   │   ├── api/routes/        # API endpoints
│   │   ├── core/
│   │   │   ├── parsers/       # Sigma, Sentinel, Elastic parsers
│   │   │   └── services/      # Classification, duplicates, ingestion
│   │   ├── db/                # Database models and repository
│   │   ├── models/            # Pydantic models
│   │   └── testing/           # Test runner, Sigma executor
│   ├── test_data/             # Sample test scenarios
│   ├── requirements.txt
│   └── .env.example
│
├── frontend/
│   ├── src/
│   │   ├── pages/             # React page components
│   │   ├── components/        # Reusable UI components
│   │   ├── api.ts             # API client functions
│   │   └── types.ts           # TypeScript interfaces
│   ├── package.json
│   └── vite.config.ts
│
├── rules/                     # Detection rules (gitignored)
│   ├── detection-rules/       # Curated rules
│   ├── sigma-rules/
│   ├── elastic-security-rules/
│   └── sentinel-kql-rules/
│
├── dataset/                   # Sample events for testing (gitignored)
│   └── sample-events/
│
└── Changelog.md
```

## Setup Instructions

### Prerequisites

- Python 3.11 or higher
- Node.js 18 or higher
- npm or yarn

### 1. Clone the Repository

```bash
git clone <repository-url>
cd cloned-repo
```

### 2. Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your settings (LLM API keys if using)
```

### 3. Frontend Setup

```bash
cd frontend

# Install dependencies
npm install
```

### 4. Add Detection Rules (Optional)

Place your detection rules in the `rules/` directory:

```
rules/
├── sigma-rules/          # .yml files
├── elastic-security-rules/ # .toml files
└── sentinel-kql-rules/   # .yaml files
```

### 5. Start the Application

**Terminal 1 - Backend:**
```bash
cd backend
source venv/bin/activate
uvicorn app.main:app --reload --port 8000
```

**Terminal 2 - Frontend:**
```bash
cd frontend
npm run dev
```

### 6. Access the Application

- **Frontend:** http://localhost:5173
- **Backend API:** http://localhost:8000
- **API Docs:** http://localhost:8000/docs

## Docker Setup (Alternative)

You can also run detection-rules-platform using Docker, which is the recommended method for production deployments.

### Prerequisites

- Docker 20.10+
- Docker Compose 2.0+

### Quick Start

```bash
# Clone the repository
git clone <repository-url>
cd detection-rules-platform

# Create required directories (important for first-time setup)
mkdir -p data

# Build and start all services
docker-compose up --build

# Or run in detached mode (background)
docker-compose up -d --build
```

> **Note**: The `data/` directory must exist before running Docker. If you get a "permission denied" error during mount, create it manually with `mkdir -p data`.    

> **IMPORTANT:** The Atomic/Composite rules segregation on "Analysis" page might take some time to complete. It's better, if you encounter any "Failed to refresh connection" error, then refresh the page after a while.
<img width="1752" height="982" alt="image" src="https://github.com/user-attachments/assets/5b8e0910-8fd8-455a-8b0a-2da17deeeb17" />

> It's possible that background process is still going on for the classification part, this is due to large amount of time taken by LLM to complete the classification of entire rulesets available. 

### Access Points

| Service | URL |
|---------|-----|
| Frontend | http://localhost:80 |
| Backend API | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |

### Docker Commands

```bash
# Start services
docker-compose up -d

# Stop services
docker-compose down

# Rebuild after code changes
docker-compose up --build -d
```

### Configuration

Edit `docker-compose.yml` to configure:

```yaml
services:
  backend:
    environment:
      - DATABASE_URL=sqlite:///./data/rules.db
      - DEBUG=false
      # Uncomment and set if using LLM features
      # - LLM_ENDPOINT=your-endpoint
      # - LLM_API_KEY=your-api-key
      # - LLM_MODEL=your-model
```

## Environment Variables

Create `backend/.env` with:

```env
# Database
DATABASE_URL=sqlite:///./detection-rules-platform.db

# LLM Configuration (optional - for rule conversion)
LLM_ENDPOINT=https://api.openai.com/v1
LLM_API_KEY=your-api-key
LLM_MODEL=gpt-4o-mini

# Rules directory
RULES_DIR=../rules
```

## Usage Examples

### 1. Ingest Rules from Directory

**CLI Command**:
```bash
# Ingest all rules from the rules/ directory
curl -X POST http://localhost:8000/api/v1/ingestion/ingest \
  -H "Content-Type: application/json" \
  -d '{"directory": "../rules/detection-rules"}'
```

**Expected Output**:
```json
{
  "total_files": 66,
  "ingested": 64,
  "failed": 0,
  "skipped": 2,
  "errors": []
}
```

**Web UI**: Navigate to the **Ingestion** page, select a directory, and click "Ingest Rules".

<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/3cdf446d-6bfd-43ed-99a7-1d1a435550c5" />


### 2. Search & Filter Rules

**Find all high-severity rules using technique T1059 (Command and Scripting Interpreter)**:
```bash
curl "http://localhost:8000/api/v1/rules?severity=high&mitre_technique=T1059&limit=10"
```

**Expected Output**:
```json
{
  "items": [
    {
      "id": "sigma-linux-process_creation-base64_decode",
      "title": "Base64 Encoded Command Line Execution",
      "severity": "high",
      "mitre_techniques": ["T1059", "T1027"],
      "source_format": "sigma"
    }
  ],
  "total": 23,
  "skip": 0,
  "limit": 10
}
```

**Web UI**: Use the **Rules** page with filters for severity, MITRE technique, format, etc.

<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/df891d22-de6b-4547-b8fc-dd3e326d2594" />


### 3. Test a Rule Against Sample Events

**API Call**:
```bash
curl -X POST http://localhost:8000/api/v1/testing/run-single \
  -H "Content-Type: application/json" \
  -d '{
    "rule_id": "sigma-linux-process_creation-base64_decode",
    "dataset_name": "suspicious_commands.json"
  }'
```

**Expected Output**:
```json
{
  "rule_id": "sigma-linux-process_creation-base64_decode",
  "dataset": "suspicious_commands.json",
  "events_tested": 50,
  "matched_events": 12,
  "true_positives": 10,
  "false_positives": 2,
  "metrics": {
    "precision": 0.83,
    "recall": 0.91
  }
}
```

**Web UI**: Testing page → Select rule → Select dataset(s) → Run Test → View results with TP/FP/TN/FN breakdown.

<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/5e8b5224-a47d-48f7-bbf5-c403e610cbcd" />


### 4. Convert Rule to Sigma Format

**API Call**:
```bash
curl -X POST http://localhost:8000/api/v1/testing/convert \
  -H "Content-Type: application/json" \
  -d '{
    "rule_id": "elastic-windows-credential_access",
    "target_format": "sigma"
  }'
```

**Expected Output**:
```json
{
  "success": true,
  "sigma_rule": "title: Credential Dumping Detection\nlogsource:\n  product: windows\n...",
  "cached": false,
  "conversion_time_ms": 2340
}
```

**Web UI**: Conversion page → Select rule → Click "Convert to Sigma" → View/download YAML.

<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/fa149f77-4f29-4294-95c1-28d4e127dc4c" />


### 5. View MITRE ATT&CK Coverage

**API Call**:
```bash
curl http://localhost:8000/api/v1/analytics/coverage
```

**Expected Output**:
```json
{
  "techniques": {
    "T1059": 45,
    "T1027": 32,
    "T1003": 28
  },
  "tactics": {
    "Execution": 67,
    "Defense Evasion": 54,
    "Credential Access": 31
  },
  "summary": {
    "total_techniques_covered": 87,
    "total_rules": 200
  }
}
```

**Web UI**: Dashboard → MITRE ATT&CK Navigator → Click on heatmap cell (e.g., T1059) → View associated rules in modal.

<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/d9303b5c-5ed2-4a06-94b9-14ca485d2fc9" />    
<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/95d87090-06e8-4146-874e-dee0358fa985" />    
<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/be9c3be5-1315-4588-b7fb-da68cdddd503" />    
<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/47bb74c4-9dae-4969-adca-65356f153a14" />    

### 6. Identify Duplicate Rules

**API Call**:
```bash
curl "http://localhost:8000/api/v1/analysis/duplicates?threshold=0.85"
```

**Web UI**: Analysis page → Duplicates tab → View grouped similar rules with similarity scores.

<img width="1756" height="864" alt="image" src="https://github.com/user-attachments/assets/3a59350b-75b1-4e8e-9a39-945616303eca" />


## License

MIT License
