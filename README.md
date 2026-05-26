# Enterprise AI Security Gateway for Banking/Cloud Systems

An enterprise-grade simulation of how a bank or regulated cloud environment can safely expose internal AI capabilities to employees while enforcing cybersecurity, AI governance, data loss prevention, access control, and auditability.

This project models an internal AI gateway for use cases such as fraud analysis, transaction summaries, customer support insights, security investigations, compliance review, and productivity. Before any prompt reaches the AI model layer, it is inspected by a secure request pipeline.

## Problem Statement

Regulated enterprises want the productivity and analytical benefits of AI, but they cannot allow employees to send sensitive banking, customer, compliance, or security data directly into an AI model without controls.

The goal of this project is to simulate the security layer a bank would need before deploying internal AI tools. The gateway answers a practical enterprise question:

> How can employees use AI for banking workflows while the organization still enforces identity, access control, prompt security, data loss prevention, risk scoring, anomaly detection, and audit logging?

In this system, the AI model is not treated as the first point of trust. It sits behind a governed security gateway. Every request is checked before model access, and every decision is logged for investigation and compliance review.

## Why This AI Design

The AI layer is intentionally implemented as a provider abstraction with a mocked banking AI response. This keeps the focus on secure AI integration instead of vendor-specific model calls.

This design was chosen for several reasons:

- Banking and regulated environments often need an internal control plane before connecting to external AI providers.
- The same gateway pattern can later support OpenAI, Anthropic, Azure OpenAI, AWS Bedrock, or local models without rewriting the security pipeline.
- Mocked responses make the project safe to run locally without API keys, cloud accounts, or accidental data exposure.
- The main engineering challenge is not generating text; it is deciding whether the request should reach an AI model at all.
- Output scanning is included because real AI gateways must inspect both user prompts and model responses.

## Architecture

```mermaid
flowchart LR
    Employee["Employee"] --> Gateway["Secure AI Gateway"]
    Gateway --> IAM["Identity Context"]
    IAM --> RBAC["Role-Based Access Control"]
    RBAC --> Prompt["Prompt Injection Detection"]
    Prompt --> DLP["Sensitive Data Masking"]
    DLP --> ML["ML Anomaly Detection"]
    ML --> Risk["AI Security Risk Scoring"]
    Risk --> Decision{"Policy Decision"}
    Decision -->|Allowed| Model["AI Model Provider"]
    Decision -->|Blocked| Block["Blocked Request"]
    Model --> Audit["Audit Logging"]
    Block --> Audit
    Audit --> Dashboard["Security Operations Dashboard"]
```

## Core Features

- Role-based access control for `fraud_analyst`, `compliance_officer`, `cybersecurity_team`, `customer_service`, and `admin`
- Prompt injection and policy bypass detection
- DLP masking for NRIC, credit cards, bank accounts, API keys, passwords, tokens, emails, and internal identifiers
- AI security risk scoring with explainable reasons
- Isolation Forest-based anomaly detection for suspicious employee AI usage
- SQLite-backed enterprise audit logging
- Tamper-evident audit hash chaining
- AI model output security scanning
- CSV and JSON audit exports
- SOC-style dashboard with request metrics, high-risk users, risk heatmap, anomaly alerts, and trends
- AI provider abstraction for future OpenAI, Anthropic, Azure OpenAI, AWS Bedrock, or local model integrations
- JSON policy configuration for enterprise-style policy-as-code

## Security Design

The secure AI gateway applies defense-in-depth controls before model access:

1. Identity and role context are attached to the request.
2. RBAC validates whether the employee role can access the requested AI use case.
3. Prompt security scans for injection, exfiltration, privilege escalation, and guardrail bypass attempts.
4. DLP masks sensitive banking and cloud security data.
5. ML anomaly detection evaluates time, prompt length, sensitive data presence, request frequency, and prompt risk.
6. Risk scoring combines security signals into a `0-100` score.
7. The request is either blocked or forwarded to the AI model abstraction.
8. Model output is scanned for sensitive data or unsafe disclosure before being returned.
9. Every decision is written to a hash-chained audit log.

## ML Explanation

The anomaly engine uses `IsolationForest` trained on synthetic enterprise AI usage baselines. It evaluates:

- request hour
- prompt length
- sensitive data count
- prompt security risk
- recent request frequency
- employee role

If scikit-learn is unavailable, the engine falls back to deterministic security rules so the gateway still works.

## Folder Structure

```text
app/
  config/                         JSON policy configuration
  database/                       SQLite audit database location
  docs/                           Architecture notes
  enterprise_ai_gateway/
    ai_model/                     AI provider abstraction
    dashboard/                    Flask routes
    database/                     SQLite schema and connection helpers
    dlp/                          Sensitive data detection and masking
    logging/                      Audit logging and exports
    ml_engine/                    Anomaly detection
    rbac/                         Role-based access control
    risk/                         Risk scoring engine
    security/                     Prompt security analyzer
    services/                     Secure gateway orchestration
    static/                       CSS and dashboard JavaScript
    templates/                    Flask templates
  tests/                          Pytest coverage
```

## How To Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app/run.py
```

Open `http://127.0.0.1:5000`.

## Tests

```bash
pytest
```

## Demo Data

Populate the dashboard with realistic banking/security events:

```bash
cd app
../.venv/bin/python -m scripts.seed_demo_data --reset
```

## Docker

```bash
docker build -t enterprise-ai-security-gateway .
docker run --rm -p 5000:5000 enterprise-ai-security-gateway
```

## Screenshots

### Gateway Console

The employee-facing request console routes prompts through the secure AI gateway before any model access is allowed.

![Gateway Console](docs/screenshots/gateway-console.png)

### Security Operations Dashboard

The monitoring dashboard summarizes request volume, blocked prompts, prompt injection attempts, DLP events, anomaly alerts, and audit integrity.

![Security Operations Dashboard](docs/screenshots/security-dashboard-overview.png)

The lower dashboard view shows high-risk users and recent gateway decisions for security operations review.

![Security Dashboard Events](docs/screenshots/security-dashboard-events.png)

### Audit Logs

The audit log page provides an investigation-ready view of gateway decisions, roles, use cases, risk levels, prompt status, and RBAC outcomes.

![Audit Logs](docs/screenshots/audit-logs.png)

### Audit Exports

CSV export supports tabular review and compliance reporting.

![Audit CSV Export](docs/screenshots/audit-csv-export.png)

JSON export preserves full event details, including DLP events, anomaly results, output scanning status, and tamper-evident audit hashes.

![Audit JSON Export](docs/screenshots/audit-json-export.png)

## Business Use Case

Banks such as DBS, OCBC, UOB, and other regulated enterprises need AI adoption patterns that do not bypass existing cybersecurity controls. This project demonstrates how internal AI usage can be governed with identity-aware access, prompt risk detection, DLP, anomaly detection, and auditable decisioning.

## Banking Relevance

This system maps directly to regulated enterprise concerns:

- MAS-style technology risk management
- customer data protection
- insider threat monitoring
- fraud operations support
- SOC investigation workflows
- compliance evidence generation
- cloud audit and identity governance


## Future Enhancements

- Replace SQLite with PostgreSQL or cloud-native audit storage
- Add SSO/SAML/OIDC identity integration
- Forward audit events to Splunk, Sentinel, or OpenSearch
- Add OpenAI, Anthropic, Azure OpenAI, and Bedrock providers
- Add policy-as-code with OPA/Rego
- Add containerization and Terraform cloud simulation
- Add tamper-evident log hashing
- Add Kubernetes deployment manifests
