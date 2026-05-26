# Enterprise AI Security Gateway Architecture

```mermaid
flowchart LR
    A["Employee AI Request"] --> B["Secure AI Gateway"]
    B --> C["Identity Context"]
    C --> D["RBAC Policy Engine"]
    D --> E["Prompt Security Analyzer"]
    E --> F["DLP Masking Layer"]
    F --> G["ML Anomaly Detector"]
    G --> H["Risk Scoring Engine"]
    H --> I{"Allowed?"}
    I -->|Yes| J["AI Model Provider Abstraction"]
    I -->|No| K["Blocked Response"]
    J --> L["Audit Logger"]
    K --> L
    L --> M["SOC Dashboard + Exports"]
```

## Design Notes

- The Flask route layer is intentionally thin. It collects request context and delegates all security decisions to `SecureAIGateway`.
- RBAC, prompt security, DLP, risk scoring, anomaly detection, and audit logging are isolated modules.
- SQLite is used as a local audit store. The storage interface can be replaced with PostgreSQL, DynamoDB, S3 Object Lock, or SIEM forwarding.
- The AI model provider is an abstraction. The current mock implementation can be replaced with OpenAI, Anthropic, Bedrock, Azure OpenAI, or a local model gateway.
- Configuration is JSON-backed to mimic enterprise policy-as-code controls.

## Zero Trust Controls

- Every request is evaluated independently.
- Role, use case, prompt intent, sensitive data exposure, behavioral anomaly, and prior blocked attempts all influence the final decision.
- Sensitive values are masked before the model layer receives context.
- Blocked and allowed requests are both logged for governance and investigation.

