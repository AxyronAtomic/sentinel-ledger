# Arquitectura

```mermaid
flowchart TB
    user([Cliente o analista]) --> auth[auth/routes.rs]
    user --> mw[auth/middleware.rs]
    agent([Agente y exportadores]) --> engine[handlers/secops.rs]
    idp([Proveedor de identidad]) --> identity[SSO y SCIM]

    auth --> jwt[security/jwt.rs]
    mw --> jwt
    mw --> incidents[handlers/incidents.rs]
    mw --> decisions[handlers/decisions.rs]
    mw --> integrations[handlers/integrations.rs]
    mw --> engine

    syslog[handlers/secops_syslog.rs] --> engine
    collectors[handlers/secops_collectors.rs] --> advanced[handlers/secops_advanced.rs]
    collectors --> jobs[handlers/jobs.rs]
    engine --> sigma[handlers/secops_sigma.rs]
    engine --> advanced
    advanced --> sigma
    jobs --> advanced
    jobs --> cleanup[handlers/maintenance.rs]
    jobs --> storage[services/storage.rs]

    incidents --> detection[security/detection.rs]
    integrations --> detection
    firewall[security/firewall.rs] --> detection
    detection --> firewall

    incidents --> outbound[services/outbound.rs]
    decisions --> outbound
    detection --> outbound
    engine --> outbound

    incidents --> llm[services/llm.rs]
    incidents --> embeddings[services/embeddings.rs]
    identity --> db[(PostgreSQL)]
    incidents --> db
    ratelimit[security/rate_limit.rs] --> redis[(Redis)]
    storage --> s3[(S3 o disco local)]
```
