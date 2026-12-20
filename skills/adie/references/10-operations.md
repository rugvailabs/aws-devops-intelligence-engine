# Monitoring, troubleshooting and lifecycle
All operations below guided in V1. Never automatically stop, scale, delete or migrate. Collect scoped bounded read-only AWS/GitHub evidence, redact logs. Compare deployment events.
| Symptom | Evidence | Candidate fix after review |
|---|---|---|
| 502/503 | ALB targets, ECS events, upstream ports, logs | fix port/bind/health/crash |
| DB failure | subnets, endpoint, SG, DNS, TLS, auth | narrow access or secret ref, no public DB |
| AccessDenied | STS, action, ARN, CloudTrail | minimal IAM change by admin |
| OIDC error | exact repo/env sub, aud, trust, job perms | correct scoped trust/env |
| Expired session | profile/STS | human reauth SSO, reconcile |
| SSL/DNS | resolver, cert, hostname, records | approved record/cert change |
| OOM/slow | metrics, latency, CPU/memory, DB pool | profile, optimize/scale within budget |
| Terraform conflict | backend/lock holder, state owner, cloud | wait/reconcile, no force-unlock |
| Unexpected bill | service/tag/date inventory | propose changes with residual cost |
Monitoring: CloudWatch service metrics, log retention, alarms tied to latency/error/CPU, notifications and test; CloudTrail/Config through admin. No raw user data dumps.
Stop: identify dependencies, preserve EBS/RDS/storage/snapshots, drain traffic/jobs, confirm supported stop and automatic restart (RDS constraints), approve. ECS desired count 0 still leaves ALB/NAT/RDS; EC2/Lightsail stop may leave storage/network. Restart with same config and health checks. Rollback: previous immutable image/artifact, schema compatibility, restore prior versioned objects and invalidate, ECS revision rollback or tested backup only with approval. Multi-object static release rollback not automatic. Decommission: inventory shared/owned, retention/legal hold, backup, DNS/traffic drain, exact deletions and dependencies, explicit admin confirmation and billing follow-up. Production data deletion blocked by default.
