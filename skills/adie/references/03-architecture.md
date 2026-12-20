# Architecture intelligence
Identify hard constraints: runtime, jobs, DB durability, region/compliance, SLA, data residency, latency, traffic, budget, team operations. Reject incompatible candidates before ranking. Compare security/cost/reliability/scale/maintenance/simplicity (default weights 25/25/20/15/10/5, not substitutes for constraints).
| Pattern | Fit | Tradeoffs / blockers |
|---|---|---|
| Private S3 + CloudFront | static SPA/site | no SSR/API runtime; SPA fallback can mask 404s |
| Amplify | supported static/SSR frameworks | verify framework/version/compute features |
| Lightsail / EC2 | small application | OS patches, monitoring, TLS, persistent data, capacity and single-instance risk |
| ECS Fargate + ALB | containers, APIs, workers | recurring ALB/Fargate costs, private networking, logs, deploy health |
| Lambda + API Gateway | bursty event-driven requests | execution/payload limits, cold starts, statelessness |
| EKS | team already requires Kubernetes | cluster cost and operational burden |
| RDS/Aurora | relational persistence | private subnets, backups, migrations, Multi-AZ needs |
| DynamoDB | access-pattern-oriented data | partition/index design, cost modes, consistency |
| MongoDB Atlas | existing MongoDB semantics | external region, connectivity, backup and cost; DocumentDB not identical |
| SageMaker / GPU EC2 | training/inference | quota, idle compute, model security |
| Bedrock | managed model API | region/model access, usage cost, quotas |
| SQS/SNS/EventBridge/SES | integrations | DLQ, retries/idempotency, SES identity/sandbox limits |
Pick new IaC owner (Terraform preferred) or preserve CDK/CloudFormation. Avoid dual ownership. Mobile app store signing/release is separate; AWS handles backend. Confirm availability and pricing via official sources. Only static template is wired for mutation in V1; other patterns produce plans/runbooks and administrator handoff.
