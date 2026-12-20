# Administrator guide
1. Create a private GitHub repository yourself; review this project, enable secret scanning/protection if available, required PR review, tag/version releases, restrict writers. Do not publish .adie, credentials, TFState, local logs or client data.
2. Set up AWS sandbox separate from production. Choose named profiles with SSO/MFA and per-project permissions. Separate employees' read-only role, administrator provision role and deploy role. Use SCPs, permissions boundaries and least privilege as appropriate. AWS CLI credentials default AWS provider files, external helpers must be admin trusted. Do not rely on local CLI as security boundary.
3. Establish budget and resource tags, monitoring alarms and billing access. Record current pricing assumptions. Pre-provision remote state for production: encrypted S3, versioning, block public access, locking, scoped role permissions; state may be sensitive. Local state only disposable sandbox.
4. Verify Terraform provider lock/checksums and template. Review exact plan. Require approval independent of agent. Do not give agent arbitrary mutation permissions. In this local preview, admin should run provision and deploy from their trusted terminal if employee access is read-only.
5. Manually create scoped GitHub OIDC provider/role using reviewed example policies, branch and environment protections, review pinned action SHAs, segregate build/tests, add app-specific smoke tests; verify first actual manual workflow and then enable push deployment after approval.
6. Run live acceptance plan below in sandbox and review logs. Verify teardown plan separately (do not remove state or resource protection blindly). Then pilot with an employee. Maintain incident escalation and independent recovery.
## Official reference starting points
- Skills: https://developers.openai.com/api/reference/cli ; https://code.claude.com/docs/en/skills
- GitHub AWS OIDC: https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws
- AWS CLI SSO: https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html
- CloudFront OAC: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-s3.html
- Cost: https://calculator.aws/ ; https://aws.amazon.com/aws-cost-management/aws-budgets/
- Terraform S3 backend: https://developer.hashicorp.com/terraform/language/backend/s3
Verify current docs, service offerings, pricing and version support before deploying. No actual AWS or GitHub account was used for packaging.
