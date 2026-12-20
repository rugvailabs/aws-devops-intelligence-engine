# Executable static path — sandbox first
Prerequisites: authorized non-root AWS named profile, AWS CLI v2, Terraform >=1.10,<2, Python 3.10+, private GitHub repo, current pricing estimate. Use separate sandbox account/dev env. Production: admin preprovisions encrypted versioned remote S3 state bucket with locking and least privilege. No AWS resource creation until provision.
From project root, CLI means python /absolute/path/to/adie/scripts/adie.py --project .
1. CLI doctor; CLI inspect. Confirm static output; example has public/index.html.
2. CLI init --name demo-site --account YOUR_12_DIGIT_ACCOUNT --profile YOUR_PROFILE --region YOUR_REGION --repository OWNER/REPO --environment development --mode new --budget YOUR_USD_LIMIT. Production include --state-bucket ADMIN_STATE_BUCKET.
3. CLI discover. Confirm STS. AWS Pricing Calculator: S3 storage/requests, CloudFront requests/egress/invalidation, state/retention, taxes. CLI plan --pattern static --estimate YOUR_ESTIMATE --priced-on YYYY-MM-DD --source https://calculator.aws/ --assumptions "Your traffic, storage, requests and charges". No fake estimate.
4. CLI prepare-static (add --spa only if client routing intended). CLI tf-plan downloads provider, validates/saves plan. Inspect local .adie/terraform-static/approved.tfplan via trusted terraform show; don't share it. Review changes and cost.
5. HUMAN ONLY: independent terminal CLI approve --kind infra. Read challenge/type after review. CLI provision applies saved plan. May take many minutes; don't retry failed apply blindly.
6. Build/test without AWS credentials. Dedicated output dir, never repo root/.env. CLI prepare-release --artifact public (or dist). Inspect manifest, scan build manually. HUMAN ONLY CLI approve --kind release. CLI deploy publishes approved bytes, invalidates, waits, checks index hash.
7. CLI status; CLI report. Browser test assets/routes. GitHub: CLI github-template --role ROLE_ARN --artifact public, references/06-github.md. Non-active review file, not real pipeline yet.
8. Failure: reconcile AWS console/IaC state; never remove .adie state, force unlock or repeat blindly. Separately reviewed cleanup to avoid charges. No automatic destroy.
