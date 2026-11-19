# Day 2: CI/CD Pipeline Audit

Audit of the build pipeline and supply chain against the OWASP Top 10 CI/CD Security Risks.

| File | What |
|---|---|
| [Day2_Pipeline_Audit_Controls.pptx](Day2_Pipeline_Audit_Controls.pptx) | Presentation: pipeline findings and controls |
| [`/Dockerfile`](../../Dockerfile) | Audit target: insecure image (root user, unpinned base, …) |
| [`/Dockerfile.fixed`](../../Dockerfile.fixed) | Hardened image: non-root user, hash-verified installs, health check |
| [`/kiranalink-orders-service/`](../../kiranalink-orders-service) | Second audit exercise (separate nested repository with its own findings, worksheets and deck) |

The Day 2 GitHub Actions files (`.github/workflows/ci.yml` and `ci.fixed.yml`) are kept **local only** and git-ignored,
so the intentionally vulnerable workflow can never run on GitHub.
The Dockerfiles stay in the repository root because Docker builds from there.
