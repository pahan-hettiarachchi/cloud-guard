# 🛡️ CloudGuard

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-IAM-FF9900?logo=amazonaws&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-IaC-844FBA?logo=terraform&logoColor=white)
![DevSecOps](https://img.shields.io/badge/DevSecOps-Security-red)
![Status](https://img.shields.io/badge/Status-Starter-yellow)

**AWS IAM & Terraform Security Auditor**: a local-first, read-only Python security auditing starter with IAM policy checks, IAM MFA inventory, Checkov-based Terraform scans, JSON/CSV reports, tests and a Streamlit dashboard.

> **Starter status:** Not a complete cloud security assessment. IAM MFA findings are an inventory signal, not proof of interactive sign-in risk. Policy checks are syntactic, not effective-permission analysis. Severity and scoring are illustrative.

## Demo Video

https://github.com/user-attachments/assets/42fb0f48-a62a-4d0d-b0a1-1eb69f31c5c4

## Screenshots

| | |
| --- | --- |
| ![CloudGuard screenshot 1](screenshots/Screenshot%202026-12-30%20214658.png) | ![CloudGuard screenshot 2](screenshots/Screenshot%202026-12-30%20214709.png) |
| ![CloudGuard screenshot 3](screenshots/Screenshot%202026-12-30%20214805.png) | |

## Architecture

`IAM policy JSON / AWS IAM / Terraform files → scanners → normalized findings → risk score → JSON/CSV → Streamlit dashboard`

## Quick start

Prerequisites: Python 3.12+, Git; install Checkov via the project dependencies. AWS credentials are **not** required for local policy scans.

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e '.[dev]'
python -m cloudguard.cli --policy tests/fixtures/insecure_policy.json
streamlit run dashboard/app.py
```

Open `http://localhost:8501` to view the findings. To scan Terraform:

```bash
python -m cloudguard.cli --terraform terraform/insecure
```

The `terraform/insecure` example is **deliberately vulnerable**. Never run `terraform apply` on it.

For live AWS IAM user MFA inventory (requires explicitly configured read-only AWS credentials):

```bash
aws sts get-caller-identity
python -m cloudguard.cli --aws-iam
```

Grant only the necessary read-only IAM actions, including `iam:ListUsers` and `iam:ListMFADevices`. Do not use root credentials. Prefer temporary role credentials. Live scans can fail if permissions are missing; this is not treated as a clean result.

## Security checks in this starter

| Rule | Detection | Limitation |
|---|---|---|
| IAM-001 | `Allow` with `Action:*` and `Resource:*` | Does not evaluate SCPs, boundaries, conditions or effective permissions |
| IAM-002 | IAM user without registered MFA | Does not determine whether the user has console access |
| CKV_* | Checkov Terraform findings | Severity defaults to Medium if Checkov returns no severity |

## Testing

```bash
python -m pytest -q --cov=cloudguard --cov-report=term-missing
ruff check cloudguard tests
bandit -q -r cloudguard
```

Tests cover policy positives/negatives, IAM pagination, risk scoring, Checkov parsing/failures and report generation. CI runs these checks on pushes and pull requests. An 85% coverage gate can be added once the core modules are mature.

## Dashboard

Run `streamlit run dashboard/app.py`. It shows total findings, severity counts, a risk score, filters, detailed finding cards, and JSON/CSV downloads.

## Reports

The CLI writes `reports/findings.json` and `reports/findings.csv`. Reports and Terraform state/plan files are ignored by Git because they may contain sensitive data.

## Roadmap

- [x] IAM wildcard-policy check and user MFA inventory
- [x] Checkov Terraform adapter
- [x] JSON/CSV reports and interactive dashboard
- [x] Unit tests and starter CI
- [ ] IAM credential age, trust policies and Access Analyzer validation
- [ ] Terraform plan scanning and SARIF
- [ ] Scan history, exception management and robust risk scoring
- [ ] Hardened Docker image and CI action SHA pinning

## Responsible use

Run only against AWS accounts and repositories you are authorized to audit. The application does not apply Terraform or change AWS resources. Never commit AWS credentials, raw Terraform state or sensitive reports.
