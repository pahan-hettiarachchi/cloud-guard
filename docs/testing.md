# Testing

Run `python -m pytest -q --cov=cloudguard --cov-report=term-missing`. Unit tests use fake IAM clients and mocked Checkov subprocesses; they do not require AWS access. Run `checkov -d terraform/insecure --framework terraform` to demonstrate expected security failures. Never deploy insecure fixtures.
