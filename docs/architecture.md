# Architecture

Inputs: IAM policy JSON, live IAM API (opt-in), Terraform files. Scanners emit immutable Finding records. Report generator writes JSON/CSV. Streamlit reads local JSON. No database or cloud deployment is required for the starter.
