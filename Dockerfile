FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml requirements.txt ./
COPY cloudguard/ cloudguard/
RUN pip install --no-cache-dir -r requirements.txt && useradd -m appuser
COPY dashboard/ dashboard/
RUN mkdir -p reports && chown -R appuser:appuser /app
USER appuser
EXPOSE 8501
CMD ["streamlit", "run", "dashboard/app.py", "--server.address=0.0.0.0"]
