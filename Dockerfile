FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock* ./
COPY .streamlit/ ./.streamlit/
COPY src/ ./src/
COPY dashboard/ ./dashboard/
COPY scripts/ ./scripts/

RUN uv pip install --system --no-cache .

RUN mkdir -p /app/data /app/reports

EXPOSE 8000 8501

CMD ["python", "scripts/run_all.py"]
