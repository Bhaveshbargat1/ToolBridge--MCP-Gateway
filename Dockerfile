FROM python:3.12-slim

LABEL maintainer="ToolBridge Engineering Team"
LABEL description="ToolBridge - Enterprise Model Context Protocol (MCP) Gateway"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    TOOLBRIDGE_API_HOST=0.0.0.0 \
    TOOLBRIDGE_API_PORT=8000

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# Copy packaging metadata and source code
COPY pyproject.toml requirements.txt README.md ./
COPY src/ ./src/
COPY data/ ./data/

# Install dependencies and toolbridge package
RUN pip install --upgrade pip && \
    pip install -r requirements.txt && \
    pip install -e .

# Create non-root service account
RUN useradd -m -s /bin/bash toolbridge && \
    mkdir -p /app/workspace_sandbox /app/data && \
    chown -R toolbridge:toolbridge /app
USER toolbridge

EXPOSE 8000 8501

HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://127.0.0.1:8000/health || exit 1

ENTRYPOINT ["python", "-m", "toolbridge.api.app"]
