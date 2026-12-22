# Amazon Bedrock AgentCore Runtime MCP Server Container (linux/arm64)
FROM --platform=linux/arm64 public.ecr.aws/docker/library/python:3.12-slim

WORKDIR /app

# Install curl for container healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Create non-root system user for least-privilege container execution
RUN useradd -m -u 1000 appuser

COPY mcp_server.py .
COPY archaeology/ ./archaeology/
COPY static/ ./static/
COPY deploy_and_seed_neptune.py .
COPY seed_neptune.cypher .
COPY neptune-serverless-stack.yaml .
COPY alexa_plus_mcp_config.json .
COPY PRODUCT_FEEDBACK.md .
COPY LICENSE .
COPY index.html .
COPY graph.html .
COPY landing.html .
COPY README.md .

RUN mkdir -p /app/data && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000
ENV MCP_HOST="0.0.0.0"
ENV MCP_PORT="8000"

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8000/health || exit 1

CMD ["python", "mcp_server.py"]
