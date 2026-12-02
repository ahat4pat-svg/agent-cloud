FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates ripgrep && rm -rf /var/lib/apt/lists/*
RUN pip install "hermes-agent==0.19.0" "mcp<2" fastapi "uvicorn[standard]" python-multipart httpx openpyxl pandas reportlab pypdf "pillow==12.2.0"
WORKDIR /app
COPY llm_proxy.py agent_ui.py mail_readonly.py ui.html start.sh ./
COPY templates ./templates
ENV DATA_DIR=/data
CMD ["/app/start.sh"]
