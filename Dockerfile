FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates ripgrep git && rm -rf /var/lib/apt/lists/*
RUN pip install "hermes-agent==0.19.0" "mcp<2" fastapi "uvicorn[standard]" python-multipart httpx openpyxl pandas reportlab pypdf "pillow==12.2.0" pillow-heif uv tzdata
# Agent Reach 1.6.1 (MIT, github.com/Panniantong/Agent-Reach), installed from its GitHub release (NOT the PyPI package of the same name).
# Default channels only (web, YouTube, GitHub, V2EX, Bilibili): read-only, no login, no account.
ENV UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin
RUN uv tool install https://github.com/Panniantong/Agent-Reach/releases/download/v1.6.1/agent-reach.zip \
 && agent-reach setup > /tmp/agent-reach-setup.json && agent-reach version && cp -r /root/.agents/skills/agent-reach /opt/agent-reach-skill && rm -rf /root/.cache/uv /tmp/agent-reach-setup.json
WORKDIR /app
COPY llm_proxy.py agent_ui.py imap_ro.py mail_readonly.py ui.html landing.html setup.html start.sh ./
COPY templates ./templates
ENV DATA_DIR=/data
CMD ["/app/start.sh"]
