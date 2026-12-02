#!/bin/bash
set -e
export DATA_DIR=${DATA_DIR:-/data}
export HERMES_HOME=$DATA_DIR/home-complet
mkdir -p $HERMES_HOME $HERMES_HOME/skills $DATA_DIR/workdir/uploads $DATA_DIR/workdir/outputs
cp /app/templates/config.yaml $HERMES_HOME/config.yaml          # canonical config (keys live in .env / mail-accounts.json, not here)
cp /app/templates/SOUL.md $HERMES_HOME/SOUL.md
rm -rf $HERMES_HOME/skills/agent-reach; cp -r /opt/agent-reach-skill $HERMES_HOME/skills/agent-reach
chmod 700 $HERMES_HOME
[ -f $DATA_DIR/mail-accounts.json ] && chmod 600 $DATA_DIR/mail-accounts.json || true
python3 /app/llm_proxy.py > /tmp/proxy.log 2>&1 &
exec python3 /app/agent_ui.py
