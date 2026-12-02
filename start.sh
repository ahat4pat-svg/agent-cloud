#!/bin/bash
set -e
export DATA_DIR=${DATA_DIR:-/data}
export HERMES_HOME=$DATA_DIR/home-complet
mkdir -p $HERMES_HOME $DATA_DIR/workdir/uploads $DATA_DIR/workdir/outputs
[ -f $HERMES_HOME/config.yaml ] || cp /app/templates/config.yaml $HERMES_HOME/config.yaml
cp /app/templates/SOUL.md $HERMES_HOME/SOUL.md
chmod 700 $HERMES_HOME
python3 /app/llm_proxy.py > /tmp/proxy.log 2>&1 &
exec python3 /app/agent_ui.py
