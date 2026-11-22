#!/usr/bin/env bash
# Wrapper script for scanX worker with proper environment

export PATH="/root/server/scanX/venv/bin:/usr/local/go/bin:/root/go/bin:/usr/bin:/bin"
export HOME="/root"

# Load .env file
if [[ -f "/root/server/scanX/.env" ]]; then
    set -a
    source /root/server/scanX/.env
    set +a
fi

cd /root/server/scanX
exec /root/server/scanX/venv/bin/python manage.py worker --interval 2