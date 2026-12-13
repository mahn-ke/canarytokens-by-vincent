#!/bin/sh
# A self-signed certificate for STARTTLS, made once and kept in the data volume
set -eu
if [ ! -s /data/smtp.key ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=mail.app.internal" \
        -keyout /data/smtp.key -out /data/smtp.crt 2>/dev/null
    chmod 600 /data/smtp.key
fi
exec python -u /app/canary.py
