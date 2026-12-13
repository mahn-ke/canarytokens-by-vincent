FROM python:3.13-alpine

# openssl makes the self-signed certificate for STARTTLS on first start
RUN apk add --no-cache openssl \
 && adduser -D -H -u 10001 canary \
 && mkdir /data && chown canary /data

COPY canary.py entrypoint.sh /app/
RUN chmod 755 /app/entrypoint.sh

USER canary
VOLUME /data
EXPOSE 8080 2587
HEALTHCHECK --interval=30s --timeout=5s CMD wget -q -O- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/app/entrypoint.sh"]
