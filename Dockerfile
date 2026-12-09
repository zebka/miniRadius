# miniRadius: FreeRADIUS + Persian hotspot portal on Alpine.
#
# linux/arm64 is the primary target (PLATFORMS also accepts linux/arm/v7).
# Build a multi-arch image with scripts/build.sh, which runs:
#   docker buildx build --platform "$PLATFORMS" -t miniradius .
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG PLATFORMS=linux/arm64
LABEL org.opencontainers.image.title="miniRadius" \
      org.opencontainers.image.description="FreeRADIUS + SQLite hotspot portal with a Persian UI" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.platforms="${PLATFORMS}"

RUN apk add --no-cache \
        freeradius \
        freeradius-sqlite \
        freeradius-radclient \
        python3 \
        tini=0.19.0-r3 \
        tzdata \
        ca-certificates \
        su-exec \
    && rm -rf /var/cache/apk/* \
    # Python's stdlib test suite, precompiled caches and unused modules are
    # never imported at runtime. Together they are ~9 MB of the image.
    && rm -rf /usr/lib/python3*/test /usr/lib/python3*/ensurepip \
              /usr/lib/python3*/idlelib /usr/lib/python3*/lib2to3 \
              /usr/lib/python3*/turtledemo /usr/lib/python3*/tkinter \
              /usr/lib/python3*/pydoc_data /usr/lib/python3*/asyncio \
    && find /usr/lib/python3* -name '__pycache__' -type d -prune -exec rm -rf {} +

# --- our FreeRADIUS configuration ----------------------------------------
COPY freeradius/clients.conf /etc/raddb/clients.conf
COPY freeradius/mods-available/sql /etc/raddb/mods-available/sql
COPY freeradius/mods-config/sql/main/sqlite/queries.conf /etc/raddb/mods-config/sql/main/sqlite/queries.conf
COPY freeradius/sites-available/default /etc/raddb/sites-available/default

# Enable SQL + MS-CHAP (PPP/VPN), disable EAP/inner-tunnel (miniRadius only
# does PAP/CHAP/MS-CHAP against SQLite).
RUN ln -sf ../mods-available/sql /etc/raddb/mods-enabled/sql \
    && ln -sf ../mods-available/mschap /etc/raddb/mods-enabled/mschap \
    && rm -f /etc/raddb/sites-enabled/inner-tunnel \
    && chmod 640 /etc/raddb/clients.conf /etc/raddb/mods-available/sql

# --- application ----------------------------------------------------------
COPY app /opt/miniradius/app
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh \
    && chown -R root:radius /opt/miniradius \
    && chmod -R g+rX /opt/miniradius \
    && find /opt/miniradius -name '__pycache__' -type d -prune -exec rm -rf {} +

WORKDIR /opt/miniradius

# Validate the FreeRADIUS configuration at build time with throwaway values.
RUN set -eux; \
    tmp="$(mktemp -d)"; \
    cp -a /etc/raddb "$tmp/raddb"; \
    sed -i 's|__DB_PATH__|'"$tmp"'/radius.db|; s|__RADIUS_SECRET__|build-check|; s|__NAS_CIDR__|127.0.0.1/32|; s|__RADIUS_REQUIRE_MA__|no|' \
        "$tmp/raddb/clients.conf" "$tmp/raddb/mods-available/sql"; \
    chmod -R a+rX "$tmp"; chmod 777 "$tmp"; \
    radiusd -XC -d "$tmp/raddb"; \
    rm -rf "$tmp"

ENV DATA_DIR=/data \
    DB_PATH=/data/radius.db \
    PORT=8080 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Tehran

VOLUME ["/data"]

# 8080/tcp is the portal (reachable through the TLS proxy only in production);
# 1812/1813 are the RADIUS auth/acct ports the MikroTik talks to directly.
EXPOSE 8080/tcp 1812/udp 1813/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

# tini is PID 1: it reaps zombies and forwards signals to entrypoint.sh,
# which supervises radiusd and the portal and stops both on shutdown.
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/entrypoint.sh"]
