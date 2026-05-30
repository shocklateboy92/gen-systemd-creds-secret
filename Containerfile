# gen-secret: minimal systemd-creds encryption oracle.
#
# Debian + systemd is the smallest mainstream base that ships
# systemd-creds. Alpine doesn't have first-class systemd; mkosi-built
# Arch would be self-consistent with homelab but heavier for a single
# Python file.
FROM debian:trixie-slim

# `systemd` brings in /usr/bin/systemd-creds plus libsystemd-shared.so.
# `python3` is enough — server uses stdlib only, no pip deps.
# --no-install-recommends keeps us off init/dbus/networkd cruft we
# don't need (the container's PID 1 is python, not systemd).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        systemd \
        python3 \
        pwgen \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

COPY gen-secret.py /usr/local/bin/gen-secret
RUN chmod +x /usr/local/bin/gen-secret

# The container's own credential.secret is bind-mounted in at runtime
# by the Quadlet unit. Don't bake one.

EXPOSE 8765

# Runs as root. The credential.secret is mode 0400 root:root on the
# host (Incus container) — non-root in this podman container can't
# read it. Container is single-purpose, no shell access exposed, all
# inputs validated; root inside this small attack surface is fine.
# Future hardening: cap_drop ALL, ReadOnlyPaths=/, etc. via Quadlet.

ENTRYPOINT ["python3", "/usr/local/bin/gen-secret"]
