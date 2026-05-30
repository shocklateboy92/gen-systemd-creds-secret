# gen-systemd-creds-secret

Tiny HTTP service that mints `systemd-creds`-encrypted secrets for a
single environment. Designed to run as a Quadlet container in mccoy
(prod) and staging, each bound to **only its own container's**
`/var/lib/systemd/credential.secret`.

See the homelab repo's `ARCHITECTURE.md` §Secrets for the design.

Image: `ghcr.io/shocklateboy92/gen-systemd-creds-secret`

## Interface

```
POST /gen
  application/x-www-form-urlencoded
  name=<credential name>
  generator=hex|base64|pwgen|pwgen-symbols|uuid
  n=<length>          (ignored for uuid; default 32)
  → 200 OK, body = single line of base64 ciphertext

GET /healthz
  → 200 OK, body = "ok"
```

No auth — runs on the LAN only.

## Build

```
docker build -t gen-systemd-creds-secret:dev -f Containerfile .
```

CI: GitHub Actions builds + pushes to
`ghcr.io/shocklateboy92/gen-systemd-creds-secret` on every push to
`main`. See `.github/workflows/build.yml`. Public image; the
implementation is meant to be auditable, and the threat model treats
the image itself as untrusted content (verified by tag pinning in the
homelab repo).

Tags:
- `sha-<short-sha>` per build — what homelab pins
- `latest` — convenience for ad-hoc pulls, never referenced from the
  homelab Quadlet

## Run (locally, for testing)

```
# Synthesize a fake credential.secret for the test.
mkdir -p /tmp/gs && dd if=/dev/urandom of=/tmp/gs/credential.secret bs=64 count=1
sudo chown root:root /tmp/gs/credential.secret
sudo chmod 400 /tmp/gs/credential.secret

# Bind ONLY the file (not the dir). The bind is rw because
# systemd-creds insists the filesystem be writable when probing the
# host secret — but the file's mode 0400 root:root means the
# container's process still can't actually modify it.
docker run --rm -p 8765:8765 \
    -v /tmp/gs/credential.secret:/var/lib/systemd/credential.secret \
    ghcr.io/shocklateboy92/gen-systemd-creds-secret:latest
```

## Why root inside the container

systemd-creds needs to read `credential.secret`, which is mode 0400
root:root on the host (Incus container). Running gen-secret as `nobody`
fails the open(). The container is single-purpose, has no shell exposed,
and validates all inputs — root inside its tiny attack surface is fine.
Future hardening lives in the Quadlet unit (cap_drop ALL,
ReadOnlyPaths, etc.).

## Quadlet deployment (in the homelab repo)

```
[Container]
Image=ghcr.io/shocklateboy92/gen-systemd-creds-secret:sha-<short-sha>
PublishPort=8765:8765
# Bind ONLY the file, not /var/lib/systemd. Read-write bind is
# required by systemd-creds' writability probe; mode 0400 root:root
# on the file makes it effectively read-only for the container.
Volume=/var/lib/systemd/credential.secret:/var/lib/systemd/credential.secret
```

## Threat model

- AI tools can read this repo. Image is built and published from this
  repo (separate from `homelab/`); homelab pins by tag only. AI bumping
  the tag is visible; AI editing the implementation is not possible
  without committing to this repo.
- Each running instance can only encrypt to one key — its own
  container's `credential.secret`. A compromised staging instance
  cannot mint prod ciphertexts.
- Plaintext exists only in the request handler's local memory; never
  logged, never written to disk.
