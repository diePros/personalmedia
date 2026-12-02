# Personal Media — Setup on the ZimaBoard

This guide sets up Personal Media on the ZimaBoard (ZimaOS + Docker) and makes it publicly reachable through **Tailscale Funnel**. TLS is terminated on the ZimaBoard itself, so no third party sees decrypted traffic.

> **Status:** v1 is implemented; the commands below match the code. The PWA, share target and iOS Shortcut are planned for v1.1 and aren't covered here. The Tailscale steps were checked against Tailscale's docs and source code (2026-11-16). Design: `docs/superpowers/specs/2026-11-16-personal-media-design.md`.

## Architecture

```
Internet ──HTTPS──► Tailscale Funnel relay (sees only encrypted TLS)
                          │
                          ▼
ZimaBoard ─ tailscale container (network_mode: host) ─ terminates TLS
                          │  http://127.0.0.1:8080
                          ▼
            personal-media container (network_mode: host, binds 127.0.0.1:8080)
                          │
                          ▼
            /DATA/AppData/personal-media   (6 TB pool — encrypted data only)
```

- The app listens on `127.0.0.1` only, so nothing else on the LAN (10.0.0.0/8) can reach it directly.
- Tailscale Funnel only proxies to `http://127.0.0.1:<port>`; that's why both containers use host networking.
- Cloudflare Tunnel is **not** used for this app: Cloudflare would decrypt the traffic.

## 1. Tailscale admin console (once)

1. **DNS** (<https://login.tailscale.com/admin/dns>): enable **MagicDNS** and **HTTPS Certificates**.
2. Optional: under DNS, rename the tailnet's random name to a nicer one. The public URL will be `https://<node-name>.<tailnet-name>.ts.net`.
3. **Access controls** (<https://login.tailscale.com/admin/acls>): make sure the ZimaBoard node may use Funnel. New tailnets usually already contain this; add it if missing:

   ```json
   "nodeAttrs": [
     { "target": ["autogroup:member"], "attr": ["funnel"] }
   ]
   ```

   If the ZimaBoard node is tagged (e.g. `tag:zimaboard`), use that tag as the target instead.

## 2. Data directory

Create a directory on the redundant 6 TB pool, for example:

```bash
mkdir -p /DATA/AppData/personal-media
chown -R 10001:10001 /DATA/AppData/personal-media   # the container runs as uid/gid 10001
```

Everything the app stores there is encrypted per user. You can back it up as-is (see section 8).

## 3. Deploy the app

There are two primary ways to run the app. **ZimaOS custom app** (section 3b): paste `deploy/zimaos-compose.yaml` into the ZimaOS app store; no checkout or build, and Watchtower updates it automatically within the minor version you pin. **Checkout with `docker compose`** (this section): you control updates by hand (section 9) and can build locally. Both use the same image, hardening and data folder; pick one, never both at once.

`docker-compose.yml` in the repo root holds the fixed, hardened container setup (read-only root filesystem, no capabilities, memory limit, an in-memory `/data/tmp` for OCR scratch). **Don't edit it.** Your own settings go into a `.env` file next to it, which git does not track, so `git pull` never conflicts with them:

```bash
cp .env.example .env
nano .env        # at least PM_PUBLIC_URL; DATA_DIR if your data folder is elsewhere
```

| Variable | Default | Meaning |
|---|---|---|
| `PM_PUBLIC_URL` | (required) | Your Funnel URL, `https://<node>.<tailnet>.ts.net`. The app refuses to start (and `invite` refuses to run) unless it is an `https://host[:port]` URL. |
| `DATA_DIR` | `/DATA/AppData/personal-media` | Host folder for the encrypted data, owned by uid/gid 10001. |
| `IMAGE_TAG` | `latest` | Image version, e.g. `1.7` to pin. |
| `MEM_LIMIT` | `1536m` | Container memory limit. |
| `PM_MAX_UPLOAD_MB` | `100` | Largest upload. |
| `PM_BIND` | `127.0.0.1:8080` | Address the app listens on. Change it only together with the Funnel target. |
| `PM_TRUSTED_PROXY` | `127.0.0.1` | Address of the reverse proxy whose forwarded client IP is trusted. |
| `PM_IOS_SHORTCUT_URL` | unset | iCloud link of the PMS Shortcut (section 7b). |

Any other `PM_…` setting from this guide (e.g. `PM_SESSION_IDLE_MINUTES`) also goes into `.env`. For changes `.env` can't express (another volume, a different tmpfs size), create a `docker-compose.override.yml` next to the compose file; compose merges it automatically and git ignores it too. The root filesystem is read-only; only `/data` and the tmpfs are writable.

**Upgrading from a checkout where you edited `docker-compose.yml` directly** (before v1.6): move your values into `.env` once, then drop the local edits:

```bash
git diff docker-compose.yml       # note your PM_PUBLIC_URL, data path, Shortcut URL, ...
cp .env.example .env && nano .env # put them in here
git checkout docker-compose.yml   # discard the local edits
# if you had stashed them instead: `git stash show -p` shows them; once they are in .env, `git stash drop`
git pull
```

Get the code onto the ZimaBoard in one of two ways (whether ZimaOS ships `git` is unverified):

> **Keep code and data in separate folders.** The data folder `/DATA/AppData/personal-media` must contain only what the app writes, because it belongs to uid 10001 and is what you back up. Put the source checkout somewhere else, for example `/DATA/personal-media-src`. Never clone into the data folder.

- **With git on the board:**

  ```bash
  git clone <this repo> /DATA/personal-media-src && cd /DATA/personal-media-src
  docker compose up -d --build      # first Rust build on the N150 takes a while; it also runs the tests
  ```

  **ZimaOS notes:**
  - Run `docker compose` **without `sudo`**. ZimaOS's root filesystem is read-only, so `sudo docker compose …` fails with `mkdir /root/.docker: read-only file system`. If you really need root, point it at a writable config folder: `sudo DOCKER_CONFIG=/DATA/.docker docker compose up -d --build`.
  - If docker prints `WARNING: Error loading config file: open /DATA/.docker/config.json: permission denied`, the docker client folder belongs to root (usually after one `sudo docker …`). Compose builds use buildx, which keeps its state in that folder, so fix the ownership first: `sudo chown -R "$(id -u):$(id -g)" /DATA/.docker`.

- **Without git:** build the image on your dev machine and transfer it, then start it from the compose file without `--build`:

  ```bash
  # on the dev machine
  docker build -t personal-media .
  docker save personal-media | ssh zima docker load
  # on the ZimaBoard, with docker-compose.yml and your .env copied over
  docker compose up -d
  ```

Then check it answers locally:

```bash
curl -sI http://127.0.0.1:8080/login   # should answer 200
```

The image installs German and English OCR data (`tesseract-ocr-deu`, `tesseract-ocr-eng`) and has a built-in health check (`personal-media healthcheck`, which requests `/healthz` and is not written to the access log).

## 3b. ZimaOS custom install with Watchtower (auto-updates)

One of the two primary ways to run the app (the other is the checkout-and-`docker compose` flow of section 3, updated by hand as in section 9). It is tested on a ZimaBoard and needs no checkout, no `git` and no local build: `deploy/zimaos-compose.yaml` is pasted into ZimaOS **App Store → Install a customized app → Docker Compose**. It runs two containers: `personal-media` (same hardening, same data folder as `docker-compose.yml`) and `personal-media-watchtower`, which pulls a new image when one is pushed under the tag the app uses. The CI workflow is unchanged: a `vX.Y.Z` tag builds and pushes `ghcr.io/diepros/personalmedia`; `latest` moves to it.

What stays the same: the Tailscale app (`deploy/tailscale-funnel.yaml`, host network, Funnel to `http://127.0.0.1:8080`) is **not** touched or included. The app container also uses `network_mode: host` and binds `127.0.0.1:8080`, so Tailscale reaches it exactly as before. Port, hostnames and auth key handling are unchanged.

Differences from `docker-compose.yml` (all deliberate):

| | `docker-compose.yml` | `deploy/zimaos-compose.yaml` |
|---|---|---|
| Settings | `.env` via `env_file`/`${…}` | inline `environment:` (ZimaOS has no `.env`); edit `PM_PUBLIC_URL` before install |
| Image | `${IMAGE_TAG:-latest}` plus a local `build:` | fixed tag in the file (`1.7`: patch releases only), no `build:` |
| Data | `${DATA_DIR:-/DATA/AppData/personal-media}` | literal `/DATA/AppData/personal-media` (same folder; no `$AppID`) |
| Extra | none | `watchtower.enable` label, `x-casaos` block, Watchtower service |

Everything else (container name, user, read-only root, `cap_drop`, `no-new-privileges`, `mem_limit`, `pids_limit`, log options, tmpfs) is identical.

### One-time preparation (private image)

1. Create the classic token with only `read:packages` (section 9). On the board, log in into a folder you control, so the file Watchtower will read exists: `DOCKER_CONFIG=/DATA/.docker docker login ghcr.io -u <github-user>` (token pasted at the prompt; never write it into a compose file). Check that `/DATA/.docker/config.json` has an `auths."ghcr.io"` entry with an `auth` value. If it only lists `credsStore`/`credHelpers`, Watchtower cannot use it: write the file by hand as described in Watchtower's "Private Registries" docs.
2. Pull the image once as the same user, so ZimaOS finds it locally and does not need credentials during install: `DOCKER_CONFIG=/DATA/.docker docker pull ghcr.io/diepros/personalmedia:1.7`. (If the install fails with "unauthorized", the ZimaOS installer pulled without your credentials; this step is what prevents it.)
3. If you make the GitHub package public instead (package settings → visibility), steps 1 and 2 and the `/config.json` volume line are unnecessary: delete that line.

### Migration from the current setup (same data, nothing copied)

The data is the host folder `/DATA/AppData/personal-media` (default `DATA_DIR`). It holds `system.db`, `users/<id>/…` (encrypted documents, per-user databases) and `models/`. The new compose bind-mounts that same folder, so nothing needs to be moved.

1. **Note the current settings**: `PM_PUBLIC_URL` etc. from `.env` (`cat .env`), and the current tag (`docker inspect personal-media --format '{{.Config.Image}}'`). If `DATA_DIR` in `.env` is not the default, replace the volume path in `zimaos-compose.yaml` with it.
2. **Stop the app**: `docker compose -f <checkout>/docker-compose.yml stop` (so the databases are quiescent).
3. **Back up**: `cp -a /DATA/AppData/personal-media /DATA/personal-media-backup-$(date +%F)` (needs free space; keep it outside the data folder). Check `ls -ln` still shows uid/gid 10001 on the original.
4. **Remove the old container, keep the data**: `docker compose -f <checkout>/docker-compose.yml down` (no `-v`; the data is a bind mount and stays). The container name `personal-media` must be free for the new install.
5. **Install**: paste the edited `deploy/zimaos-compose.yaml` into *Install a customized app*. Do not run the old and the new project at the same time.
6. **Verify** with the checklist below.
7. **Rollback** if anything is wrong: uninstall the custom app in ZimaOS (this does not delete `/DATA/AppData/personal-media`), then `docker compose -f <checkout>/docker-compose.yml up -d`. Only if the data was damaged: stop everything and `cp -a` the backup folder back over it, keeping uid/gid 10001. Delete the backup once the new setup has run fine for a while (it contains all user data, encrypted).

### Verification checklist

- [ ] `docker ps` shows `personal-media` as `healthy` and `personal-media-watchtower` as running.
- [ ] `docker inspect personal-media --format '{{.HostConfig.NetworkMode}} {{.Config.User}} {{.HostConfig.ReadonlyRootfs}}'` prints `host 10001:10001 true`.
- [ ] `curl -sI http://127.0.0.1:8080/login` answers 200 on the board.
- [ ] `docker exec tailscale tailscale funnel status` still lists the Funnel URL, and the login page opens over it from a phone on mobile data.
- [ ] You can log in with an existing account and open an old document (the data carried over).
- [ ] `docker exec personal-media sh -c 'ls /data'` shows `system.db` and `users`; `ls /data/tmp` is empty when idle.
- [ ] `docker logs personal-media-watchtower` shows no "unauthorized" or "Cannot connect to the Docker daemon" error after the first poll (it logs the scan; use a short `WATCHTOWER_POLL_INTERVAL` temporarily or `docker restart` it to trigger one).

### How Watchtower is scoped

- `WATCHTOWER_LABEL_ENABLE=true`: only containers with `com.centurylinklabs.watchtower.enable=true` are updated. That is only `personal-media`; Tailscale and every other app on the board are left alone.
- `WATCHTOWER_POLL_INTERVAL=21600` (6 hours) and `WATCHTOWER_CLEANUP=true` (old images are deleted after an update).
- It compares the digest of the tag in the compose file (`1.7`, so only patch releases such as 1.7.1 arrive on their own; moving to 1.8 means editing the tag after a backup) and recreates the container with the same settings (data folder, read-only root, tmpfs, limits).
- The image is `nickfedor/watchtower`: `containrrr/watchtower` is archived and breaks against newer Docker daemons.

### Moving an existing install from 1.6 to 1.7

An app installed from an earlier version of the file follows `:1.6` and stays on 1.6.x by design. 1.7 adds tag folders and a database migration (v6, runs on start; an older image cannot open data migrated by a newer one). Take a backup first (section 8, or the `cp -a` from the migration steps above), then edit the image line of the app in ZimaOS to `ghcr.io/diepros/personalmedia:1.7` and re-apply. To go back, pin `:1.6.6` and restore the backup.

### Trade-offs and bad releases

- **Docker socket.** Watchtower needs `/var/run/docker.sock`, which is root-equivalent on the board. This weakens the isolation compared with section 9, where nothing has that access.
- **Unattended updates of a service with encrypted user data.** CI runs the test suite before it publishes an image, but a bad release can still ship. Watchtower does not roll back; a failing container just restarts (`restart: unless-stopped`) or reports unhealthy. Database migrations run automatically on start, so an older image may not be able to open data already migrated by a newer one. Therefore: take a backup (section 8) before cutting a release you push, and for a risky release publish it under a new minor tag while the board follows a pinned one.
- **Pin or roll back.** Edit the image line of the app in ZimaOS (custom app settings) to `:1.7.0` (frozen: Watchtower never changes it) or `:1.7` (patch releases only), and re-apply. To roll back after a bad update: pin the last good version tag the same way, and if the new version migrated the data, restore the pre-update backup too. Tags `X.Y.Z` stay in GHCR until you delete them.
- **Stop auto-updates temporarily**: `docker stop personal-media-watchtower`.
- **Downtime.** An update restarts the app; browsers without a remembered device are logged out once (section 9).

## 4. Enable Funnel on the existing Tailscale container

> **Your ZimaOS setup:** the ZimaOS Tailscale app (`docs/tailscale.yaml`) overrides the entrypoint and runs `tailscaled` directly. Because of that, `TS_SERVE_CONFIG` (Option B) and `TS_EXTRA_ARGS` have no effect there. Use **`deploy/tailscale-funnel.yaml`** instead. It's the same config with one added line, `tailscale funnel --bg --yes --https=443 http://127.0.0.1:8080`, which runs before `tailscale web`. Paste it into the Tailscale app's compose settings in ZimaOS and restart the app. Then check with `docker exec tailscale tailscale funnel status`. If something else on the ZimaBoard already uses port 8080, set `PM_BIND` (and, if the proxy is elsewhere, `PM_TRUSTED_PROXY`) in `.env` and change the port in this line to match.

Your Tailscale container already runs with `network_mode: host`. Pick **one** of the two ways below.

### Option A — CLI (simplest)

```bash
docker exec <tailscale-container> tailscale funnel --bg --https=443 http://127.0.0.1:8080
docker exec <tailscale-container> tailscale funnel status
```

- `--bg` makes the configuration persistent. It survives restarts **as long as the container's state directory (`/var/lib/tailscale`, or `TS_STATE_DIR`) is on a persistent volume.**
- Funnel only allows ports **443, 8443 or 10000**. If 443 on this node is already used by another `tailscale serve`, use `--https=8443`; the URL then becomes `https://<node>.<tailnet>.ts.net:8443`.
- To turn it off, repeat the same command with `off` at the end:
  `docker exec <tailscale-container> tailscale funnel --https=443 http://127.0.0.1:8080 off`
- To clear everything: `tailscale funnel reset`.

### Option B — `TS_SERVE_CONFIG` (if your container is configured by env/compose)

Mount a JSON file into the container and set `TS_SERVE_CONFIG=/config/serve.json`. `${TS_CERT_DOMAIN}` is replaced automatically with the node's `*.ts.net` name:

```json
{
  "TCP": { "443": { "HTTPS": true } },
  "Web": {
    "${TS_CERT_DOMAIN}:443": {
      "Handlers": { "/": { "Proxy": "http://127.0.0.1:8080" } }
    }
  },
  "AllowFunnel": { "${TS_CERT_DOMAIN}:443": true }
}
```

Don't use Option A and Option B on the same node; the file in Option B overrides the CLI configuration.

### What the app receives from Funnel (verified in Tailscale's source, `ipn/ipnlocal/serve.go`)

- `X-Forwarded-For`: the **real public client IP**. Tailscale *sets* (overwrites) this header, so a client can't spoof it. The app trusts it only when the connection comes from `127.0.0.1`.
- `X-Forwarded-Proto: https` and `X-Forwarded-Host: <node>.<tailnet>.ts.net`.
- `Tailscale-Funnel-Request: ?1` on requests that came in over the public internet. Requests from your own tailnet devices carry `Tailscale-User-Login` and related headers instead.

## 4b. Test Funnel without the app (optional)

A tiny echo server stands in for the app and shows exactly which headers arrive:

```bash
# on the ZimaBoard
docker run -d --rm --name funnel-test --network host traefik/whoami --port 8080
curl -s http://127.0.0.1:8080          # works locally?
docker exec <tailscale-container> tailscale funnel --bg --https=443 http://127.0.0.1:8080
docker exec <tailscale-container> tailscale funnel status   # shows the public URL
```

Open the URL on a phone **on mobile data with Tailscale switched off**. The page should list:

- `X-Forwarded-For: <the phone's public IP>` (compare with https://ifconfig.me on the phone)
- `X-Forwarded-Proto: https`
- `Tailscale-Funnel-Request: ?1`

Open it again from a device **on** your tailnet: `Tailscale-Funnel-Request` is gone and `Tailscale-User-Login` appears instead.

Cleanup: `docker stop funnel-test`. `whoami` listens on all interfaces, so don't leave it running. You can leave Funnel on; the URL returns 502 until the real app runs on port 8080.

## 5. Check it

From a device **outside** your tailnet (e.g. a phone on mobile data with Tailscale off):

```bash
curl -sI https://<node-name>.<tailnet-name>.ts.net/
```

The first request after enabling Funnel can take a minute while the certificate is issued and DNS propagates.

### Supported browsers

State-changing requests are checked with the `Sec-Fetch-Site` header, so use a browser that sends it: Chrome 76+, Firefox 90+ or Safari 16.4+ (and the matching mobile versions). Older browsers send `Origin: null` on form posts because the app sets `Referrer-Policy: no-referrer`, and the app rejects those posts, so forms fail with 403 there. `PM_PUBLIC_URL` may be written with or without the default port (`https://host` and `https://host:443` are the same origin).

## 6. First admin and users

```bash
docker exec personal-media personal-media invite --admin
```

This prints a one-time invite URL. Open it, choose a username and password, and **save the recovery key**. Without the password or the recovery key, the data can't be recovered, not even by the admin.

Invite friends from the admin page. Each invite link is single-use and expires after 7 days.

### Remembered devices

The login and recovery forms have a "Remember this device" box, ticked by default. It keeps that browser logged in for 90 days (renewed when used) without asking for the password, even after the server restarts or the session times out. It works for every login method, and a second factor is not asked again on that browser.

The risk: anyone holding a remembered device unlocked can open your documents, and a stolen device cookie works until you revoke it. Untick the box on shared computers. Logging out forgets only the current device. To revoke, open Settings, "Remembered devices": revoke one device, or "Sign out all other devices". Changing your password or logging in with the recovery key signs out every remembered device. Turning off two-factor authentication needs your password. On an admin account, a remembered device can also use the admin page, though destructive admin actions (deleting a user) ask for the password again. Disabling a user in the admin page forgets all of that user's remembered devices.

## 7. Connect Hermes (MCP)

1. In the web UI: **Settings → Tokens → New token**. Choose the access (`read` / `read_write`), the content level (`metadata_only` / `full_text`) and optionally a tag allow-list. Copy the token (`pm_…`); it's shown only once.
2. Add it to `~/.hermes/config.yaml`:

   ```yaml
   mcp_servers:
     personal_media:
       url: "https://<node-name>.<tailnet-name>.ts.net/mcp"
       headers:
         Authorization: "Bearer pm_..."
   ```

3. In Hermes, run `/reload-mcp`, or test with `hermes mcp test`.

Treat the token like a key: it can unlock your documents within its scope. If it leaks, revoke it in the web UI.

## 7b. Share to Personal Media from a phone

- **Android (Chrome):** install the app (menu → *Install app*). Personal Media then appears in the share sheet for PDFs, images and text files. Shared files go to a review page where you can set a title and tags and press **Save**; nothing is stored before that. They wait in the server's memory only (never on disk), for 15 minutes at most, and a share is limited to `PM_MAX_UPLOAD_MB`. If your session has expired you log in first and land on the review page with the files still waiting.
- **iPhone/iPad:** iOS has no share target for web apps. The owner builds one Shortcut from [`docs/ios-shortcut.md`](ios-shortcut.md) and sets `PM_IOS_SHORTCUT_URL` to its iCloud link (`https://www.icloud.com/shortcuts/<32 hex chars>`; anything else is ignored with a warning). Each user then presses **Set up iPhone sharing** in Settings, taps **Get the Shortcut** and pastes their setup code.

**SameSite note.** The Android share is a cross-site `POST` navigation into the app. Whether Chrome sends the `SameSite=Strict` session cookie with it is not guaranteed, so the flow does not depend on it. If the share arrives **without a session**, the server stages the files anonymously (at most 25 MiB, one share per client address), sets a short-lived `__Host-pm_continue` cookie (`SameSite=Lax`) holding only the staging id, and sends you through login; after login you land on the review page. If you are already logged in and the browser opens `/login` with that cookie, you are forwarded straight to the review page. Only the browser that holds the continue cookie can claim an anonymous share, and its review page warns that the files were sent before you logged in. The session cookie `__Host-pm_session` stays `Strict`: a `Lax` cookie is not sent on a cross-site `POST` either, so relaxing it would not help the share, and it would only expose pages to cross-site navigations. Do not relax it. Having to log in on each share is the accepted cost.

*Manual owner check, still outstanding:* share a file from a real Android phone with the installed app, both while logged in and after the session expired, and note here whether the session cookie arrived and what `Sec-Fetch-Site` was. This cannot be checked from the test suite. Offline, a share is simply lost (the browser shows its own error page); the service worker never intercepts the `POST`.

*Memory:* staged shares live in RAM only, counted while the upload streams in: anonymous 25 MiB in total, `PM_MAX_UPLOAD_MB` per logged-in user, and twice `PM_MAX_UPLOAD_MB` for everything together, with at most two share uploads read at a time. Keep that well below the container's `mem_limit` (1.5 GiB in the shipped compose file); with the default 100 MB it peaks at about 200 MB.

## 7c. Semantic search (v1.2)

Semantic search lets an assistant find documents by meaning (also across German and English) through the `semantic_search` MCP tool.

- **Off by default.** The access switchboard's `semantic_index` default is `off`. Turn it on in **Settings → Access defaults → Semantic index = Full** (or per document on its page). Settings then shows "Semantic index: N of M documents indexed". Lowering the level again deletes the vectors at once.
- **Who can use it.** Only tokens with content `full_text` see the tool, and only for documents whose MCP level is `full`. Vectors are stored encrypted in the user's index database, like the text.
- **Model download.** The model (multilingual-e5-small, int8, about 135 MB, pinned revision and SHA-256) is not part of the image. It is downloaded on first indexing into `/data/models/<name>/` and verified against the pinned hash; a mismatch is a hard error. The container needs outbound access to huggingface.co for that, once.
- **Pre-download:** `sudo docker exec personal-media personal-media fetch-model` (idempotent).
- **Download safety.** Downloads run under a lock on `/data/models/.lock` (so `fetch-model` and the server never write the same file), are hashed again on disk before they are moved into place, and are aborted past twice the pinned size or after 60 s without data. After a failed download or load the server waits 15 minutes before it tries again; documents queued meanwhile show "Indexing failed" and are retried after that (next login or settings save).
- **Long documents.** Only the first 2,000,000 characters of a document (roughly 600 pages) are indexed; such documents show as "partially indexed". Text extraction (OCR) of new uploads always runs before queued indexing work.
- **Air-gapped:** copy the two files (`model_qint8_avx512_vnni.onnx`, `tokenizer.json`) into `/data/models/multilingual-e5-small/` yourself. They are hash-checked on load.
- **Memory.** Loading and running the model needs a few hundred MB; it unloads after 10 minutes idle and runs one job at a time. The compose file sets `mem_limit: 1536m` for this.
- **Self-test (run once after the first 1.2 deploy).** Checks that the quantized model ranks sensibly on this CPU and reports speed and peak memory. It loads a second copy of the model (about 450 MB), so run it while the server is idle (no indexing running), or better in a separate one-off container with its own memory limit (`docker run --rm --memory 1g -v /DATA/AppData/personal-media:/data personal-media embed-selftest`), so it cannot push the server's container over `mem_limit`:

  ```bash
  sudo docker exec personal-media personal-media embed-selftest
  ```

  It works with the read-only root file system (the model lives in `/data/models`, which is writable) and downloads the model if it is missing. It embeds a few synthetic German/English passages, checks that 3 of 4 test queries (two cross-language) rank the right passage first, and prints ms per 300-token passage and peak RSS. Exit code 0 means OK; 1 means the quantized model may not suit this CPU.

## 7d. Connect claude.ai or Hermes with OAuth (v1.4)

OAuth lets an assistant connect without you copying a token. The app registers itself (dynamic client registration), you log in on the PMS consent page and choose the access, and the app gets short-lived access tokens (1 hour) plus a rotating refresh token (30 days). The static `pm_` tokens from section 7 keep working next to it.

**claude.ai**

1. In claude.ai: **Settings → Connectors → Add custom connector**.
2. URL: `{PM_PUBLIC_URL}/mcp` (for example `https://<node>.<tailnet>.ts.net/mcp`). Leave the client ID and client secret empty; dynamic registration is used.
3. Press **Connect**. Log in on the PMS consent page, read the callback host it shows, and choose the access (read or read and write, metadata or full text, optional tag allow-list, or a new restricted tag; the form starts on the least access), then enter your password to approve. Only approve if you just pressed Connect yourself.

**Hermes**

```yaml
mcp_servers:
  pms:
    url: "https://<node>.<tailnet>.ts.net/mcp"
    auth: oauth
```

Then run `hermes mcp login pms`, or simply use the server once. The browser opens the PMS consent page; Hermes stores its tokens in `~/.hermes/mcp-tokens/`.

**Notes**

- Only `claude.ai` / `claude.com` callbacks and loopback callbacks (`http://127.0.0.1` or `localhost`, any port) are accepted by default. Set `PM_OAUTH_EXTRA_REDIRECT_HOSTS` (comma-separated hosts) to allow others.
- claude.ai connects from Anthropic's servers through Funnel and they give up after about 10 seconds. If Funnel is slow the connection can fail; simply retry.
- Revoke an app under **Settings → Connected apps**. It stops working at once.
- Static `pm_` tokens still work and are managed under **Settings → Tokens**.

## 7e. Handwritten notes (v1.5)

PMS cannot read handwriting itself yet. Instead your own AI assistant (claude.ai, Hermes) reads the pages through MCP and saves a transcription that PMS then searches like any other text.

1. Connect the assistant with a **read and write** token or app with **full text** access (section 7 or 7d). Add a tag allow-list such as `handwritten` if it should only see those documents.
2. Scan or upload the handwritten pages and tag them (for example `handwritten`). The document's own MCP setting must not be limited below `full`.
3. Ask the assistant, for example in claude.ai:

   > Find my documents that need transcription (list_documents with needs_transcription), read each page with get_page_image, and save a faithful transcription with set_transcription. If the page shows a date, also set it with update_document.

Tools involved:

- `get_page_image { id, page? }` returns one page as an image: PDF pages are rendered at up to 1568 px on the long side; image documents are returned as stored (so camera metadata such as EXIF location, if the photo has any, goes along) when they are at most 3.5 MiB. At most 20 page images per token (or connected app) per minute; this limit is kept in memory, so it resets when the server restarts.
- `set_transcription { id, text, mode? }` stores the text (`replace`, the default, or `append`). It becomes the searchable text, is marked "transcribed by an AI assistant" on the document page and is indexed for semantic search again if that is enabled for the document.
- `set_notes { id, notes }` sets the document's notes (see below).
- `update_document { id, date }` sets the document date. A date set this way is marked "set by AI" on the document page.
- `list_documents { needs_transcription: true }` lists only documents tagged `handwritten` that have no transcription yet. The documents page has the same **Needs transcription** filter. If the token has a tag allow-list, it must include `handwritten`, otherwise the filter returns nothing.

**Privacy:** page images leave your server and go to the AI provider of the assistant you connected, but only for documents that your token or app may read in full and whose MCP setting is `full`. Documents set to `metadata` or `off` for MCP, and tokens without full text access, never get page images. Images are rendered on demand in memory-backed scratch space, never cached and deleted right after.

**Notes:** every document has an optional **Notes** field (up to 2000 characters), editable on the document page and in the Scan save sheet. Notes count as metadata, like title and tags: they are searchable even for assistants that only get metadata, so keep secrets out of them. They are included in the ZIP export.

**Folders:** a tag whose name contains `/` is a folder path, for example `Finance/Taxes/2024` (folders created through the folder forms have up to 8 levels; tags typed or set elsewhere are not limited in depth, and a rename never fails just because a folder below was already that deep). The Documents page can show tags as a folder tree: open a folder to see its subfolders and the documents tagged with exactly that path. You can create empty folders, rename, move, merge into another folder and delete them, and the document page has a folder picker next to the Tags field. A document can be in several folders. Tags typed in the free-text Tags field, uploaded, shared from a phone or set by an assistant are cleaned the same way (spaces trimmed, empty segments dropped), except that a tag name which already exists exactly is kept as it is (for a token limited to some tags, only names it can see count). A tag can be up to 200 characters, the same as a folder path. Deleting a folder is refused while an access token's tag allow-list names one of its tags (edit the token in Settings first). A token limited to a tag also reaches the folders below it, so the iPhone Shortcut's `inbox` token also sees anything filed under `inbox/…`. The ZIP export (and the recovery CLI's output) lists each document's tags, which is where its folders are, but not empty folders; there is no import from the export, and restoring the backup keeps them.

- A token's tag allow-list covers the folders below its tags: allowing `Finance` also allows `Finance/Taxes`. Moving a folder therefore changes what tokens scoped to the old or new parent can see.
- A merge is refused while a token's allow-list names one of the tags it would remove; remove that tag from the token first.

**Document dates:** when a document has no date, PMS looks for one in its text (German and English formats; labels such as "Rechnungsdatum" or "Datum" and the top of the first page win, and it picks the earliest date when nothing stands out). The document page then shows **(found in text)** next to the date. A date you enter yourself is never replaced, and neither is one you clear. A date set by an assistant shows **(set by AI)**. Once, after the update that added this, PMS goes through existing documents without a date in the background after you sign in.

## 8. Backups

`/DATA/AppData/personal-media` contains only encrypted user data plus account metadata (usernames, sizes, timestamps), so you can copy it off-site as-is, e.g. with restic or rclone. For a consistent snapshot, stop the container first or back up while it's idle.

Test a restore with the recovery CLI against a **copy of the backup**, in a one-off container. It does not need the app to be running, it never writes to the backup (both databases are opened read-only, so a read-only mount or restic mount works), and it has no network:

```bash
mkdir -p /path/to/restore && chown 10001:10001 /path/to/restore
docker run --rm -it --network none \
  -v /path/to/backup:/data:ro \
  -v /path/to/restore:/out \
  personal-media recover --data /data --user NAME --out /out/NAME
```

It prompts for the account password (add `--recovery-key` to be asked for the recovery key instead) and refuses a non-empty `--out` directory. The output directory must be on the host, **outside** `/data` and outside the backed-up pool: what lands there is plaintext, so delete it when you are done, and never write it under `/data` (it would be encrypted-pool storage that the next backup picks up).

## Verify after deploy

- [ ] The login page loads over the `ts.net` URL from a phone on mobile data (Tailscale off).
- [ ] Signup with the admin invite works, and you saved the recovery key.
- [ ] Uploading a scanned German PDF gets it OCR'd, and a search for a word from it finds it.
- [ ] `docker exec personal-media sh -c 'ls /data/tmp'` prints nothing when the app is idle.
- [ ] `docker ps` shows `personal-media` as `healthy`.

## 9. Updating

Every release tag (`vX.Y.Z`) is built by GitHub Actions (`.github/workflows/image.yml`). The build also runs the full test suite, including German OCR. The image is published privately as `ghcr.io/diepros/personalmedia` with the tags `X.Y.Z`, `X.Y` and `latest`.

**One-time: let the ZimaBoard pull from the private registry.**

1. On GitHub, go to *Settings → Developer settings → Personal access tokens → Tokens (classic)* and create a token with only the **`read:packages`** scope. Classic tokens are the ones GHCR accepts for `docker login`.
2. On the ZimaBoard (see the ZimaOS notes in §3 about `sudo`/`DOCKER_CONFIG`):

   ```bash
   sudo DOCKER_CONFIG=/DATA/.docker docker login ghcr.io -u <your-github-username>
   # paste the token as the password
   ```

**Each update** (seconds instead of a local Rust build):

```bash
cd <source checkout>            # where docker-compose.yml and .env live
git pull                        # picks up compose/doc changes; .env stays as it is
sudo DOCKER_CONFIG=/DATA/.docker docker compose pull
sudo DOCKER_CONFIG=/DATA/.docker docker compose up -d
```

To pin a version instead of `latest`, set `IMAGE_TAG=1.7` in `.env`. A local build still works without the registry: `docker compose up -d --build`. A local build needs outbound access to crates.io, cdn.pyke.io (ONNX runtime) and huggingface.co (the test model); pulling the GHCR image avoids all of it.

What an update does:
- Documents, accounts, MCP tokens and the Funnel setup stay as they are.
- Browsers without a remembered device are logged out once, because keys only live in memory. Remembered devices stay logged in across updates and restarts.
- Pending OCR jobs resume at each user's next login.
- Database changes ship as automatic migrations (schema frozen since v1.0.0).

Funnel needs no changes when the app updates.

To have the board update itself instead (ZimaOS custom install plus Watchtower), see section 3b.

**Registry storage:** GitHub's free plan includes 500 MB of private package storage. The image is about 320 MB, and versions share their base layers. Each new version adds roughly the size of the app layer. If you get close to the limit, delete old versions under the repository's *Packages* page.

## 10. Custom domain options (later)

Funnel only serves `*.ts.net` names today (checked 2026-11-16). For a domain like `docs.example.com`:

| Option | Privacy | Cost / effort | Notes |
|---|---|---|---|
| **Wait for Funnel custom domains** | ✅ TLS still terminated on the ZimaBoard | free (plan tier unknown) | In progress: feature request [#11563](https://github.com/tailscale/tailscale/issues/11563) is open, groundwork [PR #19910](https://github.com/tailscale/tailscale/pull/19910) merged May 2026, CLI [PR #19717](https://github.com/tailscale/tailscale/pull/19717) (`funnel` BYO domain) still open. Not usable yet. |
| **Redirect only** | ✅ | free, 5 min | Cloudflare redirect rule `docs.example.com → https://<node>.<tailnet>.ts.net`. The address bar shows ts.net afterwards. Use the ts.net URL directly for MCP. |
| **VPS with TLS passthrough** | ✅ VPS only forwards encrypted bytes | ~€4/month (or Oracle free tier), moderate effort | VPS runs HAProxy/nginx `stream` on :443 → ZimaBoard over Tailscale, with PROXY protocol for the client IP. The ZimaBoard then needs its own certificate (Caddy + Let's Encrypt DNS challenge via a Cloudflare API token). |
| **Pangolin / similar self-hosted tunnel** | ⚠️ TLS terminated on *your* VPS | VPS + setup | Fine if you trust the VPS, but the VPS sees decrypted traffic. |
| **Port forwarding at home** | ✅ | free, but double NAT | Only works if the Fritz!Box has a real public IPv4 (not DS-Lite). Exposes the home IP. |
| **Cloudflare Tunnel** | ❌ Cloudflare decrypts traffic | free | Rejected for this app. |

**Tailscale paid plans don't help here.** As of 2026-11-16, the plans are Personal (free, 6 users), Standard ($8/user/month: SCIM, MDM, device posture, advanced roles), Premium ($18/user/month: just-in-time access, flow logs, log streaming, regional routing) and Enterprise (custom tailnet subdomain, still under ts.net). None of them adds Funnel custom domains. Funnel visitors aren't tailnet users, so friends don't count toward the 6-user limit.
