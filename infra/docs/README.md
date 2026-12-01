# Dilarion Docs editor

Documents in Drive open in Dilarion Docs, which is Collabora Online with Dilarion
branding. The backend never streams a document to the browser. It gives the
editor a short-lived token, and the editor fetches and saves the file over WOPI
(`/wopi/files/...`). If the backend has no editor configured,
`POST /docs/{id}/editor-session` returns `editor_url: null` and the Drive app
shows "Dilarion Docs isn't connected on this server yet".

## How the pieces talk

```
browser ──(iframe, https)──▶ docs domain (nginx ▶ container :9980)
   │                                   │
   └─▶ API: POST /docs/{id}/editor-session         │ WOPI: GET/POST /wopi/files/{id}
        (returns editor_url + token)   ◀───────────┘ (back to the API, with the token)
API ──▶ COLLABORA_URL/hosting/discovery (which URL opens which file type)
```

## Install

The Drive web app lives at `https://drivedilarion.eibstratoc.com` and the editor
at `https://docsdilarion.eibstratoc.com`. The Drive origin is
in the API's default CORS list. If production sets `CORS_ALLOW_ORIGINS`, that
variable replaces the whole list, so add the Drive origin there too.

You need a DNS A record for `docsdilarion.eibstratoc.com`, pointing at the box, and Docker on that box.

On the server, as root, run this from this folder:

```bash
DOCS_DOMAIN=docsdilarion.eibstratoc.com \
WOPI_HOST=https://apidilarion.eibstratoc.com \
EMBED_ORIGINS="https://drivedilarion.eibstratoc.com http://localhost:5175" \
./install-docs.sh
```

The script:
- copies the branding into `/opt/dilarion-docs/branding`;
- runs the `dilarion-docs` container on `127.0.0.1:9980` with:
  - the Dilarion name and logo;
  - no welcome screen or feedback prompts (`home_mode`);
  - only `WOPI_HOST` allowed to serve files;
  - only `EMBED_ORIGINS` allowed to frame it;
- adds an nginx site with websocket proxying and the admin console blocked;
- gets a certificate.

At the end it prints the backend settings.

## Backend settings

| Variable | Value | Why |
|---|---|---|
| `COLLABORA_URL` | `http://127.0.0.1:9980` if the editor runs on the API box, else `https://docsdilarion.eibstratoc.com` | backend reads `/hosting/discovery` |
| `COLLABORA_PUBLIC_URL` | `https://docsdilarion.eibstratoc.com` | rewrites discovery URLs to what browsers can reach |
| `DRIVE_WOPI_BASE_URL` | `https://apidilarion.eibstratoc.com` (same as `WOPI_HOST`) | the `WOPISrc` the editor calls back |
| `DRIVE_EDITOR_PAGE_ORIGIN` | `https://drivedilarion.eibstratoc.com` | lets the editor post load/save events, which drive the "Saved" chip |
| `DRIVE_WOPI_ALLOWED_IPS` | IP the API sees for editor requests | an editor token then only works from the editor, not a browser |

`DRIVE_WOPI_ALLOWED_IPS` is matched against `request.client.host`. If the API
runs behind a proxy, that's the proxy's address unless uvicorn runs with
`--proxy-headers --forwarded-allow-ips=…`. Leave it unset until the editor works,
then set it and confirm an editor session still opens.

Restart the API after setting these. Discovery is cached for 10 minutes.

## Check

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://docsdilarion.eibstratoc.com/hosting/discovery   # 200
```

Then open a document in Drive. The chip should go from "Opening" to "Saved", and
typing should switch it to "Unsaved changes" and back.

Troubleshooting:
- `docker logs dilarion-docs | grep -i wopi` shows the editor's WOPI calls.
- "Unauthorized WOPI host" means `WOPI_HOST` doesn't match `DRIVE_WOPI_BASE_URL`.
- A blank iframe with a CSP error in the console means the Drive origin is
  missing from `EMBED_ORIGINS`. Re-run the script with it added.

## Branding

`branding/branding.js` is a small loader mounted over the editor's own
`branding.js`. The editor caches its static files for months, so the loader
stays stable and pulls `dilarion-branding.js` with a query that changes every
minute. To change the branding, edit `dilarion-branding.js`, copy it to
`/opt/dilarion-docs/branding/`, then run `docker restart dilarion-docs`, because
the editor keeps files in memory. `logo.svg` replaces the editor's logos.
