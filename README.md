# SciTokens Demo

`demo.scitokens.org` — decode, verify and generate [SciTokens](https://scitokens.org/).

This is a **static frontend + a single Cloudflare Python Worker**:

- **Frontend** (`public/`): one `index.html` (precompiled TailwindCSS + CodeMirror 5 from a
  CDN) — a jwt.io-style debugger with the algorithm selector (RS256 / ES256 /
  ML-DSA-44),
  colour-coded encoded token, syntax-highlighted decoded JSON, hover tooltips that render
  epoch-timestamp claims (`exp`/`iat`/`nbf`) as locale-accurate dates, live signature
  verification, a claim-level validation panel, copy buttons, a dark/light theme toggle
  (system default + manual override), a responsive mobile nav, and the "known libraries"
  section. Served via Workers Static Assets. Tailwind is compiled to `public/app.css` from
  `styles/input.css` (`npm run build:css`) — no runtime CDN.
- **Backend** (`src/`): a Python Worker that signs/verifies tokens with the Python
  [`scitokens`](https://github.com/scitokens/scitokens) library and implements the
  OAuth2 device-code flow, `/protected`, and `/secret`.

## Architecture

```
public/                  static site (served by Workers Static Assets)
  index.html             single-page debugger UI
  app.css                compiled Tailwind (built from styles/input.css)
  device-code/index.html device-code submission page
  oauth2/certs           JWKS            (generated — see scripts/gen-endpoints.mjs)
  .well-known/openid-configuration
                         OIDC discovery  (generated — see scripts/gen-endpoints.mjs)
  _headers               asset header rules (JSON content type for the two above)
  img/                   favicon + library icons
scripts/gen-endpoints.mjs  builds the two static discovery documents
styles/input.css         Tailwind source (@tailwind directives + custom CSS)
tailwind.config.js       Tailwind config (class dark mode, scans public/**/*.html)
src/
  entry.py               async on_fetch router (the Worker entry point)
  tokens.py              issue / verify / enforce / JWKS  (scitokens)
pyproject.toml           Python deps (scitokens, PyJWT, cryptography)
vendor/wheels/           wheels the Worker vendors (see "ML-DSA" below)
wrangler.jsonc           Worker config (assets, secrets)
dev_server.py            local-only dev server (no Cloudflare toolchain needed)
```

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET/POST | `/issue` | Sign a SciToken (`{payload, algorithm}`) |
| POST | `/verify` | Verify a token → `{Success, Error}` |
| GET | `/oauth2/certs` | JWKS (RS256 + ES256 + ML-DSA-44 public keys) — **static asset** |
| GET | `/.well-known/openid-configuration` | OIDC discovery — **static asset** |
| POST | `/oauth2/oidc-cm` | Client registration |
| POST | `/oauth2/device_authorization` | Device-code start (stateless) |
| POST | `/submit-code` | Device-code submission (no-op → redirect) |
| POST | `/oauth2/token` | Issue access + refresh tokens (always issues) |
| GET | `/protected` | Resource requiring `read:/protected` |
| GET | `/secret` | Resource requiring `read:/secret` — confirms a successful query |

### Static discovery endpoints

`/oauth2/certs` and `/.well-known/openid-configuration` return the same bytes on
every request, so they are pre-generated into `public/` by
`scripts/gen-endpoints.mjs` (`npm run build:endpoints`) and committed, exactly like
`public/app.css`. Workers Static Assets are matched **before** the Worker runs, so
these two paths no longer start a Pyodide interpreter — they were the bulk of the
Worker's invocations.

The JWKS is derived from the committed `public.pem` / `ec_public.pem` /
`mldsa44_public.jwk`, i.e. the public halves of the `PRIVATE_KEY` / `EC_PRIVATE_KEY` /
`MLDSA44_PRIVATE_KEY` Worker secrets. **If you ever rotate those secrets, update the
public files and rerun `npm run build:endpoints`**,
otherwise the published JWKS will no longer match the signing keys. CI regenerates
both documents on every PR and fails if the committed copies are stale.

Because the files are extensionless, `public/_headers` sets their
`Content-Type: application/json` (the asset server would otherwise guess
`application/octet-stream`) plus a one-hour `Cache-Control`.

## Configuration

Keys are supplied as **Worker secrets** (base64-encoded PEM, same as the old app):

```sh
base64 -i private.pem    | npx wrangler secret put PRIVATE_KEY
base64 -i ec_private.pem | npx wrangler secret put EC_PRIVATE_KEY
base64 -i mldsa44_private.pem | npx wrangler secret put MLDSA44_PRIVATE_KEY   # optional
```

### ML-DSA (post-quantum) keys

ML-DSA-44 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) signing is enabled
when the `MLDSA44_PRIVATE_KEY` secret is set. Its public key is published in the JWKS
as an `AKP` key with `kid` `key-mldsa44`. To create or rotate the key pair, use the
scitokens tools (they need `cryptography>=48`, i.e. `pip install 'scitokens[mldsa]'`):

```sh
scitokens-admin-create-key --create-keys --alg ML-DSA-44 --pem-private > mldsa44_private.pem
scitokens-admin-create-key --private-keyfile mldsa44_private.pem --jwks-public > mldsa44_public.jwk
base64 -i mldsa44_private.pem | npx wrangler secret put MLDSA44_PRIVATE_KEY
npm run build:endpoints          # commit mldsa44_public.jwk + public/oauth2/certs
```

`mldsa44_private.pem` is gitignored like the other private keys; only the public JWK
is committed. `gen-endpoints.mjs` rewrites its `kid` to `key-mldsa44` and refuses a
file containing `priv`. ML-DSA-44 tokens are about 3.6 KB (ES256: about 0.4 KB).

**Runtime.** ML-DSA needs `cryptography>=48` built against OpenSSL 3.5+. No released
Pyodide ships that yet (Pyodide 314.0.x has 47.0.0, which only enables ML-DSA on
AWS-LC/BoringSSL), so `vendor/wheels/` carries Pyodide's own build of cryptography
50.0.2 for the Python 3.14 runtime (`python_workers_20260610`). It comes from the
pyodide-recipes release `314-20261118`, and `pyproject.toml` installs it for the
Worker only (`sys_platform == 'emscripten'`). It also carries a scitokens wheel built
from the ML-DSA branch until a scitokens release includes it. Remove both entries
from `[tool.uv.sources]` once the Workers Python index and PyPI catch up.

## Develop & deploy (Cloudflare)

Uses the uv-first Python Workers workflow.

> **Node version:** use Node **20–22** (LTS). `workers-py`'s Pyodide shim passes
> `--experimental-wasm-stack-switching`, which was removed in Node 24+, so the very
> latest Node fails at venv creation. `wrangler.jsonc` sets `compatibility_date`
> `2026-09-08` plus the `python_workers_20260610` flag, which selects the Python 3.14 /
> Pyodide 314 runtime that the vendored `cryptography` wheel targets.

```sh
uv tool install workers-py
npm install                      # installs wrangler + tailwindcss (dev dependencies)
npm run build:css                # compile public/app.css (rerun after editing markup/styles)
npm run build:endpoints          # regenerate the static discovery documents
npm run build                    # both of the above
cp .dev.vars.example .dev.vars   # fill in base64 keys
uv run pywrangler dev            # local: http://localhost:8787
uv run pywrangler deploy
```

> **CSS build:** `public/app.css` is committed, but rebuild it with `npm run build:css`
> whenever you change Tailwind classes in `public/index.html` or edit `styles/input.css`
> (use `npm run watch:css` while developing). Tailwind only emits classes it finds while
> scanning `public/**/*.html`, including those built dynamically in the inline `<script>`.

## Continuous deployment (GitHub Actions)

Two workflows live in `.github/workflows/`:

- **`ci.yml`** (on every PR + push to `master`): `npm ci`, builds the CSS and the static
  discovery endpoints, fails if `public/app.css` or either generated document is stale,
  then runs `pywrangler deploy --dry-run` to confirm the Worker bundles. Needs no
  Cloudflare credentials.
- **`deploy.yml`** (on push to `master` + manual `workflow_dispatch`): builds the CSS and
  the static discovery endpoints, then runs `uv run pywrangler deploy`. Merging a PR to
  `master` ships it.

**One-time setup before the first deploy works:**

1. **Create a Cloudflare API token** (My Profile → API Tokens → *Edit Cloudflare Workers*
   template, scoped to this account/zone) and add it as a repo secret
   **`CLOUDFLARE_API_TOKEN`**. Optionally add **`CLOUDFLARE_ACCOUNT_ID`** (only needed if the
   token can see more than one account). Settings → Secrets and variables → Actions.
   `deploy.yml` uses a `production` GitHub Environment — either create that environment
   (and put the secrets there, where you can also require reviewers) or remove the
   `environment: production` line.
2. **Set the Worker secrets once** (they persist in Cloudflare, so the Action doesn't carry
   them): `PRIVATE_KEY` and `EC_PRIVATE_KEY` via `npx wrangler secret put …`
   (see [Configuration](#configuration)).

## Local frontend dev (no Cloudflare toolchain)

`dev_server.py` reuses the exact `src/tokens.py` logic and the local `*.pem` files
(`mldsa44_private.pem` is optional), so
you can iterate on the UI without `wrangler`/Node:

```sh
uv sync                          # native deps (cryptography from PyPI)
uv run python dev_server.py      # http://localhost:8787
```

The committed `public/app.css` is served as-is, so this needs no Node. If you change
Tailwind classes, rebuild it with `npm run build:css` (or run `npm run watch:css` alongside).

## Notes & limitations

- **Verification uses the local public key.** The `scitokens` library normally fetches
  the issuer JWKS over the network and caches it in on-disk sqlite — neither is available
  on the Workers (Pyodide) runtime. Instead the Worker reads the token header's
  `alg`/`kid` and passes the matching local public key to
  `SciToken.deserialize(..., public_key=...)`. As a result only the demo issuer
  (`https://demo.scitokens.org`) is verifiable; external issuers (e.g. `cilogon.org`) are
  not.
- **The device-code flow is stateless.** Because this is a demo whose only job is to sign
  tokens, `/oauth2/token` always issues and the codes are constant — no Redis/KV needed.
- **`cryptography`** is a Pyodide build vendored from `vendor/wheels/` (see ML-DSA
  above); `scitokens` and `PyJWT` are pure-Python. `pywrangler` vendors all of them
  into the Worker on deploy. It needs `uv` 0.13.4 or later.

This project is forked from <https://jwt.io/>.
