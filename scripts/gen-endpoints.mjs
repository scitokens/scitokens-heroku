#!/usr/bin/env node
/**
 * Generate the two constant discovery endpoints as static assets:
 *
 *   public/oauth2/certs                       (JWKS)
 *   public/.well-known/openid-configuration
 *
 * Both responses are fixed for a given key pair, so there is no reason to boot
 * the Python Worker (and pay a Pyodide cold start) for every fetch of them.
 * Workers Static Assets are matched before the Worker runs, so once these files
 * exist the Worker is never invoked for those paths.
 *
 * Run via `npm run build:endpoints`; CI regenerates and fails if the committed
 * copies are stale, exactly like public/app.css.
 */

import { createPublicKey } from "node:crypto";
import { existsSync, readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ISSUER = "https://demo.scitokens.org";

// Public halves of the Worker's PRIVATE_KEY / EC_PRIVATE_KEY secrets. They are
// public by definition — this is the exact material /oauth2/certs publishes.
const RSA_PUBLIC_PEM = join(ROOT, "public.pem");
const EC_PUBLIC_PEM = join(ROOT, "ec_public.pem");
// Public half of the optional MLDSA44_PRIVATE_KEY secret, as an RFC 9964 AKP
// JWK (what `scitokens-admin-create-key --jwks-public` writes). Kept as a JWK
// rather than a PEM because Node 22 (used in CI) cannot parse ML-DSA keys.
const MLDSA44_PUBLIC_JWK = join(ROOT, "mldsa44_public.jwk");
const MLDSA44_PUB_BYTES = 1312;

/**
 * src/tokens.py builds the JWKS with `base64.urlsafe_b64encode(...)`, which
 * keeps the '=' padding that base64url normally omits. Node's JWK export drops
 * it, so pad it back and keep the published document byte-for-byte what the
 * Worker has been serving.
 */
function pad(b64url) {
  return b64url + "=".repeat((4 - (b64url.length % 4)) % 4);
}

function jwk(pemPath) {
  return createPublicKey(readFileSync(pemPath)).export({ format: "jwk" });
}

/**
 * The AKP entry for the ML-DSA-44 key, normalised to exactly the members we
 * publish. The scitokens library parses AKP keys strictly: `alg` is required,
 * `priv` is rejected and `pub` must be exactly 1312 bytes for ML-DSA-44, so
 * check the same here rather than ship a JWKS that verifiers refuse.
 */
function mldsa44() {
  if (!existsSync(MLDSA44_PUBLIC_JWK)) return [];
  let key = JSON.parse(readFileSync(MLDSA44_PUBLIC_JWK, "utf8"));
  if (Array.isArray(key.keys)) {
    if (key.keys.length !== 1) throw new Error("mldsa44_public.jwk: expected exactly one key");
    key = key.keys[0];
  }
  if (key.kty !== "AKP" || key.alg !== "ML-DSA-44") {
    throw new Error("mldsa44_public.jwk: expected kty AKP and alg ML-DSA-44");
  }
  if ("priv" in key) throw new Error("mldsa44_public.jwk contains a private key (priv)");
  if (typeof key.pub !== "string" || !/^[A-Za-z0-9_-]+$/.test(key.pub)) {
    throw new Error("mldsa44_public.jwk: pub must be unpadded base64url");
  }
  const length = Buffer.from(key.pub, "base64url").length;
  if (length !== MLDSA44_PUB_BYTES) {
    throw new Error(`mldsa44_public.jwk: pub is ${length} bytes, expected ${MLDSA44_PUB_BYTES}`);
  }
  // Same kid as KEY_IDS in src/tokens.py, whatever the generator chose.
  return [{ kty: "AKP", alg: "ML-DSA-44", use: "sig", kid: "key-mldsa44", pub: key.pub }];
}

function jwks() {
  const rsa = jwk(RSA_PUBLIC_PEM);
  const ec = jwk(EC_PUBLIC_PEM);
  return {
    keys: [
      {
        alg: "RS256",
        n: pad(rsa.n),
        e: pad(rsa.e),
        kty: "RSA",
        use: "sig",
        kid: "key-rs256",
      },
      {
        alg: "ES256",
        x: pad(ec.x),
        y: pad(ec.y),
        kty: "EC",
        use: "sig",
        kid: "key-es256",
      },
      ...mldsa44(),
    ],
  };
}

// Mirrors the document src/entry.py used to build for this route.
const openidConfiguration = {
  issuer: ISSUER,
  jwks_uri: ISSUER + "/oauth2/certs",
  device_authorization_endpoint: ISSUER + "/oauth2/device_authorization",
  registration_endpoint: ISSUER + "/oauth2/oidc-cm",
  token_endpoint: ISSUER + "/oauth2/token",
  response_types_supported: ["code", "id_token"],
  response_modes_supported: ["query", "fragment", "form_post"],
  grant_types_supported: [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:device_code",
  ],
  subject_types_supported: ["public"],
  id_token_signing_alg_values_supported: ["RS256", "RS384", "RS512"],
  scopes_supported: ["read:/", "write:/"],
  claims_supported: ["aud", "exp", "iat", "iss", "sub"],
};

function write(relPath, doc) {
  const full = join(ROOT, "public", relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, JSON.stringify(doc, null, 2) + "\n");
  console.log("wrote public/" + relPath);
}

write("oauth2/certs", jwks());
write(".well-known/openid-configuration", openidConfiguration);
