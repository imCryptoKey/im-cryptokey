# Release identity: what is actually deployed

Every claim we publish about a release has one machine-checkable anchor:

```
GET https://cryptokey.im/ckx/key/release.json
```

```json
{
  "schema": "ckxk-release/2",
  "seq": 7,
  "version": "<current>",
  "gitSha": "…",
  "dirty": false,
  "deployedAt": "2026-12-16T…Z",
  "baseUrl": "https://cryptokey.im/",
  "artifactFetchNote": "append ?v=<timestamp> …",
  "signed": true,
  "releasePubKey": "<32-byte Ed25519 public key, base64url>",
  "keyId": "sha256:<16 hex>",
  "signature": "release.json.sig",
  "artifacts": {
    "ckx/key/suite/ckxk-verification-suite.zip": { "bytes": 279812, "sha256": "…" },
    "ckx/key/sample/ckxk-coexist.zip":            { "bytes": 32219,  "sha256": "…" },
    "ckx/keyer/ckxk-keyer.html":                  { "bytes": 1125023, "sha256": "…" }
  }
}
```

Two conventions matter when you consume this:

- **keys are paths relative to the site root**, so the URL is `baseUrl + key`. There is no implicit base: `/ckx/key/`
  and `/ckx/keyer/` are different prefixes, and a reader that guesses "relative to the folder I found this list in"
  will get a 404 for the keyer. Earlier releases of this file shipped exactly that bug (`ckx/keyer/…` as a key while
  the rest were relative to `/ckx/key/`), and it survived a gate that only compared metadata. The gate now downloads
  **every** registered artifact.
- **the list is a directory enumeration, not a curated sample.** It is produced by walking the entire published tree
  (the site root, not just the verification folder), so a file that is downloadable is a file that is listed — including
  the SDK zip, the CLI, the MCP server and the page bundles. If the count surprises you, that is the point: a curated
  list is a claim about what we remembered, an enumeration is a claim about what is there. What is deliberately *not*
  listed: Cloudflare configuration files (`_headers`, `_redirects` — not served as files), and license material, which
  is never published at all (a build that finds one in the output fails).
- **HTML keys redirect.** Pages serves `/x/y.html` as `308` to `/x/y` with an empty body. `artifactRedirects` in the
  document lists every such key; follow redirects (`curl -sSL`, or `fetch` with the default `follow`) or you will read
  the redirect as "empty file".

Because Cloudflare's edge caches aggressively, a request made in the hour after a deployment can return the *previous*
bytes (`cf-cache-status: HIT`). Append `?v=<timestamp>` or send `cache-control: no-store` when you compare hashes.
`artifactFetchNote` in the document says this too, so a downstream script does not have to read a doc to learn it.

## Three fields that make the list hard to lie about

`schema: ckxk-release/1` was a claim about *what* is deployed. Version 2 adds *when* and *who assembled it*:

- **`seq`** — a monotonic release number. It is derived from the manifest that is already published (reuse when the
  `gitSha` is unchanged; `online + 1` otherwise; **fail closed** if the live manifest cannot be read). A rollback of the
  site therefore moves `seq` *down*, which is a detectable event instead of an invisible one.
- **`signed`** — whether the manifest bytes were signed with the project's offline Ed25519 key. A build from a dirty
  working tree is published with `signed: false` and the deploy gate refuses to ship it: a trusted seal must never sit on
  bytes that cannot be rebuilt from the commit.
- **`release.json.sig`** — a detached signature (`ckxk-release-sig/1`) over the exact bytes of `release.json`, carrying
  `seq`, `releaseSha256` and `keyId`. The public key is also published at `/ckx/key/release.pub`, but the verifier pins it
  **in source**: a co-downloaded key only proves the document is self-consistent, not that we wrote it.

## Verify it yourself, without cloning anything

```bash
curl -sL https://cryptokey.im/ckx/key/tools/verify-release.mjs -o verify-release.mjs
node verify-release.mjs            # fetches release.json + .sig, verifies Ed25519 against the pinned key
```

Exit 0 means the manifest at that URL is the one we signed. Edit a byte and it exits 2. There is one optional extra:
pass `--pin pinned.json` (a manifest you saved earlier) and a lower `seq` — or the same `seq` with a different `gitSha` —
is rejected as a rollback / sequence reuse. Without a pin there is nothing to compare against, and the tool says so
instead of implying a check it did not perform.

## Why this exists

A release is not "we said we shipped". It is *"the bytes at this URL are these bytes"*.

On 2026-12-15 an integrator measured the site at 08:30 UTC and found the previous release's artifacts — the suite zip
still carried a broken runner, five newly announced files returned 404. The deployment completed at 08:33:55 UTC.
Neither side was wrong; **the state of the site at a given minute was simply not knowable from the outside.** The
cost of that ambiguity is paid on both sides, every round, and no amount of care in the letter fixes it. A file that
lists the deployed artifacts fixes it in one `curl`.

## How to check a release claim

```bash
# 1. what is deployed right now
curl -s 'https://cryptokey.im/ckx/key/release.json?cb=now' | head -40

# 2. do the bytes match the list? (edge cache: always add a cache-buster)
curl -sL "https://cryptokey.im/ckx/key/suite/ckxk-verification-suite.zip?v=$(date +%s)" -o suite.zip
sha256sum suite.zip    # compare with artifacts["ckx/key/suite/ckxk-verification-suite.zip"].sha256

# 3. does our own record agree with the site? (needs a checkout)
node the implementation --base https://cryptokey.im
```

The third command is the last step of our deployment, not a courtesy: it fetches the live `release.json`, compares every
registered `sha256` against the local build, then downloads **every registered artifact** and hashes the response body.
If anything differs, **the deployment is a failure** and no release note may be sent — which is exactly the rule that
was missing.

## What this does not prove

- `gitSha` pins the commit, not the working tree. When `dirty: true` the artifact hashes are authoritative and the commit
  is only a pointer; we publish the flag rather than hide it.
- A matching hash proves the bytes are the ones we listed. It does not prove the source is honest — see
  [REPRODUCIBLE-BUILD.md](REPRODUCIBLE-BUILD.md) for that, and the verification bundle for behaviour.
- **`curl -sSL`, not a browser, for the HTML artifact.** Cloudflare injects a web-analytics `<script>` (~367 bytes)
  into HTML responses when the request looks like a browser (`Accept: text/html`). `ckx/keyer/ckxk-keyer.html` therefore
  has one hash on the wire and another inside a browser tab, and the detached signature in `MANIFEST.json` is over the
  former. This is an honest, documented property of hosting on a CDN — but it means "byte for byte" only holds for the
  non-browser fetch, and a browser-based verifier would report a false mismatch.
- **Two artifacts are rewritten at the edge and never match their hash**: `robots.txt` (Cloudflare prepends managed
  Content Signals and AI-crawler rules) and `security/index.html` (email obfuscation rewrites `mailto:` links). They are
  listed with `edgeTransformed` reasons; our own gate checks they are served and still carry a marker from the local
  file, not that the bytes are equal. If you need byte equality there, disable the feature in the Cloudflare dashboard.
- `release.json` is served from the same origin as everything else. An attacker who can rewrite the site can rewrite the
  list too. That is exactly what the detached signature addresses: the verifier trusts a public key **compiled into the
  script you downloaded earlier**, so replacing `release.json` also requires the offline signing key. Keeping an earlier
  copy of `release.json` (the `--pin` above) additionally turns "rewritten to an older manifest" into a hard failure.
- **`seq` is a high-water mark, not a clock.** It proves ordering among manifests we signed; it says nothing about real
  time, and a `seq` that jumps by more than one is legitimate (interrupted deployments still publish).

## Why we do not host release archives on GitHub

An earlier plan was to attach each release bundle to a GitHub Release. We do not do that, and the reason is not laziness:

1. **Two sources of truth.** A `.zip` on GitHub and `release.json` on the site would drift the first time one of them is
   updated without the other. The site already enumerates *every* downloadable file with a sha256; a second inventory
   that is "mostly the same" is worse than no inventory.
2. **Uploads are an automation-shaped risk.** Publishing assets means a scripted series of REST writes with a token that
   has repository write scope. Our own rule (and a ban we already earned elsewhere) is: keep publishing to ordinary
   `git push` of reviewable source, and serve binaries from the domain we control.
3. **Nothing is lost.** The bytes are already at `https://cryptokey.im/ckx/key/…` and listed with hashes in a signed
   manifest. A GitHub Release would add a second URL, not a second guarantee.

So the GitHub side carries a **pointer only**: this document, `docs/CHANGELOG.md`, and the `release.json` URL. The
artifacts stay where they are enumerated.
