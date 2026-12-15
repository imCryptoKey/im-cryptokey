# Reproducible build (B-1)

**Claim.** The published single-file keyer (`ckxk-keyer.html`) can be rebuilt from this source tree, byte for byte, by
anyone with the same toolchain. Not "we rebuilt it and it looked the same" — the exact same SHA-256.

**Status:** verified on every deployment. If the rebuild does not match the manifest, the deploy aborts.

**One hosting caveat, stated up front.** Cloudflare injects a web-analytics `<script>` (about 367 bytes) into HTML
responses when the request looks like a browser (`Accept: text/html`). So `ckxk-keyer.html` has the manifest hash **on
the wire** (`curl`), and a slightly larger body **inside a browser tab**. Fetch it with `curl -sSL` when you compare
hashes or verify the detached signature; a browser-based verifier will report a false mismatch, and that is a property
of the CDN, not of the build.

## How to check it

```bash
git clone https://github.com/imCryptoKey/im-cryptokey && cd im-cryptokey
npm ci                      # needs the same lockfile hash as below
node the implementation \
  --manifest https://cryptokey.im/ckx/keyer/MANIFEST.json
```

Expected output: `✅ bytes match` and exit code 0. Any mismatch exits 2 and tells you which of the two possible causes
it is:

| symptom | meaning | what to compare |
| --- | --- | --- |
| `sourceDigest` differs | the sources you built are not the sources the manifest describes | `src/ckx/keyer/*`, `src/ckx/keyer/locales/*`, `docs/ckx/test-vectors/ckxk-v1.json` |
| `sourceDigest` equal, `htmlSha256` differs | the bundle was produced by a different bundler/Node build | `esbuild` version, `package-lock.json` sha256, Node major |

## Environment lock (the part that makes "reproducible" a measurement)

Every build records the environment it ran in, and the deployed file
[`/ckx/key/reproducible-build.json`](https://cryptokey.im/ckx/key/reproducible-build.json) is written by the same
command, so you can see the machine-readable version of this table:

| item | value at the time of writing |
| --- | --- |
| Node | v22.23.1 |
| esbuild | 0.21.5 |
| platform | linux-x64 |
| `package-lock.json` sha256 | `dbbce9fa6006d9deb98b25e4016112a93583641c91a7d3c6f6724a213ee2ae5b` |
| `ckxk-keyer.html` bytes | 1125023 (wire; a browser tab gets +367 bytes of analytics, see the caveat above) |
| `htmlSha256` | `18855864695f6edf163c48398e07e913b335bffbdbd9d80dd59228d1b0126a46` |
| `sourceDigest` | `b1c50c07a97d6ce4966ca7dd77ae254f151cd7ba94ce3b1079a7c51665190af9` |

We do **not** claim cross-toolchain reproducibility. A different Node major or a different esbuild release can change
the minified bytes. That is why the lockfile hash is part of the claim, not a footnote.

## What was broken before, and why it mattered

Until v1.6.98 the build time was `new Date().toISOString()`, injected into the artifact at bundle time. Two builds of
the same commit therefore produced two different files, and `htmlSha256` could never be predicted — only recorded. The
consequence was a claim we could not have defended: "the file you downloaded is the file this source produces" was
true only in the sense of "trust our record", which is exactly the kind of statement this project exists to avoid.

The fix is the [SOURCE_DATE_EPOCH](https://reproducible-builds.org/docs/source-date-epoch/) convention: the build time
now comes from the git commit timestamp (or an explicit `SOURCE_DATE_EPOCH`), so identical sources plus identical
lockfile give identical bytes. If neither is available the build **fails** instead of silently using the wall clock.

## Boundaries

- This proves *build* reproducibility. It does not prove that the source tree is honest; that is what the verification
  suite and the published vectors are for.
- `npm ci` must respect the lockfile hash above. If your registry serves different bytes for the same versions, the
  bundle will differ — and the `sourceDigest` will still match, which is precisely how the table above lets you tell
  the two failure modes apart.
- The detached Ed25519 signature in `MANIFEST.json` is over the artifact bytes, produced at release time with a key
  held outside this repository. Reproducibility and signing answer different questions: *who* published it, and
  *whether the bytes can be derived from source*. Both are published; neither substitutes for the other.
