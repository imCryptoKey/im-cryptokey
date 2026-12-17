# Exit plan

Most integration reviews ask "can we migrate **to** you". This page answers the other half, because it is the half that
decides whether an identity root is allowed in: **can you leave**. It is written so that each claim is a file you can
read or a command you can run, and the executable part is
[`examples/ckxk-offline-restore/`](../examples/ckxk-offline-restore/README.md) (23 assertions, offline, no dependencies).

## 1. What you can take out, and with what

| Asset | Format | Reader that does not involve us | Command |
| --- | --- | --- | --- |
| Vault backup (credentials, TOTP secrets, groups) | `SAFE` v2/v3 container, spec in the reader header | `node examples/ckxk-offline-restore/restore.mjs` — `node:crypto` only | `node restore.mjs backup.safe --json` |
| Credential private keys | 32-byte Ed25519 seeds, base64url, inside the decrypted vault | any Ed25519 library | included in `--json` output |
| Login protocol | `M` byte layout, `PROTO_VER 0x04`, frozen vectors | published vectors + the reference verifier in the verification suite | `node the implementation` (304 assertions) |
| Transaction binding | `challenge = SHA-256(sid ‖ SHA-256(canonical(tx)))` | generated spec: <https://cryptokey.im/ckx/key/canonical-tx.json> | `node the implementation` |
| Presence proof | Ed25519 / ES256 assertions over `clientDataJSON` | the verifier itself, published as source | `node the implementation` |
| Keyer page | static HTML/CSS/JS bundle | save the page and host it yourself; it needs no build step at runtime | `<repo>/src/ckx/keyer/` |

Everything above works with the network unplugged, except the parts that are inherently online (challenge minting,
revocation, rate limits — those are the relying party's server, which may be yours).

## 2. What genuinely stops working if we stop

Being precise matters more than sounding reassuring:

1. **`cryptokey.im` hosting.** `https://cryptokey.im/ckx/key/` stops resolving. Copy the keyer bundle and the
   verification suite before you need them; both are static files.
2. **Our RP envelope signing** for `cryptokey.im`-issued challenges. Only affects logins *into our site*. Your RP signs
   with your own key (`CKX_RP_SEED`), so your flows are unaffected.
3. **New releases.** The protocol is frozen by vectors, so a third party can maintain it, but you would be doing the
   maintenance.

Nothing else. There is no server-side vault, no heartbeat, no licence check in the login path, no telemetry.

## 3. The formats, in one page each

| Document | Why it is enough |
| --- | --- |
| `SAFE` container (header comment of `the implementation`, mirrored in the offline reader) | 37-byte header for v2, 74-byte for v3, PBKDF2-SHA256 / HKDF-SHA256, AES-256-GCM, SHA-384 manifest |
| `docs/ckx/CKX-K-二维码载荷与信封.md` | payload fields, `envSig` mandatory, error codes |
| `https://cryptokey.im/ckx/key/canonical-tx.json` | generated transaction specification + 10 byte-level vectors |
| `https://cryptokey.im/ckx/key/suite/SELF-CHECK.json` | every file in the verification bundle with `bytes` + `sha256` |

## 4. Exit drill (do this once, before you need it)

1. Export a backup from a passphrase-tier vault.
2. On an offline machine: `node restore.mjs backup.safe --verify` → `manifest verified`.
3. `--json` and confirm the seeds you expect are present.
4. Import the same file into a second device; both devices must show the same fingerprint for the same credential.
5. Do step 2 again **after** a year, with the current reader — if the reader ever stops opening old containers, that is a
   defect and we treat it as one (the changelog records every compatibility fix).

A backup that has never been restored is a hypothesis. That is why the product ships a restore drill
(`the implementation`) instead of a "backup complete" toast.

## 5. What we ask in return for this

Nothing contractual. Two technical requests, because they are what make the guarantees real:

1. If you need portability, choose the **passphrase** or **both** tier. The `platform` tier is deliberately not
   exportable, and "not exportable" and "recoverable anywhere" cannot both be true.
2. Keep the encrypted backup **in the same trust root as the login**. If the login key is anchored to a device and the
   backup is held by another vendor's account, then that other account becomes the single factor that protects
   everything — the composite is back to one factor, just a different one.

## 6. Honest limits of this page

- An offline reader proves the **format** is open; it does not prove you can rebuild the *service* (rate limits,
  revocation, replay protection are server behaviour, published as code and tests, not as a deliverable you can host
  from a zip).
- Attestation (the reserved `aal 2`) is not implemented, so no exit path exists for something that does not exist yet.
- The reader covers `SAFE` v2 and refuses v3 by name. v3 portability requires an export step inside the app, and that
  step needs the device present.
