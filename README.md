# Quantum-Safe Banking

**Team Second Signature:** Mughal Arshad, Karishma Teckani, Praneeth Goud Gadagoni

A hackathon proof of concept. Every payment is signed twice: once with a conventional algorithm (ECDSA P-384) and once with a post-quantum one (ML-DSA-65, FIPS 204). It then travels to the bank through a hybrid encrypted channel (X25519 + ML-KEM-768, FIPS 203).

A simulated attacker holds the conventional private key, which is the key a future quantum computer could recover. The demo shows that key beating a conventional check. It also beats a "lenient" hybrid check, which only verifies the signatures it finds. Our strict gateway stops it.

> A hybrid signature protects a payment only if the bank **insists on both** signatures.

Post-quantum cryptography runs on ordinary computers. It is designed to resist known quantum attacks; it is not quantum computing. The attack in the demo is simulated: we give the attacker the key instead of breaking anything.

## Run it

Tested on Windows 11 with Python 3.13. You need [uv](https://docs.astral.sh/uv/) to install Python 3.13, plus internet access for the one-time setup. The demo itself runs offline.

From the repository root, in PowerShell:

```powershell
# one-time setup
uv python install 3.13
& (uv python find 3.13) -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt

# run the tests (about 30 seconds)
.venv\Scripts\python -m pytest -q

# start the demo, then open http://localhost:8000
.venv\Scripts\python -m uvicorn app.main:app --port 8000
```

- On first start, the server creates the demo keys and the database in `data/`. Later starts reuse them. You can also create them yourself with `.venv\Scripts\python -m app.seed`.
- Run **one** server process only, with no `--workers` option, because the last genuine payment is kept in memory for the attacks.
- To start again from nothing, stop the server and delete the `data/` folder.
- If you already have Python 3.13, `py -3.13 -m venv .venv` works in place of the two `uv` lines.

## The demo in five steps

Click **Reset demo** before you start. The page is one screen: you click on the left, and the results appear on the right. Three banks sit side by side, each checking the same message:

- **Conventional signature only** checks only the ECDSA signature.
- **Hybrid, lenient check** verifies whichever signatures are present.
- **Hybrid, strict check (ours)** requires every signature in the bank's policy.

A column turns green when that bank did the right thing, and red when it got it wrong. An attack that a bank accepted is marked **Fooled**.

| # | Do this | What you will see |
|---|---|---|
| 1 | Click **Sign twice and send** (₹50,000 to ACC-222) | All three banks accept. The step list shows our gateway's checks in order. |
| 2 | Click **Forge** | The attacker writes a ₹50 lakh payment to their own account and signs it with the stolen key. The conventional bank is **Fooled**; both hybrid checks reject it (`BAD_SIGNATURE:ml-dsa-65`). |
| 3 | Click **Strip a signature** | The same forgery, but the attacker removes the post-quantum signature they cannot make. The lenient check is **Fooled** too. Ours rejects it (`MISSING_SIGNATURE:ml-dsa-65`). **This is the key moment.** |
| 4 | Click **Replay** | The genuine payment is sent again, byte for byte. The two comparison columns only check signatures, so they accept it again. Ours rejects it (`REPLAY`). |
| 5 | Under **Bank policy**, click **ML-DSA-87**, then **Sign twice and send** | The policy changes without any code change or restart. The new payment is signed and verified with ML-DSA-87. |

Also worth showing:

- **Alter** changes the amount on the genuine payment. Every bank rejects it.
- After step 5, **Replay** shows that a message signed under the old policy is now rejected (`MISSING_SIGNATURE:ml-dsa-87`).
- After each click the page replays the gateway's steps one at a time (about a quarter of a second each), then shows the verdicts, so the audience can follow along. The real work takes a few milliseconds; the page says the replay is slowed for viewing and that the real timings are in **Size & time**. Browsers set to reduce motion skip the replay.
- The tabs under the step list hold the detail:
  - **Live cryptography** (open by default) proves the cryptography is real, not a mock-up. It shows the exact text that was signed and its SHA-256. It shows each signature's real bytes in hex, with a fresh check against the bank's registered public key and that key's SHA-256 fingerprint. It shows the parts of the encrypted envelope, with a check that the amount, accounts and nonce cannot be read in it. It names the library and OpenSSL version that did the work. The bytes change on every click; on **Forge**, for example, the stolen-key ECDSA signature *verifies* and the copied ML-DSA signature *does not verify*.
  - **Size & time** shows each signature's size and how long each step took, measured live on every payment, so the numbers vary from run to run. An ML-DSA-65 signature is 3,309 bytes, about 32 times the size of a P-384 signature; ML-DSA-87 is 4,627 bytes.
  - **Bank records** shows the ledger, which holds only accepted payments, and every rejection with its reason in plain words.
- To do step 5 by hand instead, edit `config/policy.json` to `{ "required": ["ecdsa-p384", "ml-dsa-87"] }` and send a payment. **Reset demo** puts the default policy back.

## How it works

```
Customer app                      Hybrid channel             Bank gateway (strict check)
1 Create transaction (+ nonce)    X25519 + ML-KEM-768   ->   4 Decrypt (AES-256-GCM)
2 Sign twice (P-384, ML-DSA)      HKDF-SHA-256               5 Check policy: every required signature present?
3 Encrypt (AES-256-GCM)      ->   agree the key              6 Verify ECDSA P-384   (registered public key)
                                                             7 Verify ML-DSA        (registered public key)
Attacker simulator: has the stolen P-384 key,                8 Nonce unused?  ->  Accept: write to the ledger
lacks the ML-DSA key; alter, forge, strip, replay   ->           any failure  ->  Reject: log the reason
```

Three rules make it secure:

1. **The bank sets the policy, not the message.** `config/policy.json` decides which signatures are required, so an attacker cannot just drop the strong one.
2. **Public keys are registered in advance.** The gateway uses only keys from its own `public_keys` table and ignores any key sent with a payment.
3. **Encryption and signing do different jobs.** The channel keeps the payment private; only the signatures prove who sent it.

The gateway also fails closed: any error, missing key or invalid policy file means reject. It records a payment's one-time number (nonce) only after every signature verifies. The nonce and the ledger row go into the database in one transaction, so 20 simultaneous copies of one payment give exactly one acceptance; a test checks this.

| Algorithm | Role | Public key | Signature |
|---|---|---|---|
| ECDSA P-384 | conventional signature | 97 bytes | 101–104 bytes |
| ML-DSA-65 | post-quantum signature (default) | 1,952 bytes | 3,309 bytes |
| ML-DSA-87 | post-quantum signature (after the swap) | 2,592 bytes | 4,627 bytes |
| X25519 + ML-KEM-768 | hybrid key agreement for the channel | 32 + 1,184 bytes | — |

All cryptography comes from the [`cryptography`](https://cryptography.io/) library. Nothing is written or simulated by hand.

## Project layout

```
config/policy.json    the bank's policy: which two signatures are required
app/
  main.py             FastAPI routes only (no cryptography)
  algorithms.py       signature registry and policy loader
  messages.py         transaction model and the exact bytes that are signed
  channel.py          hybrid encrypted channel: seal() and open_envelope()
  customer.py         create, sign and encrypt a payment
  attacker.py         alter, forge, strip, replay
  gateway.py          the strict check (ours) and the two comparison checks
  evidence.py         the real bytes shown in "Live cryptography" (display only, never decides or writes)
  store.py            SQLite: public keys, used nonces, ledger, rejections
  seed.py             creates the demo keys and registers the public keys
  static/             the page: index.html, app.js, style.css (no framework, no CDN)
tests/                pytest suite
data/                 created at run time: bank.db and private keys (git-ignored)
```

In the demo, the customer app, attacker and gateway are modules in one Python service, and both sides read the same policy file. In production they would be separate systems, with keys in secure hardware.

## API

| Route | Purpose |
|---|---|
| `GET /` | The demo page |
| `POST /api/pay` | Body `{"to": "ACC-222", "amount": "50000.00"}`. Create, sign, encrypt and submit a genuine payment. |
| `POST /api/attack/{kind}` | `alter`, `forge`, `strip` or `replay`, built from the last genuine payment. Returns 409 before the first payment. |
| `GET /api/policy`, `PUT /api/policy` | Read or swap the algorithms. An invalid policy gets a 400 and is not written. |
| `GET /api/ledger`, `GET /api/rejections` | The bank's records |
| `POST /api/reset` | Clear the ledger, nonces, rejections and remembered payment; restore the default policy; keep the keys |

`pay` and `attack` return the case, the transaction, the three verdicts, the gateway's steps, the measured `sizes` and `timings_ms`, and the `evidence` shown in the Live cryptography tab.

## Tests

`.venv\Scripts\python -m pytest -q` runs about 240 tests in temporary folders, never touching `data/` or `config/policy.json`. They cover:

- every case in the table above, for all three checks, in the demo's order;
- a message that lists only the conventional algorithm, and an attacker's own ML-DSA key with its public key attached;
- one flipped byte in each part of the envelope, and 20 simultaneous copies of one payment;
- the policy swap, and an invalid or missing policy file;
- the security rules, for example that the gateway never imports customer private keys and the comparison checks never write;
- every API route and the page, which loads nothing from outside the server.

## Limits

Synthetic data only. There is no login, no balances, no real money or payment network, no certificates and no hardware security module. There is no timestamp check for freshness; the nonce table is enough here, but production would need both. Nothing here claims FIPS validation: we use algorithms standardised in FIPS 203 and FIPS 204. Timings come from software on one computer and do not predict speed in a real bank; in our test, the main cost was signature size.
