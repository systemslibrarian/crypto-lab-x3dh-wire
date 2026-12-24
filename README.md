# crypto-lab-x3dh-wire

[![GitHub Pages](https://img.shields.io/badge/demo-live-brightgreen)](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
[![CI](https://github.com/systemslibrarian/crypto-lab-x3dh-wire/actions/workflows/deploy.yml/badge.svg)](https://github.com/systemslibrarian/crypto-lab-x3dh-wire/actions/workflows/deploy.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

## What It Is

This browser lab teaches the Extended Triple Diffie-Hellman (X3DH) handshake. It computes real X25519 Diffie-Hellman operations, HKDF-SHA-256, and XEdDSA signatures on signed prekeys. The signature binds a prekey to the **identity key in the offered bundle**. Alice must independently verify that the key belongs to Bob. The exhibit signs the 32 raw bytes of the X25519 public prekey. Signal X3DH §3.2 signs the application's `Encode(SPK_B)`, and §2.1 recommends adding a one-byte curve identifier before the raw public-key bytes. Signer and verifier must agree on the encoding. The five-panel walkthrough demonstrates asynchronous setup while Bob is offline. In X3DH, Alice uses her existing long-term identity key and generates a fresh ephemeral key after checking the offered bundle. The browser generates both example keys up front and holds them fixed when the learner changes a scenario. “Regenerate all keys” starts a new fixture. A new whole-bundle substitution experiment shows a valid signed-prekey signature beside a mismatch against an independently trusted Bob identity fingerprint. The deliberately unpinned continuation lets the attacker derive Alice's key and decrypt her first message while Bob cannot. This distinguishes cryptographic bundle consistency from authentication of its owner. In the **Challenge** at the end of the page, students write the whole-bundle attack themselves in Python and measure how often it works.

### Reading the key schedule and the first message

With X25519, each Diffie–Hellman output occupies 32 bytes. Without a one-time prekey, DH1 through DH3 contribute 96 bytes. With the one-time prekey, DH4 brings that total to 128 bytes. The implementation prepends 32 bytes of `ff` before HKDF, giving 128 or 160 input bytes respectively. Both cases yield a 32-byte shared secret. HKDF-SHA-256 uses a 32-byte zero salt. The application selects the ASCII info string, which is `WhisperText` in this lab. See [X3DH §2.1](https://signal.org/docs/specifications/x3dh/#x3dh-parameters) and [§2.2](https://signal.org/docs/specifications/x3dh/#cryptographic-notation).

The classroom initial-message header carries the signed prekey ID from the offer and the one-time prekey ID when that key was used. In X3DH, Bob uses these identifiers to select the corresponding private keys. When the server hands out a public one-time prekey, it removes that entry. Bob deletes the corresponding private key after he successfully decrypts the initial message. See [Signal X3DH §§3.3–3.4](https://signal.org/docs/specifications/x3dh/#sending-the-initial-message). The browser has one fixed set of example keys per fixture. For the initial encrypted message, X3DH includes the encoded identities of Alice and Bob as associated data. This lab’s AES-GCM helper supplies the IV and message without that associated data. The displayed round trip therefore demonstrates the lab’s message format. A one-time prekey also matters beyond the size of the key schedule. In the protocol, Bob deletes its private key after successfully processing the initial message. The browser shows one initial message and does not maintain a prekey inventory, delete a used key, or test replay handling. Without a one-time prekey, an initial message can be replayed under the same identities even with associated data. A successful replay can lead Bob to derive the same SK. The follow-on protocol must randomize Bob’s encryption key before he sends encrypted data. If the session used a one-time prekey and Bob deleted its private key after successful decryption, later compromise of both Bob’s identity key and the signed prekey used for that session does not expose the initial shared secret. Without a one-time prekey, compromise of both keys does expose that secret while the old signed-prekey private key still exists. [Signal X3DH §§2.2, 3.3–3.4, 4.2–4.3 and 4.6](https://signal.org/docs/specifications/x3dh/).

## When to Use It

- Use it for asynchronous secure messaging bootstrapping: X3DH is designed so the initiator can derive a shared secret from published prekeys even when the recipient is offline.
- Use it to study authenticated initial key agreement: signed prekeys bind the setup to an identity key, while an authenticated comparison or trusted pin establishes whose key it is. The lab compares the complete raw X25519 identity keys for its pin verdict and displays their SHA-256 fingerprints for inspection.
- Use it when your system will transition into a ratchet protocol. In Signal's classical Double Ratchet initialization, Bob starts with the X3DH shared secret as his root key, while Alice combines it with a fresh Diffie–Hellman result to derive her initial root and sending chain keys. See [Double Ratchet §3.3](https://signal.org/docs/specifications/doubleratchet/#initialization).
- Use it to establish a starting secret only, not as a standalone long-term session protocol: ongoing message security needs a post-handshake ratchet and replay-handling design.
- Do NOT use it to secure real communications: it is an educational demo — use a vetted library such as [libsignal](https://github.com/signalfoundation/libsignal).

## Live Demo

**[systemslibrarian.github.io/crypto-lab-x3dh-wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)**

The lab opens with a "who holds what" view, then steps through bundle publication, Alice's initiation, three DH operations plus an optional fourth when a one-time prekey is present, key derivation, and the first encrypted message. Opening the final panel makes the optional experiments available. If you jump ahead, you can return to the earlier panels to see the derivation. Panel 3 distinguishes the public keys Alice takes from the offered bundle from the public keys Bob receives in the initial message. DH1 and DH2 together contribute to mutual authentication, which still requires trusted identity keys. Panel 1 displays complete SHA-256 fingerprints of Bob's independently trusted identity key and the identity key in the offered bundle, plus a separate signed-prekey signature verdict. The six controls regenerate keys, tamper a signature, replace one prekey, replace the whole bundle, omit a one-time prekey, or corrupt Alice's ephemeral public key. The whole-bundle case has a valid signature but a failed pin: the safe, pinned path would abort, while the explicitly unpinned teaching continuation shows actual key derivation and AES-GCM decryption by the attacker. A full fingerprint is used only as a comparison aid. This lab does not implement Signal's safety-number encoding, a short authentication string, or actual human identity verification; the trusted reference is supplied by the teaching fixture.

## Challenge: Replace the Bundle in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/#challenge) lets
students write and run Python in the page. It has one exercise at intermediate level: the attack
that the experiment "Replace whole bundle" shows. The program plays the server that keeps Bob's
prekey bundle, and Alice asks for the bundle while Bob is offline.

- **What the program receives:** Bob's bundle (`IK_B`, `SPK_B`, `OPK_B` and the signature), and
  methods that make a key pair, sign with a given private key, compute a DH value, derive `SK` and
  decrypt.
- **What it must return:** the first message that Alice writes, as bytes.

Every game makes new keys for Alice and Bob and a new message. The program can give Alice one bundle
per game. A game is won only when all of these are true:

1. Alice accepts the bundle. She checks the signature with the `IK_B` in the same bundle, but she
   does not compare `IK_B` with a copy she trusts.
2. The program returns exactly the message she wrote.
3. An Alice who compares `IK_B` with a copy she trusts refuses the same bundle.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. The
worked solution wins every game. The starter wins none. The solution also wins none when it keeps
Bob's own `IK_B` in the bundle, because then Alice refuses the signature. The message holds 64 random
bits, so a program that only guesses wins with a chance of at most 1 in 2^64 per game. An exception,
a wrong return type or a timeout stops the run as an error and is never counted as a win. The result
is about this lab's X3DH model, not about a real messenger.

Alice's keys, the signature check, the DH values, HKDF and AES-GCM come from `src/x3dh.ts` and
`src/xeddsa.ts`, the same code that the exhibits use. The rules of the game are in
`src/challenge/replace-bundle.ts`. Python runs in the browser with Pyodide, which is served from this
site and is loaded only after the first run. This Python has no X25519 and no AES, so the game offers
them as free methods. Those methods use only the values that the program passes in.

**Python kit.** The panel links to `x3dh-wire-python-kit.zip`, which plays the same game on your own
computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted Python
files. The kit executes them with your local account’s permissions. Its source is in [`python/`](python/), with
its own [README](python/README.md).

## What Can Go Wrong

- A failed signed-prekey signature aborts before DH, key derivation or initial-message encryption, as required by [X3DH §3.3](https://signal.org/docs/specifications/x3dh/#sending-the-initial-message). The signature tamper and signed-prekey-only substitution controls demonstrate that abort and disable the downstream panels. The whole-bundle exercise separately illustrates why a valid signature still requires a trusted identity reference.
- Without one-time prekeys, the handshake loses some of its forward-secrecy strength against an attacker who later compromises the recipient's keys.
- X3DH establishes the initial secret. Consuming a one-time prekey limits replay of the initial message. [X3DH §§4.2–4.3](https://signal.org/docs/specifications/x3dh/#protocol-replay) explain when the initial message can be replayed and what the follow-on protocol must do before Bob sends encrypted data.
- Rotate signed prekeys and delete old private keys after the delay window for incoming messages. When a session lacked a one-time prekey, keeping its old signed private key extends the period in which compromise of both that key and Bob’s identity key would expose its initial secret.
- Compromise of an identity key undermines authentication of future handshakes, so identity-key protection is critical.
- A valid signed-prekey signature proves only that the holder of the published identity key chose that prekey — it cannot prove the identity key is Bob's. An attacker who substitutes the whole bundle produces one that verifies. The classroom pin compares the complete raw offered identity key with Bob’s independently trusted key. The displayed SHA-256 fingerprints summarize those keys. The deliberately unpinned branch illustrates what the identity check protects. [X3DH §4.1](https://signal.org/docs/specifications/x3dh/#authentication) describes authentication of identity keys; [§4.8](https://signal.org/docs/specifications/x3dh/#identity-binding) explains that identity misbinding can remain even after fingerprint comparison.
- The demo runs both sides in one browser tab with no networking or persistence, and omits X3DH's associated-data field (AD = Encode(IK_A) || Encode(IK_B)) from the AEAD call, so AES-GCM does not separately authenticate the two encoded identity keys as associated data. The identity keys still contribute to the shared-secret derivation through DH1 and DH2. It illustrates the protocol shape rather than a deployable transport.

## Real-World Usage

X3DH is the classical asynchronous-handshake foundation taught here. Signal announced [PQXDH on September 19, 2023](https://signal.org/blog/pqxdh/) for post-quantum setup protection and [SPQR / Triple Ratchet on October 2, 2025](https://signal.org/blog/spqr/) for continuing post-quantum ratcheting. Announcement dates are not universal migration dates for all sessions or other adopters.

Related lessons: [PQXDH Wire](https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/) and [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/). Ratchet Wire’s ML-KEM setup plus classical Double Ratchet is not an SPQR implementation.

## Research update — 15 November 2026

[Truong, Terzo and Paterson (USENIX Security 2026)](https://www.usenix.org/conference/usenixsecurity26/presentation/truong)
report an integrity issue in historical Signal clients. In the one-to-one case
they studied, affected recipients saw a safety-number-change alert. Comparing
the displayed safety numbers still gave matching values in that case. Signal
patched the reported issue. The result concerns the application's binding of a
session to an identity. The classroom X3DH lesson compares the complete offered
identity key with the trusted fixture key and displays fingerprints as summaries.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-x3dh-wire
cd crypto-lab-x3dh-wire
npm install
npm run dev
```

## Tests and Verification

```bash
npm run typecheck                 # strict TypeScript, no emit
npm test                          # unit tests and the Python kit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **64 unit tests**, 12 of them for the Challenge.
- **22 tests for the Python kit**, which has its own separate Python version of the game.
- **42 browser tests**, 16 of them for the Challenge. They run real Python in the page, and they check
  the panel after a finished run and after an error for accessibility problems.
- **46 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one changes the
  production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/replace-bundle.json` holds keys, signatures, DH values, `SK` and ciphertexts that the
page and the kit must both reproduce. They were made with the Python `cryptography` package, not with
this lab's code, and the file includes published values from RFC 7748, RFC 8032, RFC 5869 and NIST.

The cryptography is checked against known-answer test vectors and protocol invariants, not just exercised:

- **HKDF-SHA-256** is verified byte-for-byte against the [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869#appendix-A) Appendix A test vectors, so key derivation is interoperable with any conforming implementation.
- **X3DH agreement symmetry**: Alice's and Bob's four Diffie-Hellman results and the final derived shared secret are asserted equal, and independent sessions are asserted to differ.
- **XEdDSA** is implemented against the [Signal XEdDSA specification](https://signal.org/docs/specifications/xeddsa/): the `hash_1` prefix, the `convert_mont` birational map, the forced sign bit, and the `Rcheck = sB - hA` verification are each asserted. Signatures produced here also verify under an independent Ed25519 verifier given `A = convert_mont(u)`, which is what XEdDSA verification is defined to be.
- **Signed-prekey authentication**: valid bundles verify; tampered prekeys and tampered signatures are rejected; and a prekey signed by any *other* identity key is rejected — the signature is checked against the bundle's own IK_B, so there is no separate signing key an attacker could swap in alongside it.
- **Identity pin versus self-consistent bundle**: the same Bob, Alice, and attacker key pairs are tested in honest and whole-bundle-swap runs. The attacker signature remains valid, the offered fingerprint differs from the trusted Bob fingerprint, Alice and the attacker derive matching secrets, Bob derives a different one, and only the attacker decrypts on the deliberately unpinned branch. A browser test checks the visible outcomes and recovery to the honest run.
- **AES-GCM initial message**: round-trips under the derived key, and fails authentication under a wrong key or a tampered ciphertext.

Every push and pull request runs typecheck plus the full suite via GitHub Actions (`.github/workflows/deploy.yml`), and a deploy only ships after those pass.

## Security Note

This is an **educational demonstration**, not a production cryptography library. It runs both sides of the handshake in a single browser tab to make every intermediate value visible, and performs no networking or persistence. It implements XEdDSA for legibility against the specification rather than for constant-time execution, and it omits X3DH's associated-data (AD) field, which real deployments pass to the AEAD to bind the initial ciphertext to both identity keys. Do not use it to secure real communications — use a vetted library such as [libsignal](https://github.com/signalfoundation/libsignal).

## License

Released under the [MIT License](./LICENSE).

## Publishing requests

`npm run deploy` requests the existing `deploy.yml` workflow at `main`.
The workflow retains its full type, unit, build and browser gates. A successful
request is not evidence of publication; inspect the run and actual public site.
Failed requests retain their nonzero exit status.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **X3DH specification.** Moxie Marlinspike, Trevor Perrin (ed.). The X3DH Key Agreement Protocol. Revision 1, 2016-11-04. [Official specification](https://signal.org/docs/specifications/x3dh/). The asynchronous key-agreement protocol reference.
- **Formal security analysis of Signal's handshake.** Katriel Cohn-Gordon, Cas Cremers, Benjamin Dowling, Luke Garratt, Douglas Stebila. A Formal Security Analysis of the Signal Messaging Protocol. IEEE European Symposium on Security and Privacy (EuroS&P), 2017, pp. 451-466. [doi:10.1109/eurosp.2017.27](https://doi.org/10.1109/eurosp.2017.27). The first security analysis of Signal's key agreement and Double Ratchet as a multi-stage key exchange, with a proof that the protocol's core is secure in the authors' model: the handshake of Panels 1 to 4 and the handoff of Panel 5.
- **Malicious-server attack and the authentication ceremony.** Amir Herzberg, Hemi Leibowitz, Kent Seamons, Elham Vaziripour, Justin Wu, Daniel Zappala. Secure Messaging Authentication Ceremonies Are Broken. IEEE Security & Privacy 19(2), 2021, pp. 29-37. [doi:10.1109/msec.2020.3039727](https://doi.org/10.1109/msec.2020.3039727). Explains that users of secure messaging apps are open to a hacked or malicious server unless they complete an authentication ceremony by hand, and describes why that ceremony is hard to use: the server that swaps Bob's whole bundle in the experiment and the Challenge, and the trusted-key comparison of Panel 1 that stops it.
- **Message injection attacks on Signal.** Kien Tuong Truong, Noemi Terzo, Kenneth G. Paterson. Message Injection Attacks Against Signal. 35th USENIX Security Symposium (USENIX Security 26), 2026, pp. 4247-4266. [USENIX Security 2026 paper](https://www.usenix.org/conference/usenixsecurity26/presentation/truong). Two attacks in which a malicious server injects messages into Signal conversations; after the first, users see a safety-number-change alert, yet the safety numbers they compare are correct. This is the study behind the page's research update: comparing keys, as the pin of Panel 1 does, is one part of binding a session to the right identity.
- **X25519 primitive.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The underlying curve function and byte-encoding reference.
- **HKDF primitive.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The extract-and-expand KDF used by the handshake.
- **Initial-message authenticated encryption.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The AES-GCM specification for the first encrypted message. The page separately documents how its teaching message format differs from X3DH’s associated-data requirements.
- **Ed25519 verification background.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The Ed25519 encoding and verification reference behind the independent verification check described in the tests. The XEdDSA construction itself is defined by Signal’s separate specification.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)
- [PQXDH Wire](https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/)
- [Key Exchange](https://systemslibrarian.github.io/crypto-lab-key-exchange/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)
- [MLS Group](https://systemslibrarian.github.io/crypto-lab-mls-group/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
