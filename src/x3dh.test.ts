import { describe, expect, it } from "vitest";
import {
  buildDemoState,
  bytesToHex,
  computeAliceDhSet,
  computeBobDhSet,
  createAliceState,
  createBobState,
  decryptInitialMessage,
  DEFAULT_SCENARIO,
  deriveX3dhSharedSecret,
  encryptInitialMessage,
  equalBytes,
  identityFingerprint,
  verifySpkSignature
} from "./x3dh";

describe("bytesToHex", () => {
  it("lower-cases and zero-pads each byte", () => {
    expect(bytesToHex(new Uint8Array([0, 15, 255, 16]))).toBe("000fff10");
  });

  it("returns an empty string for empty input", () => {
    expect(bytesToHex(new Uint8Array(0))).toBe("");
  });
});

describe("equalBytes (constant-time compare)", () => {
  it("is true for identical content", () => {
    expect(equalBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
  });

  it("is false when any byte differs", () => {
    expect(equalBytes(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
  });

  it("is false for differing lengths", () => {
    expect(equalBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
  });
});

describe("SPK signature authentication", () => {
  it("verifies a well-formed signed prekey", () => {
    const bob = createBobState();
    expect(verifySpkSignature(bob.bundle)).toBe(true);
  });

  it("rejects a tampered signed prekey", () => {
    const bob = createBobState();
    bob.bundle.spkBPub = Uint8Array.from(bob.bundle.spkBPub);
    bob.bundle.spkBPub[0] ^= 0xff;
    expect(verifySpkSignature(bob.bundle)).toBe(false);
  });

  it("rejects a tampered signature", () => {
    const bob = createBobState();
    bob.bundle.spkSignature[0] ^= 0xff;
    expect(verifySpkSignature(bob.bundle)).toBe(false);
  });

  // The property the old build lacked: the signature is verified against the
  // bundle's OWN identity key, so there is no separately-published signing key
  // an attacker can swap alongside a prekey of their choosing.
  it("the bundle publishes no standalone signing key", () => {
    const bundle = createBobState().bundle;
    expect(Object.keys(bundle).sort()).toEqual(
      ["ikBPub", "opkBPub", "opkId", "spkBPub", "spkId", "spkSignature"].sort()
    );
  });

  it("rejects a prekey signed by a DIFFERENT identity key", () => {
    const bob = createBobState();
    const attacker = createBobState();
    // Malicious relay: Bob's real IK_B stays, but SPK_B and its signature are
    // the attacker's. Under a self-referential signing key this would verify.
    const forged = {
      ...bob.bundle,
      spkBPub: attacker.bundle.spkBPub,
      spkSignature: attacker.bundle.spkSignature
    };
    expect(verifySpkSignature(forged)).toBe(false);
    // The same material verifies fine under the attacker's OWN identity key,
    // proving the rejection is the identity binding and not a malformed sig.
    expect(verifySpkSignature({ ...forged, ikBPub: attacker.bundle.ikBPub })).toBe(true);
  });

  it("rejects a substituted identity key", () => {
    const bob = createBobState();
    const attacker = createBobState();
    expect(verifySpkSignature({ ...bob.bundle, ikBPub: attacker.bundle.ikBPub })).toBe(false);
  });
});

describe("X3DH agreement symmetry", () => {
  it("raw DH arithmetic is independent of signature bytes, while the protocol still requires verification", () => {
    const bob = createBobState();
    const alice = createAliceState();
    const invalidBundle = { ...bob.bundle, spkSignature: Uint8Array.from(bob.bundle.spkSignature) };
    invalidBundle.spkSignature[0] ^= 0xff;
    expect(verifySpkSignature(invalidBundle)).toBe(false);
    const rawAlice = computeAliceDhSet(alice, invalidBundle);
    const rawBob = computeBobDhSet(bob, alice.ikA.publicKey, alice.ekA.publicKey);
    for (const leg of ['dh1', 'dh2', 'dh3', 'dh4'] as const) {
      expect(equalBytes(rawAlice[leg], rawBob[leg])).toBe(true);
    }
  });
  it("Alice and Bob derive the same DH set and shared secret", async () => {
    const bob = createBobState();
    const alice = createAliceState();

    const aliceDh = computeAliceDhSet(alice, bob.bundle);
    const bobDh = computeBobDhSet(bob, alice.ikA.publicKey, alice.ekA.publicKey);

    // Each Diffie-Hellman pair must match across the two participants.
    expect(equalBytes(aliceDh.dh1, bobDh.dh1)).toBe(true);
    expect(equalBytes(aliceDh.dh2, bobDh.dh2)).toBe(true);
    expect(equalBytes(aliceDh.dh3, bobDh.dh3)).toBe(true);
    expect(equalBytes(aliceDh.dh4, bobDh.dh4)).toBe(true);

    const aliceSk = await deriveX3dhSharedSecret(aliceDh);
    const bobSk = await deriveX3dhSharedSecret(bobDh);
    expect(equalBytes(aliceSk, bobSk)).toBe(true);
    expect(aliceSk.length).toBe(32);
  });

  it("produces different secrets for independent sessions", async () => {
    const a = await deriveX3dhSharedSecret(computeAliceDhSet(createAliceState(), createBobState().bundle));
    const b = await deriveX3dhSharedSecret(computeAliceDhSet(createAliceState(), createBobState().bundle));
    expect(equalBytes(a, b)).toBe(false);
  });
});

describe("AES-GCM initial message", () => {
  it("round-trips plaintext under the derived shared secret", async () => {
    const bob = createBobState();
    const alice = createAliceState();
    const sk = await deriveX3dhSharedSecret(computeAliceDhSet(alice, bob.bundle));

    const message = "Hi Bob — first contact over X3DH.";
    const { iv, ciphertext } = await encryptInitialMessage(sk, message);
    const recovered = await decryptInitialMessage(sk, iv, ciphertext);
    expect(recovered).toBe(message);
  });

  it("fails authentication under a wrong key", async () => {
    const sk = await deriveX3dhSharedSecret(computeAliceDhSet(createAliceState(), createBobState().bundle));
    const wrong = await deriveX3dhSharedSecret(computeAliceDhSet(createAliceState(), createBobState().bundle));
    const { iv, ciphertext } = await encryptInitialMessage(sk, "secret");
    await expect(decryptInitialMessage(wrong, iv, ciphertext)).rejects.toThrow();
  });

  it("fails authentication when ciphertext is tampered", async () => {
    const sk = await deriveX3dhSharedSecret(computeAliceDhSet(createAliceState(), createBobState().bundle));
    const { iv, ciphertext } = await encryptInitialMessage(sk, "secret");
    ciphertext[0] ^= 0xff;
    await expect(decryptInitialMessage(sk, iv, ciphertext)).rejects.toThrow();
  });
});

describe("dropping the one-time prekey (DH4)", () => {
  it("omits DH4 yet Alice and Bob still derive an identical secret", async () => {
    const bob = createBobState();
    const alice = createAliceState();

    const aliceDh = computeAliceDhSet(alice, bob.bundle, false);
    const bobDh = computeBobDhSet(bob, alice.ikA.publicKey, alice.ekA.publicKey, false);

    expect(aliceDh.dh4).toBeNull();
    expect(bobDh.dh4).toBeNull();

    const aliceSk = await deriveX3dhSharedSecret(aliceDh);
    const bobSk = await deriveX3dhSharedSecret(bobDh);
    expect(equalBytes(aliceSk, bobSk)).toBe(true);
  });

  it("derives a DIFFERENT secret than the OPK-included run (DH4 changed the input)", async () => {
    const bob = createBobState();
    const alice = createAliceState();

    const withOpk = await deriveX3dhSharedSecret(computeAliceDhSet(alice, bob.bundle, true));
    const noOpk = await deriveX3dhSharedSecret(computeAliceDhSet(alice, bob.bundle, false));
    expect(equalBytes(withOpk, noOpk)).toBe(false);
  });
});

describe("buildDemoState (full end-to-end flow)", () => {
  it("yields matching secrets and a correct decryption", async () => {
    const demo = await buildDemoState();
    expect(demo.signatureOk).toBe(true);
    expect(demo.matchingSecrets).toBe(true);
    expect(demo.decryptedByBob).toBe(demo.firstPlaintext);
  });

  it("scenario: tampering the SPK signature aborts before a secret forms", async () => {
    const demo = await buildDemoState({ ...DEFAULT_SCENARIO, tamperSpkSignature: true });
    expect(demo.signatureOk).toBe(false);
    expect(demo.status).toBe("aborted");
    expect(demo.aliceSk).toBeNull();
    expect(demo.initialMessage).toBeNull();
    expect(demo.matchingSecrets).toBeNull();
  });

  it("scenario: a relay swapping in its own signed prekey is caught by the IK_B check", async () => {
    const demo = await buildDemoState({ ...DEFAULT_SCENARIO, substituteSpk: true });
    expect(demo.spkSubstituted).toBe(true);
    // The attacker's signature is internally valid but not under Bob's IK_B.
    expect(demo.signatureOk).toBe(false);
    // The identity check rejects before Alice runs DH against the attacker's prekey.
    expect(demo.status).toBe("aborted");
    expect(demo.matchingSecrets).toBeNull();
    expect(demo.aliceDh).toBeNull();
    expect(demo.initialMessage).toBeNull();
    expect(demo.decryptedByBob).toBeNull();
  });

  it("scenario: a complete attacker bundle passes its own signature but fails Bob's trusted identity pin", async () => {
    const seed = { bob: createBobState(), alice: createAliceState(), attacker: createBobState() };
    const honest = await buildDemoState(DEFAULT_SCENARIO, seed);
    const substituted = await buildDemoState({ ...DEFAULT_SCENARIO, substituteBundle: true }, seed);
    if (honest.status !== "processed" || substituted.status !== "processed") {
      throw new Error("A valid signed prekey unexpectedly failed verification");
    }

    expect(honest.identityMatchesPin).toBe(true);
    expect(equalBytes(honest.pinnedFingerprint, honest.offeredFingerprint)).toBe(true);
    expect(honest.decryptedByBob).toBe(honest.firstPlaintext);

    expect(substituted.signatureOk).toBe(true);
    expect(verifySpkSignature(substituted.bundle)).toBe(true);
    expect(equalBytes(substituted.bundle.ikBPub, seed.attacker.ikB.publicKey)).toBe(true);
    expect(substituted.identityMatchesPin).toBe(false);
    expect(equalBytes(substituted.pinnedFingerprint, substituted.offeredFingerprint)).toBe(false);
    expect(substituted.matchingSecrets).toBe(false);
    expect(substituted.decryptedByBob).toBeNull();
    expect(substituted.attackerSk).not.toBeNull();
    expect(equalBytes(substituted.aliceSk, substituted.attackerSk)).toBe(true);
    expect(substituted.decryptedByAttacker).toBe(substituted.firstPlaintext);

    const independentDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(seed.bob.ikB.publicKey).buffer));
    expect(equalBytes(await identityFingerprint(seed.bob.ikB.publicKey), independentDigest)).toBe(true);
    expect(equalBytes(seed.bob.bundle.ikBPub, seed.bob.ikB.publicKey)).toBe(true);
  });

  it("scenario: dropping the OPK still yields matching secrets (weaker forward secrecy, not broken)", async () => {
    const demo = await buildDemoState({ ...DEFAULT_SCENARIO, dropOpk: true });
    expect(demo.withOpk).toBe(false);
    if (demo.status !== "processed") throw new Error("Valid signature unexpectedly rejected");
    expect(demo.aliceDh.dh4).toBeNull();
    expect(demo.matchingSecrets).toBe(true);
    expect(demo.decryptedByBob).toBe(demo.firstPlaintext);
  });

  it("scenario: corrupting one byte of EK_A on the wire breaks the shared secret and decryption", async () => {
    const demo = await buildDemoState({ ...DEFAULT_SCENARIO, corruptEkA: true });
    expect(demo.matchingSecrets).toBe(false);
    // AES-GCM authentication genuinely fails under the mismatched key.
    expect(demo.decryptedByBob).toBeNull();
  });
});
