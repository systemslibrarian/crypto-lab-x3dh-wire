import { x25519 } from "@noble/curves/ed25519.js";
import { concatDhWithDomainSeparator, hkdfSha256 } from "./kdf";
import { xeddsaSign, xeddsaVerify } from "./xeddsa";

const encoder = new TextEncoder();

export const X3DH_INFO_STRING = "WhisperText";

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

export type X25519KeyPair = {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
};

export type BobBundle = {
  ikBPub: Uint8Array;
  spkBPub: Uint8Array;
  spkId: number;
  opkBPub: Uint8Array;
  opkId: number;
  /**
   * XEdDSA signature over SPK_B, made with Bob's IDENTITY secret. There is
   * deliberately no `signingPub` field: the verifier derives the signing public
   * key from `ikBPub` itself, so there is nothing here an attacker could swap to
   * make an SPK of their own choosing verify.
   */
  spkSignature: Uint8Array;
};

export type BobState = {
  ikB: X25519KeyPair;
  spkB: X25519KeyPair;
  opkB: X25519KeyPair;
  bundle: BobBundle;
};

export type AliceState = {
  ikA: X25519KeyPair;
  ekA: X25519KeyPair;
};

export type DhSet = {
  dh1: Uint8Array;
  dh2: Uint8Array;
  dh3: Uint8Array;
  dh4: Uint8Array | null;
};

export type InitialMessage = {
  ikAPub: Uint8Array;
  ekAPub: Uint8Array;
  spkId: number;
  opkId: number | null;
  iv: Uint8Array;
  ciphertext: Uint8Array;
};

function generateX25519KeyPair(): X25519KeyPair {
  const privateKey = x25519.utils.randomSecretKey();
  const publicKey = x25519.getPublicKey(privateKey);
  return { privateKey, publicKey };
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function equalBytes(a: Uint8Array | null, b: Uint8Array | null): boolean {
  if (a === null || b === null) {
    return a === b;
  }

  if (a.length !== b.length) {
    return false;
  }

  let result = 0;
  for (let i = 0; i < a.length; i += 1) {
    result |= a[i] ^ b[i];
  }

  return result === 0;
}

export function createBobState(): BobState {
  const ikB = generateX25519KeyPair();
  const spkB = generateX25519KeyPair();
  const opkB = generateX25519KeyPair();
  const [signed, oneTime] = crypto.getRandomValues(new Uint32Array(2));

  // Sig(IK_B, Encode(SPK_B)) — X3DH §3.2. This exhibit encodes SPK_B as
  // the raw X25519 public-key bytes. The identity secret that performs
  // DH2 is the same secret that signs, binding the prekey to the identity key.
  // Its owner must still be authenticated out of band to call it Bob's key.
  const spkSignature = xeddsaSign(ikB.privateKey, spkB.publicKey);

  return {
    ikB,
    spkB,
    opkB,
    bundle: {
      ikBPub: ikB.publicKey,
      spkBPub: spkB.publicKey,
      spkId: 100000 + (signed % 900000),
      opkBPub: opkB.publicKey,
      opkId: 100000 + (oneTime % 900000),
      spkSignature
    }
  };
}

/**
 * Verify the bundle's signed prekey against the bundle's OWN identity key.
 *
 * What this proves: whoever holds the secret for `ikBPub` chose `spkBPub`. So a
 * relay that swaps in its own prekey while leaving Bob's real identity key in
 * place is caught here.
 *
 * What this does NOT prove: that `ikBPub` is Bob's. Nothing inside a bundle can
 * establish that — real deployments pin the identity key out of band (Signal's
 * safety numbers). Substituting the whole bundle, identity key included, still
 * yields a self-consistent bundle; it just is not Bob's.
 */
export function verifySpkSignature(bundle: BobBundle): boolean {
  return xeddsaVerify(bundle.ikBPub, bundle.spkBPub, bundle.spkSignature);
}

/** A full SHA-256 fingerprint for this lab's raw X25519 identity key. */
export async function identityFingerprint(publicKey: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(publicKey)));
}

export function createAliceState(): AliceState {
  return {
    ikA: generateX25519KeyPair(),
    ekA: generateX25519KeyPair()
  };
}

function dh(priv: Uint8Array, pub: Uint8Array): Uint8Array {
  return x25519.getSharedSecret(priv, pub);
}

export function computeAliceDhSet(alice: AliceState, bundle: BobBundle, withOpk = true): DhSet {
  return {
    dh1: dh(alice.ikA.privateKey, bundle.spkBPub),
    dh2: dh(alice.ekA.privateKey, bundle.ikBPub),
    dh3: dh(alice.ekA.privateKey, bundle.spkBPub),
    dh4: withOpk ? dh(alice.ekA.privateKey, bundle.opkBPub) : null
  };
}

export function computeBobDhSet(
  bob: BobState,
  ikAPub: Uint8Array,
  ekAPub: Uint8Array,
  withOpk = true
): DhSet {
  return {
    dh1: dh(bob.spkB.privateKey, ikAPub),
    dh2: dh(bob.ikB.privateKey, ekAPub),
    dh3: dh(bob.spkB.privateKey, ekAPub),
    dh4: withOpk ? dh(bob.opkB.privateKey, ekAPub) : null
  };
}

export async function deriveX3dhSharedSecret(dhSet: DhSet): Promise<Uint8Array> {
  // Per the X3DH spec, DH4 (the one-time prekey term) is simply omitted from
  // the concatenation when no OPK is available — the secret still forms from
  // DH1..DH3, it just loses the extra one-time forward-secrecy contribution.
  const dhParts = [dhSet.dh1, dhSet.dh2, dhSet.dh3];
  if (dhSet.dh4) {
    dhParts.push(dhSet.dh4);
  }
  const km = concatDhWithDomainSeparator(dhParts);
  const salt = new Uint8Array(32);
  const info = encoder.encode(X3DH_INFO_STRING);
  return hkdfSha256(km, salt, info, 32);
}

async function importAesKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", toArrayBuffer(raw), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptInitialMessage(sharedSecret: Uint8Array, plaintext: string): Promise<{
  iv: Uint8Array;
  ciphertext: Uint8Array;
}> {
  const key = await importAesKey(sharedSecret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = encoder.encode(plaintext);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: Uint8Array.from(iv) },
    key,
    toArrayBuffer(data)
  );
  return { iv, ciphertext: new Uint8Array(encrypted) };
}

export async function decryptInitialMessage(
  sharedSecret: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array
): Promise<string> {
  const key = await importAesKey(sharedSecret);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: Uint8Array.from(iv) },
    key,
    toArrayBuffer(ciphertext)
  );
  return new TextDecoder().decode(new Uint8Array(decrypted));
}

/**
 * The experiments a learner can toggle. Each one performs REAL crypto:
 * `tamperSpkSignature` flips a byte and the XEdDSA verify genuinely fails;
 * `substituteSpk` swaps in an attacker's prekey signed by the attacker's own
 * identity key, and the verify against Bob's IK_B genuinely rejects it;
 * `substituteBundle` presents a whole attacker-controlled, internally valid
 * bundle; a trusted Bob identity pin detects it, while the unpinned teaching
 * continuation shows that the attacker can decrypt. `dropOpk` omits DH4;
 * `corruptEkA` genuinely
 * corrupts the public EK_A Alice sends so Bob's reconstructed key no longer
 * matches. Nothing here fakes an outcome — the visualization reads the truth.
 */
export type Scenario = {
  tamperSpkSignature: boolean;
  substituteSpk: boolean;
  substituteBundle: boolean;
  dropOpk: boolean;
  corruptEkA: boolean;
};

export const DEFAULT_SCENARIO: Scenario = {
  tamperSpkSignature: false,
  substituteSpk: false,
  substituteBundle: false,
  dropOpk: false,
  corruptEkA: false
};

export async function buildDemoState(
  scenario: Scenario = DEFAULT_SCENARIO,
  seed?: { bob: BobState; alice: AliceState; attacker?: BobState }
) {
  const bob = seed?.bob ?? createBobState();
  const alice = seed?.alice ?? createAliceState();
  const attacker = seed?.attacker ?? createBobState();

  // The independently known Bob key is a teaching fixture for an out-of-band
  // trusted pin. Hash both complete raw keys; comparing full fingerprints is
  // equivalent to comparing the keys, subject to SHA-256 collision resistance.
  const pinnedFingerprint = await identityFingerprint(bob.ikB.publicKey);
  const offered = scenario.substituteBundle ? attacker : bob;
  const offeredFingerprint = await identityFingerprint(offered.bundle.ikBPub);
  const identityMatchesPin = equalBytes(offered.bundle.ikBPub, bob.ikB.publicKey);

  // (b) Tamper the SPK signature: flip a byte on a COPY of the bundle so the
  // XEdDSA verification honestly fails, without corrupting the raw keypair.
  const bundle: BobBundle = { ...offered.bundle, spkSignature: Uint8Array.from(offered.bundle.spkSignature) };
  if (scenario.tamperSpkSignature) {
    bundle.spkSignature[0] ^= 0xff;
  }

  // Malicious relay: keep Bob's real IK_B in the bundle but swap SPK_B for a
  // prekey the attacker holds, signed with the ATTACKER's identity key. This is
  // the attack the signed prekey exists to stop, and it is caught only because
  // the signature is checked against IK_B. Were the bundle to carry its own
  // signing public key, the attacker would simply publish theirs and pass.
  if (scenario.substituteSpk) {
    bundle.spkBPub = attacker.spkB.publicKey;
    bundle.spkSignature = xeddsaSign(attacker.ikB.privateKey, attacker.spkB.publicKey);
  }

  const signatureOk = verifySpkSignature(bundle);

  const withOpk = !scenario.dropOpk;

  // Signal X3DH §3.3: a failed prekey signature aborts before DH, KDF or
  // initial-message encryption. Null means not attempted, never a fake key.
  if (!signatureOk) {
    return {
      status: "aborted" as const,
      scenario, bob, alice, bundle, withOpk, signatureOk,
      spkSubstituted: scenario.substituteSpk,
      pinnedFingerprint, offeredFingerprint, identityMatchesPin,
      attackerSk: null, decryptedByAttacker: null,
      aliceDh: null, bobDh: null, aliceSk: null, bobSk: null,
      matchingSecrets: null, initialMessage: null,
      firstPlaintext: null, decryptedByBob: null
    };
  }

  // (d) Corrupt one byte of the EK_A public that travels to Bob. Alice still
  // computes her DH set with her REAL private/public pair, but the header Bob
  // receives is corrupted, so Bob's DH2/DH3/DH4 diverge and SK no longer matches.
  const ekAPubOnWire = Uint8Array.from(alice.ekA.publicKey);
  if (scenario.corruptEkA) {
    ekAPubOnWire[0] ^= 0xff;
  }

  const aliceDh = computeAliceDhSet(alice, bundle, withOpk);
  const bobDh = computeBobDhSet(bob, alice.ikA.publicKey, ekAPubOnWire, withOpk);
  const attackerDh = scenario.substituteBundle
    ? computeBobDhSet(attacker, alice.ikA.publicKey, ekAPubOnWire, withOpk)
    : null;

  const aliceSk = await deriveX3dhSharedSecret(aliceDh);
  const bobSk = await deriveX3dhSharedSecret(bobDh);
  const attackerSk = attackerDh ? await deriveX3dhSharedSecret(attackerDh) : null;
  const matchingSecrets = equalBytes(aliceSk, bobSk);

  const firstPlaintext = "Hi Bob, this first message is established with X3DH-derived SK.";
  const encrypted = await encryptInitialMessage(aliceSk, firstPlaintext);

  // Bob decrypts with HIS reconstructed key. If EK_A was corrupted the keys
  // differ and AES-GCM authentication genuinely throws — we surface that, we
  // do not fake a "match".
  let decryptedByBob: string | null = null;
  try {
    decryptedByBob = await decryptInitialMessage(bobSk, encrypted.iv, encrypted.ciphertext);
  } catch {
    decryptedByBob = null;
  }
  let decryptedByAttacker: string | null = null;
  if (attackerSk) {
    try {
      decryptedByAttacker = await decryptInitialMessage(attackerSk, encrypted.iv, encrypted.ciphertext);
    } catch {
      decryptedByAttacker = null;
    }
  }

  const initialMessage: InitialMessage = {
    ikAPub: alice.ikA.publicKey,
    ekAPub: ekAPubOnWire,
    spkId: bundle.spkId,
    opkId: withOpk ? bundle.opkId : null,
    iv: encrypted.iv,
    ciphertext: encrypted.ciphertext
  };

  return {
    status: "processed" as const,
    scenario,
    bob,
    alice,
    bundle,
    withOpk,
    signatureOk,
    spkSubstituted: scenario.substituteSpk,
    pinnedFingerprint, offeredFingerprint, identityMatchesPin,
    attackerSk, decryptedByAttacker,
    aliceDh,
    bobDh,
    aliceSk,
    bobSk,
    matchingSecrets,
    initialMessage,
    firstPlaintext,
    decryptedByBob
  };
}
