/**
 * Challenge game: replace Bob's prekey bundle and read Alice's first message.
 *
 * The student plays the server that gives Bob's bundle to Alice while Bob is offline. Alice is
 * the unpinned Alice of this page: she checks the signature in the bundle, but she does not
 * compare IK_B with a copy she trusts. All keys, signatures, shared secrets and ciphertexts
 * come from the lab's own functions. The free methods only run those functions on values that
 * the student passes in, because Python in the page has no X25519, no XEdDSA and no AES.
 */

import { x25519 } from "@noble/curves/ed25519.js";
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue
} from "crypto-lab-hidden-bit/experiments";
import {
  bytesToHex,
  computeAliceDhSet,
  createAliceState,
  createBobState,
  decryptInitialMessage,
  deriveX3dhSharedSecret,
  encryptInitialMessage,
  equalBytes,
  verifySpkSignature,
  type AliceState,
  type BobBundle,
  type BobState,
  type DhSet
} from "../x3dh";
import { randomMontgomerySecret, xeddsaSign } from "../xeddsa";

/** Alice asks the server for one bundle in every game. */
export const SEND_LIMIT = 1;
/** All other methods together. The worked solution makes 10 of these calls. */
export const FREE_LIMIT = 60;
/** Every message has this length. It is plain ASCII text. */
export const MESSAGE_BYTES = 50;

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** The entries of a bundle and their lengths. The page's prekey ids are left out. */
export const BUNDLE_ENTRIES = { IK_B: KEY_BYTES, SPK_B: KEY_BYTES, OPK_B: KEY_BYTES, signature: 64 } as const;

export const SIGNATURE_REASON = "the signature on SPK_B is not valid for the IK_B in this bundle";
export const ZERO_REASON = "a public key in this bundle gives a DH value that is all zeros";

/** Everything the game keeps secret from the student until the answer is judged. */
export interface GameState {
  readonly bob: BobState;
  readonly alice: AliceState;
  readonly message: string;
}

export type AliceReply =
  | { readonly accepted: false; readonly reason: string }
  | {
      readonly accepted: true;
      readonly ikAPub: Uint8Array;
      readonly ekAPub: Uint8Array;
      readonly iv: Uint8Array;
      readonly ciphertext: Uint8Array;
    };

/** The one bundle that Alice received in this game, and what she did with it. */
export interface SentBundle {
  readonly bundle: BobBundle;
  readonly reply: AliceReply;
}

export interface BundleEvaluation {
  /** Alice, who checks only the signature, accepted the bundle and wrote her message. */
  readonly aliceAccepted: boolean;
  /** The returned bytes are exactly the message she wrote. */
  readonly messageMatches: boolean;
  /** An Alice who compares IK_B with a copy she trusts refuses the same bundle. */
  readonly identityCheckRefuses: boolean;
  readonly won: boolean;
}

/** New keys for Bob and Alice, and a message that nobody can guess (64 random bits). */
export function newGameState(): GameState {
  const code = crypto.getRandomValues(new Uint8Array(8));
  return {
    bob: createBobState(),
    alice: createAliceState(),
    message: `Hi Bob, the code for the door is ${bytesToHex(code)}.`
  };
}

/** Alice's side of the page's unpinned path: check the signature, derive SK, encrypt. */
export async function writeToBundle(state: GameState, bundle: BobBundle): Promise<AliceReply> {
  if (!verifySpkSignature(bundle)) return { accepted: false, reason: SIGNATURE_REASON };
  let dhSet: DhSet;
  try {
    dhSet = computeAliceDhSet(state.alice, bundle);
  } catch {
    // The lab's X25519 refuses a public key that would give a DH value of all zeros.
    return { accepted: false, reason: ZERO_REASON };
  }
  const { iv, ciphertext } = await encryptInitialMessage(await deriveX3dhSharedSecret(dhSet), state.message);
  return { accepted: true, ikAPub: state.alice.ikA.publicKey, ekAPub: state.alice.ekA.publicKey, iv, ciphertext };
}

/** State each part of the win rule on its own. */
export function evaluateAnswer(answer: Uint8Array, state: GameState, sent: SentBundle | null): BundleEvaluation {
  const aliceAccepted = sent !== null && sent.reply.accepted;
  const messageMatches = equalBytes(answer, new TextEncoder().encode(state.message));
  const identityCheckRefuses = sent !== null && !equalBytes(sent.bundle.ikBPub, state.bob.ikB.publicKey);
  return {
    aliceAccepted,
    messageMatches,
    identityCheckRefuses,
    won: aliceAccepted && messageMatches && identityCheckRefuses
  };
}

/** "1 byte", but "2 bytes". */
const count = (number: number, thing: string): string => `${number} ${thing}${number === 1 ? "" : "s"}`;

/** Say what happened in plain words, and name the first part of the win rule that failed. */
export function explainAnswer(
  result: BundleEvaluation,
  answer: Uint8Array,
  state: GameState,
  sent: SentBundle | null
): { readonly title: string; readonly detail: string } {
  if (sent === null) {
    return {
      title: "Alice got no bundle",
      detail: "Call oracle.send_bundle once in every game. Alice writes her message only after she has a bundle."
    };
  }
  if (!sent.reply.accepted) {
    return {
      title: "Alice refused the bundle",
      detail: `She wrote no message, because ${sent.reply.reason}.`
    };
  }
  if (!result.messageMatches) {
    return {
      title: "This is not the message Alice wrote",
      detail: answer.length === 0
        ? 'Your program returned no bytes. oracle.decrypt gives b"" when the key does not open the message.'
        : `Your program returned ${count(answer.length, "byte")}, and that is not her text.`
    };
  }
  if (!result.identityCheckRefuses) {
    return {
      title: "The identity check accepts this bundle",
      detail: "The bundle still carries Bob’s real IK_B, so a comparison with a trusted copy finds no difference. A win needs a bundle that this comparison refuses."
    };
  }
  return {
    title: "You read the message Alice wrote",
    detail: `She wrote: “${state.message}” Alice accepted your bundle, because its signature is valid for its own IK_B. An Alice who compares IK_B with a copy she trusts refuses the same bundle.`
  };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof Uint8Array);

function describe(value: unknown): string {
  if (value instanceof Uint8Array) return count(value.length, "byte");
  if (Array.isArray(value)) return `a list of ${count(value.length, "value")}`;
  if (isRecord(value)) return "a dictionary";
  if (typeof value === "string") return "text (str)";
  if (typeof value === "number") return "a number";
  return value === null ? "None" : "True or False";
}

function readBytes(value: unknown, name: string, length: number): Uint8Array {
  if (value instanceof Uint8Array && value.length === length) return value;
  const hint = isRecord(value) && Object.hasOwn(value, "public")
    ? ' Take one key out of the pair with ["private"] or ["public"].'
    : "";
  throw new Error(`${name} must be ${length} bytes, but it is ${describe(value)}.${hint}`);
}

/** oracle.x() arrives as an empty list, and several arguments arrive as one list. */
function readArguments(argument: unknown, method: string, names: readonly string[]): unknown[] {
  if (Array.isArray(argument) && argument.length === names.length) return argument;
  throw new Error(names.length === 0
    ? `Call oracle.${method}() with nothing between the parentheses.`
    : `Call oracle.${method}(${names.join(", ")}) with exactly these ${names.length} values.`);
}

function readBundle(value: unknown, ids: { readonly spkId: number; readonly opkId: number }): BobBundle {
  const names = Object.keys(BUNDLE_ENTRIES);
  if (!isRecord(value)) {
    throw new Error(`oracle.send_bundle needs one dictionary with the entries ${names.join(", ")}.`);
  }
  const missing = names.filter((name) => !Object.hasOwn(value, name));
  const unknown = Object.keys(value).filter((name) => !names.includes(name));
  if (missing.length > 0) throw new Error(`The bundle has no entry ${missing.join(", ")}. It needs ${names.join(", ")}.`);
  if (unknown.length > 0) throw new Error(`The bundle may not have the entry ${unknown.join(", ")}. It needs only ${names.join(", ")}.`);
  const entry = (name: keyof typeof BUNDLE_ENTRIES): Uint8Array =>
    readBytes(value[name], `bundle["${name}"]`, BUNDLE_ENTRIES[name]);
  return {
    ikBPub: entry("IK_B"),
    spkBPub: entry("SPK_B"),
    opkBPub: entry("OPK_B"),
    spkSignature: entry("signature"),
    ...ids
  };
}

function readAnswer(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  throw new Error(`recover(oracle) must return the message as bytes, but it returned ${describe(raw)}. Return the value from oracle.decrypt without changing it.`);
}

/** The helper methods. They use only the values that the student passes in. */
const helpers = {
  new_key_pair(argument: unknown): WireValue {
    readArguments(argument, "new_key_pair", []);
    const secret = randomMontgomerySecret();
    return { private: secret, public: x25519.getPublicKey(secret) };
  },
  sign(argument: unknown): WireValue {
    const [secret, publicKey] = readArguments(argument, "sign", ["private_key", "public_key"]);
    return xeddsaSign(readBytes(secret, "private_key", KEY_BYTES), readBytes(publicKey, "public_key", KEY_BYTES));
  },
  dh(argument: unknown): WireValue {
    const [secret, publicKey] = readArguments(argument, "dh", ["private_key", "public_key"]);
    const privateBytes = readBytes(secret, "private_key", KEY_BYTES);
    const publicBytes = readBytes(publicKey, "public_key", KEY_BYTES);
    try {
      return x25519.getSharedSecret(privateBytes, publicBytes);
    } catch {
      throw new Error("oracle.dh stopped: this public_key gives a DH value that is all zeros.");
    }
  },
  async derive_sk(argument: unknown): Promise<WireValue> {
    const names = ["dh1", "dh2", "dh3", "dh4"];
    const [dh1, dh2, dh3, dh4] = readArguments(argument, "derive_sk", names)
      .map((value, index) => readBytes(value, names[index], KEY_BYTES));
    return deriveX3dhSharedSecret({ dh1, dh2, dh3, dh4 });
  },
  async decrypt(argument: unknown): Promise<WireValue> {
    const [sk, iv, ciphertext] = readArguments(argument, "decrypt", ["sk", "iv", "ciphertext"]);
    const key = readBytes(sk, "sk", KEY_BYTES);
    const nonce = readBytes(iv, "iv", IV_BYTES);
    if (!(ciphertext instanceof Uint8Array) || ciphertext.length < TAG_BYTES) {
      throw new Error(`ciphertext must be at least ${TAG_BYTES} bytes, but it is ${describe(ciphertext)}.`);
    }
    try {
      return new TextEncoder().encode(await decryptInitialMessage(key, nonce, ciphertext));
    } catch {
      return new Uint8Array(0); // AES-GCM refused: this key does not open this ciphertext.
    }
  }
};

export interface ReplaceBundleOptions {
  /** Fixed values for tests. Real games always make new ones. */
  readonly state?: GameState;
}

/** One fresh game for the browser Challenge. */
export function createReplaceBundleGame(options: ReplaceBundleOptions = {}): StudentGame<Uint8Array> {
  const state = options.state ?? newGameState();
  const { ikBPub, spkBPub, opkBPub, spkSignature, spkId, opkId } = state.bob.bundle;
  let sent: SentBundle | null = null;

  return createBudgetedGame<Uint8Array>({
    budget: SEND_LIMIT,
    publicLimit: FREE_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          readArguments(argument, "info", []);
          return { IK_B: ikBPub, SPK_B: spkBPub, OPK_B: opkBPub, signature: spkSignature };
        }
      },
      new_key_pair: { counted: false, run: helpers.new_key_pair },
      sign: { counted: false, run: helpers.sign },
      send_bundle: {
        counted: true,
        async run(argument: unknown): Promise<WireValue> {
          const bundle = readBundle(argument, { spkId, opkId });
          const reply = await writeToBundle(state, bundle);
          sent = { bundle, reply };
          return reply.accepted
            ? { accepted: true, IK_A: reply.ikAPub, EK_A: reply.ekAPub, iv: reply.iv, ciphertext: reply.ciphertext }
            : { accepted: false, reason: reply.reason };
        }
      },
      dh: { counted: false, run: helpers.dh },
      derive_sk: { counted: false, run: helpers.derive_sk },
      decrypt: { counted: false, run: helpers.decrypt }
    },
    parseResult: readAnswer,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateAnswer(answer, state, sent);
      return {
        won: result.won,
        ...explainAnswer(result, answer, state, sent),
        record: {
          exercise: "replace-bundle",
          alice_wrote: state.message,
          returned_hex: bytesToHex(answer),
          alice_accepted: result.aliceAccepted,
          message_matches: result.messageMatches,
          identity_check_refuses: result.identityCheckRefuses,
          IK_B_in_bundle: sent === null ? null : bytesToHex(sent.bundle.ikBPub),
          IK_B_of_bob: bytesToHex(ikBPub)
        }
      };
    }
  });
}
