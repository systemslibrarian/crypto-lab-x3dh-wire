import type { StudentGame } from "crypto-lab-hidden-bit/experiments";
import { describe, expect, it } from "vitest";
import fixture from "../../python/fixtures/replace-bundle.json";
import {
  buildDemoState,
  bytesToHex,
  computeAliceDhSet,
  computeBobDhSet,
  createAliceState,
  createBobState,
  DEFAULT_SCENARIO,
  deriveX3dhSharedSecret,
  verifySpkSignature,
  type BobState,
  type DhSet
} from "../x3dh";
import { xeddsaSign, xeddsaVerify } from "../xeddsa";
import {
  BUNDLE_ENTRIES,
  FREE_LIMIT,
  MESSAGE_BYTES,
  SEND_LIMIT,
  SIGNATURE_REASON,
  ZERO_REASON,
  createReplaceBundleGame,
  evaluateAnswer,
  explainAnswer,
  newGameState,
  writeToBundle,
  type BundleEvaluation,
  type GameState
} from "./replace-bundle";

type Pair = { private: Uint8Array; public: Uint8Array };
type Bundle = Record<keyof typeof BUNDLE_ENTRIES, Uint8Array>;
type Reply =
  | { accepted: true; IK_A: Uint8Array; EK_A: Uint8Array; iv: Uint8Array; ciphertext: Uint8Array }
  | { accepted: false; reason: string };

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const hex = (text: string): Uint8Array => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const allHex = <T extends Record<string, string>>(values: T): Record<keyof T, Uint8Array> =>
  Object.fromEntries(Object.entries(values).map(([name, value]) => [name, hex(value)])) as Record<keyof T, Uint8Array>;

/** The methods of one game, called with the argument shapes that the Python runner sends. */
function methods(game: StudentGame<Uint8Array>) {
  const call = async <T>(name: string, argument: unknown): Promise<T> =>
    await game.oracles[name](argument) as unknown as T;
  return {
    info: () => call<Bundle>("info", []),
    pair: () => call<Pair>("new_key_pair", []),
    sign: (secret: Uint8Array, key: Uint8Array) => call<Uint8Array>("sign", [secret, key]),
    send: (bundle: Bundle) => call<Reply>("send_bundle", bundle),
    dh: (secret: Uint8Array, key: Uint8Array) => call<Uint8Array>("dh", [secret, key]),
    derive: (...values: Uint8Array[]) => call<Uint8Array>("derive_sk", values),
    decrypt: (sk: Uint8Array, iv: Uint8Array, text: Uint8Array) => call<Uint8Array>("decrypt", [sk, iv, text])
  };
}

/** The idea of the worked solution. `keep` names the entries of Bob's own bundle that stay. */
async function attack(game: StudentGame<Uint8Array>, keep: readonly (keyof Bundle)[] = []): Promise<Uint8Array> {
  const oracle = methods(game);
  const [identity, prekey, oneTime] = [await oracle.pair(), await oracle.pair(), await oracle.pair()];
  const bob = await oracle.info();
  const bundle: Bundle = {
    IK_B: identity.public,
    SPK_B: prekey.public,
    OPK_B: oneTime.public,
    signature: await oracle.sign(identity.private, prekey.public)
  };
  for (const name of keep) bundle[name] = bob[name];
  const reply = await oracle.send(bundle);
  if (!reply.accepted) return new Uint8Array(0);
  const sk = await oracle.derive(
    await oracle.dh(prekey.private, reply.IK_A),
    await oracle.dh(identity.private, reply.EK_A),
    await oracle.dh(prekey.private, reply.EK_A),
    await oracle.dh(oneTime.private, reply.EK_A)
  );
  return oracle.decrypt(sk, reply.iv, reply.ciphertext);
}

function owner(side: typeof fixture.bob): BobState {
  const [secret, bundle] = [allHex(side.private), allHex(side.bundle)];
  const pair = (name: "IK_B" | "SPK_B" | "OPK_B") => ({ privateKey: secret[name], publicKey: bundle[name] });
  return {
    ikB: pair("IK_B"),
    spkB: pair("SPK_B"),
    opkB: pair("OPK_B"),
    bundle: {
      ikBPub: bundle.IK_B, spkBPub: bundle.SPK_B, opkBPub: bundle.OPK_B, spkSignature: bundle.signature,
      spkId: 100001, opkId: 100002
    }
  };
}

const bob = owner(fixture.bob);
const student = owner(fixture.student);
const bobBundle = allHex(fixture.bob.bundle);
const ownBundle = allHex(fixture.student.bundle);
const [aliceSecret, alicePublic] = [allHex(fixture.alice.private), allHex(fixture.alice.public)];
const fixed: GameState = {
  bob,
  alice: {
    ikA: { privateKey: aliceSecret.IK_A, publicKey: alicePublic.IK_A },
    ekA: { privateKey: aliceSecret.EK_A, publicKey: alicePublic.EK_A }
  },
  message: fixture.message
};
const dhHex = (set: DhSet): string[] => [set.dh1, set.dh2, set.dh3, set.dh4!].map(bytesToHex);

describe("Replace-bundle Challenge", () => {
  it("pins the limits, the methods and the public values that info() gives", async () => {
    expect([SEND_LIMIT, FREE_LIMIT, MESSAGE_BYTES]).toEqual([1, 60, 50]);
    expect(BUNDLE_ENTRIES).toEqual({ IK_B: 32, SPK_B: 32, OPK_B: 32, signature: 64 });
    const game = createReplaceBundleGame({ state: fixed });
    expect(Object.keys(game.oracles)).toEqual(["info", "new_key_pair", "sign", "send_bundle", "dh", "derive_sk", "decrypt"]);
    expect(await methods(game).info()).toEqual(bobBundle);
    const reply = await methods(game).send(bobBundle);
    expect(reply).toMatchObject({ accepted: true, IK_A: alicePublic.IK_A, EK_A: alicePublic.EK_A });
    expect(Object.keys(reply)).toEqual(["accepted", "IK_A", "EK_A", "iv", "ciphertext"]);
  });

  it("agrees with the values that the cryptography package and the standards give", async () => {
    const game = createReplaceBundleGame({ state: fixed });
    const oracle = methods(game);
    const { rfc7748_5_2: x, rfc7748_6_1: pair, rfc8032_7_1: signatures } = fixture.published;
    expect(bytesToHex(await oracle.dh(hex(x.scalar), hex(x.u)))).toBe(x.out);
    expect(bytesToHex(await oracle.dh(hex(pair.a), hex(pair.b_public)))).toBe(pair.shared);
    expect(bytesToHex(await oracle.dh(hex(pair.b), hex(pair.a_public)))).toBe(pair.shared);
    for (const { x25519_public: key, message, signature } of signatures) {
      expect(xeddsaVerify(hex(key), hex(message), hex(signature))).toBe(true);
      expect(xeddsaVerify(hex(key), hex(`${message}00`), hex(signature))).toBe(false);
    }

    expect(verifySpkSignature(bob.bundle)).toBe(fixture.signature_decisions.bob_bundle_under_IK_B_of_bob);
    expect(verifySpkSignature(student.bundle)).toBe(fixture.signature_decisions.own_bundle_under_own_IK_B);
    expect(verifySpkSignature({ ...student.bundle, ikBPub: bob.bundle.ikBPub }))
      .toBe(fixture.signature_decisions.own_SPK_B_and_signature_under_IK_B_of_bob);

    for (const [side, session] of [
      [bob, fixture.session_with_bob_bundle], [student, fixture.session_with_student_bundle]
    ] as const) {
      const expected = [session.dh1, session.dh2, session.dh3, session.dh4];
      expect(dhHex(computeAliceDhSet(fixed.alice, side.bundle))).toEqual(expected);
      expect(dhHex(computeBobDhSet(side, alicePublic.IK_A, alicePublic.EK_A))).toEqual(expected);
      const sk = await oracle.derive(...expected.map(hex));
      expect(bytesToHex(sk)).toBe(session.sk);
      expect(await oracle.decrypt(sk, hex(session.iv), hex(session.ciphertext))).toEqual(utf8(fixture.message));
    }

    // Alice in the game answers the fixture bundle under the fixture's SK.
    const reply = await writeToBundle(fixed, student.bundle);
    if (!reply.accepted) throw new Error(reply.reason);
    expect(await oracle.decrypt(hex(fixture.session_with_student_bundle.sk), reply.iv, reply.ciphertext))
      .toEqual(utf8(fixture.message));
  });

  it("is won by replacing the whole bundle, and never by replacing a part of it", async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createReplaceBundleGame();
      const outcome = await game.finish(game.parseResult(await attack(game)));
      expect(outcome).toMatchObject({ won: true, title: "You read the message Alice wrote" });
    }
    const parts: [readonly (keyof Bundle)[], string][] = [
      [["IK_B"], "Alice refused the bundle"],
      [["signature"], "Alice refused the bundle"],
      [["SPK_B"], "Alice refused the bundle"],
      [["OPK_B"], "This is not the message Alice wrote"],
      [["IK_B", "SPK_B", "signature"], "This is not the message Alice wrote"],
      [["IK_B", "SPK_B", "OPK_B", "signature"], "This is not the message Alice wrote"]
    ];
    for (const [keep, title] of parts) {
      const game = createReplaceBundleGame();
      expect(await game.finish(await attack(game, keep)), keep.join()).toMatchObject({ won: false, title });
    }
  });

  it("makes new keys, a new signature and a new message for every game", async () => {
    const [first, second] = [newGameState(), newGameState()];
    const values = ({ bob: b, alice: a, message }: GameState): string[] =>
      [b.ikB.publicKey, b.spkB.publicKey, b.opkB.publicKey, b.bundle.spkSignature, a.ikA.publicKey, a.ekA.publicKey]
        .map(bytesToHex).concat(message);
    expect(new Set([...values(first), ...values(second)]).size).toBe(14);
    for (const state of [first, second]) {
      expect(state.message).toMatch(/^Hi Bob, the code for the door is [0-9a-f]{16}\.$/);
      expect(utf8(state.message)).toHaveLength(MESSAGE_BYTES);
      expect(verifySpkSignature(state.bob.bundle)).toBe(true);
    }
    // A game that gets no fixed values makes its own, and so does every new_key_pair call.
    const [left, right] = [methods(createReplaceBundleGame()), methods(createReplaceBundleGame())];
    expect((await left.info()).IK_B).not.toEqual((await right.info()).IK_B);
    const [one, two] = [await left.pair(), await left.pair()];
    expect(one.private).not.toEqual(two.private);
    const shared = await left.dh(one.private, two.public);
    expect(await left.dh(two.private, one.public)).toEqual(shared);
  });

  it("needs an accepted bundle, the exact message and a refusal by the identity check, each on its own", async () => {
    const right = utf8(fixture.message);
    const all: BundleEvaluation = { aliceAccepted: true, messageMatches: true, identityCheckRefuses: true, won: true };
    const evaluate = async (bundle: BobState["bundle"], answer: Uint8Array): Promise<BundleEvaluation> =>
      evaluateAnswer(answer, fixed, { bundle, reply: await writeToBundle(fixed, bundle) });

    expect(await evaluate(student.bundle, right)).toEqual(all);
    // Only the first part fails: the signature is Bob's, over a different key.
    expect(await evaluate({ ...student.bundle, spkSignature: bob.bundle.spkSignature }, right))
      .toEqual({ ...all, aliceAccepted: false, won: false });
    // Only the second part fails: one byte changed, left out or added.
    for (const answer of [right.map((byte, index) => index === 40 ? byte ^ 1 : byte), right.slice(1), right.slice(0, -1), utf8(`${fixture.message} `)]) {
      expect(await evaluate(student.bundle, answer)).toEqual({ ...all, messageMatches: false, won: false });
    }
    // Only the third part fails: Bob's real bundle, with an answer that no program can compute.
    expect(await evaluate(bob.bundle, right)).toEqual({ ...all, identityCheckRefuses: false, won: false });
    expect(evaluateAnswer(right, fixed, null))
      .toEqual({ aliceAccepted: false, messageMatches: true, identityCheckRefuses: false, won: false });
  });

  it("decides like the experiments on the page for the same keys", async () => {
    const seed = { bob: createBobState(), alice: createAliceState(), attacker: createBobState() };
    const state: GameState = { ...seed, message: "same keys, other text" };
    for (const [change, accepted, refuses] of [
      [{}, true, false],
      [{ substituteSpk: true }, false, false],
      [{ tamperSpkSignature: true }, false, false],
      [{ substituteBundle: true }, true, true]
    ] as const) {
      const demo = await buildDemoState({ ...DEFAULT_SCENARIO, ...change }, seed);
      const reply = await writeToBundle(state, demo.bundle);
      const result = evaluateAnswer(utf8(state.message), state, { bundle: demo.bundle, reply });
      expect([demo.signatureOk, !demo.identityMatchesPin]).toEqual([accepted, refuses]);
      expect([result.aliceAccepted, result.identityCheckRefuses]).toEqual([accepted, refuses]);
      expect(result.won).toBe(accepted && refuses);
    }
    // The page's own attacker opens the message in exactly the experiment that wins here.
    const swapped = await buildDemoState({ ...DEFAULT_SCENARIO, substituteBundle: true }, seed);
    expect(swapped.decryptedByAttacker).toBe(swapped.firstPlaintext);
    expect(swapped.decryptedByBob).toBeNull();
  });

  it("names the first thing that went wrong in plain words", async () => {
    const explain = async (bundle: BobState["bundle"] | null, answer: Uint8Array): Promise<string> => {
      const sent = bundle && { bundle, reply: await writeToBundle(fixed, bundle) };
      const { title, detail } = explainAnswer(evaluateAnswer(answer, fixed, sent), answer, fixed, sent);
      return `${title}: ${detail}`;
    };
    const right = utf8(fixture.message);
    expect(await explain(student.bundle, right)).toBe(
      `You read the message Alice wrote: She wrote: “${fixture.message}” Alice accepted your bundle, because its signature is valid for its own IK_B. An Alice who compares IK_B with a copy she trusts refuses the same bundle.`
    );
    expect(await explain(null, right)).toContain("Alice got no bundle: Call oracle.send_bundle once");
    expect(await explain({ ...student.bundle, ikBPub: bob.bundle.ikBPub }, right))
      .toBe(`Alice refused the bundle: She wrote no message, because ${SIGNATURE_REASON}.`);
    expect(await explain({ ...student.bundle, opkBPub: new Uint8Array(32) }, right))
      .toBe(`Alice refused the bundle: She wrote no message, because ${ZERO_REASON}.`);
    expect(await explain(student.bundle, new Uint8Array(0))).toContain("This is not the message Alice wrote: Your program returned no bytes.");
    expect(await explain(student.bundle, right.slice(1))).toContain("returned 49 bytes, and that is not her text");
    expect(await explain(student.bundle, right.slice(0, 1))).toContain("returned 1 byte, and that is not her text");
    expect(await explain(bob.bundle, right)).toContain("The identity check accepts this bundle: The bundle still carries Bob’s real IK_B");
  });

  it("gives a wrong key an empty message, and Alice refuses unusable keys without ending the game", async () => {
    const game = createReplaceBundleGame({ state: fixed });
    const oracle = methods(game);
    const session = fixture.session_with_student_bundle;
    expect(await oracle.decrypt(new Uint8Array(32), hex(session.iv), hex(session.ciphertext))).toEqual(new Uint8Array(0));
    expect(await oracle.send({ ...ownBundle, OPK_B: new Uint8Array(32) })).toEqual({ accepted: false, reason: ZERO_REASON });
    expect(await game.finish(new Uint8Array(0))).toMatchObject({ won: false, title: "Alice refused the bundle" });

    const control = createReplaceBundleGame({ state: fixed });
    expect(await methods(control).send({ ...ownBundle, IK_B: bobBundle.IK_B }))
      .toEqual({ accepted: false, reason: SIGNATURE_REASON });
    // The four DH values in another order give a different SK, so the message stays closed.
    const [dh1, dh2, dh3, dh4] = [session.dh2, session.dh1, session.dh3, session.dh4].map(hex);
    const wrong = await methods(control).derive(dh1, dh2, dh3, dh4);
    expect(wrong).toEqual(await deriveX3dhSharedSecret({ dh1, dh2, dh3, dh4 }));
    expect(await methods(control).decrypt(wrong, hex(session.iv), hex(session.ciphertext))).toHaveLength(0);
  });

  it("stops the game on a wrong type, a wrong length, a wrong entry or a missing value", async () => {
    const key = new Uint8Array(32).fill(7);
    const pair = { private: key, public: key };
    const without = (name: string): Record<string, unknown> =>
      Object.fromEntries(Object.entries(ownBundle).filter(([entry]) => entry !== name));
    const rows: [string, unknown, RegExp][] = [
      ["info", "IK_B", /Call oracle\.info\(\) with nothing between the parentheses/],
      ["new_key_pair", 1, /Call oracle\.new_key_pair\(\) with nothing between the parentheses/],
      ["sign", key, /Call oracle\.sign\(private_key, public_key\) with exactly these 2 values/],
      ["sign", [pair, key], /private_key must be 32 bytes, but it is a dictionary\. Take one key out of the pair with \["private"\] or \["public"\]/],
      ["sign", [key, new Uint8Array(33)], /public_key must be 32 bytes, but it is 33 bytes\.$/],
      ["dh", [key.slice(1), key], /private_key must be 32 bytes, but it is 31 bytes/],
      ["dh", [key.slice(31), key], /private_key must be 32 bytes, but it is 1 byte\.$/],
      ["dh", [key, "key"], /public_key must be 32 bytes, but it is text \(str\)/],
      ["dh", [key, new Uint8Array(32)], /this public_key gives a DH value that is all zeros/],
      ["derive_sk", [key, key, key], /Call oracle\.derive_sk\(dh1, dh2, dh3, dh4\) with exactly these 4 values/],
      ["derive_sk", [key, key, key, null], /dh4 must be 32 bytes, but it is None/],
      ["decrypt", [key, key], /Call oracle\.decrypt\(sk, iv, ciphertext\) with exactly these 3 values/],
      ["decrypt", [7, new Uint8Array(12), key], /sk must be 32 bytes, but it is a number/],
      ["decrypt", [key, key, key], /iv must be 12 bytes, but it is 32 bytes/],
      ["decrypt", [key, new Uint8Array(12), new Uint8Array(15)], /ciphertext must be at least 16 bytes, but it is 15 bytes/],
      ["decrypt", [key, new Uint8Array(12), [1, 2]], /ciphertext must be at least 16 bytes, but it is a list of 2 values/],
      ["send_bundle", [], /needs one dictionary with the entries IK_B, SPK_B, OPK_B, signature/],
      ["send_bundle", key, /needs one dictionary/],
      ["send_bundle", without("signature"), /The bundle has no entry signature\. It needs IK_B, SPK_B, OPK_B, signature/],
      ["send_bundle", { ...ownBundle, SPK_id: 1 }, /The bundle may not have the entry SPK_id/],
      ["send_bundle", { ...ownBundle, IK_B: pair }, /bundle\["IK_B"\] must be 32 bytes, but it is a dictionary\. Take one key out/],
      ["send_bundle", { ...ownBundle, SPK_B: key.slice(1) }, /bundle\["SPK_B"\] must be 32 bytes, but it is 31 bytes/],
      ["send_bundle", { ...ownBundle, OPK_B: true }, /bundle\["OPK_B"\] must be 32 bytes, but it is True or False/],
      ["send_bundle", { ...ownBundle, signature: key }, /bundle\["signature"\] must be 64 bytes, but it is 32 bytes/]
    ];
    for (const [method, argument, says] of rows) {
      const game = createReplaceBundleGame({ state: fixed });
      await expect(game.oracles[method](argument), says.source).rejects.toThrow(says);
      await expect(game.oracles.info([])).rejects.toThrow(/ended/);
    }
  });

  it("stops the game at the second bundle, at too many free calls and at an answer that is not bytes", async () => {
    const game = createReplaceBundleGame({ state: fixed });
    await methods(game).send(ownBundle);
    await expect(methods(game).send(ownBundle)).rejects.toThrow(/allows 1 oracle call, .*number 2 \(oracle\.send_bundle\)/);

    const busy = createReplaceBundleGame({ state: fixed });
    for (let call = 0; call < FREE_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info([])).rejects.toThrow(/at most 60 calls/);

    const answer = utf8(fixture.message);
    const { parseResult } = createReplaceBundleGame({ state: fixed });
    expect(parseResult(answer)).toEqual(answer);
    for (const [wrong, says] of [
      [fixture.message, /must return the message as bytes, but it returned text \(str\)/],
      [null, /returned None/], [7, /returned a number/], [[1, 2], /returned a list of 2 values/], [[1], /returned a list of 1 value\./], [{ message: answer }, /returned a dictionary/]
    ] as const) {
      expect(() => parseResult(wrong)).toThrow(says);
    }
  });

  it("records what each side saw, only after the answer", async () => {
    const game = createReplaceBundleGame({ state: fixed });
    const answer = await attack(game);
    const outcome = await game.finish(answer);
    const sent = outcome.queries.find((query) => query.method === "send_bundle")!;
    expect(sent.input).not.toContain(fixture.bob.bundle.IK_B);
    expect(JSON.stringify(outcome.queries)).not.toContain(fixture.bob.private.IK_B);
    expect(outcome.record).toEqual({
      exercise: "replace-bundle",
      alice_wrote: fixture.message,
      returned_hex: bytesToHex(utf8(fixture.message)),
      alice_accepted: true,
      message_matches: true,
      identity_check_refuses: true,
      IK_B_in_bundle: expect.stringMatching(/^[0-9a-f]{64}$/),
      IK_B_of_bob: fixture.bob.bundle.IK_B
    });
    const silent = await createReplaceBundleGame({ state: fixed }).finish(answer);
    expect(silent).toMatchObject({
      won: false,
      title: "Alice got no bundle",
      record: { alice_accepted: false, message_matches: true, identity_check_refuses: false, IK_B_in_bundle: null }
    });
    const passedOn = createReplaceBundleGame({ state: fixed });
    await methods(passedOn).send(bobBundle);
    expect(await passedOn.finish(utf8("no idea"))).toMatchObject({
      record: { alice_accepted: true, message_matches: false, identity_check_refuses: false, IK_B_in_bundle: fixture.bob.bundle.IK_B }
    });
  });

  it("signs only with the private key that the student passes in", async () => {
    const oracle = methods(createReplaceBundleGame({ state: fixed }));
    const signature = await oracle.sign(student.ikB.privateKey, student.spkB.publicKey);
    expect(xeddsaVerify(student.ikB.publicKey, student.spkB.publicKey, signature)).toBe(true);
    expect(xeddsaVerify(bob.ikB.publicKey, student.spkB.publicKey, signature)).toBe(false);
    expect(xeddsaVerify(bob.ikB.publicKey, student.spkB.publicKey, xeddsaSign(bob.ikB.privateKey, student.spkB.publicKey))).toBe(true);
  });
});
