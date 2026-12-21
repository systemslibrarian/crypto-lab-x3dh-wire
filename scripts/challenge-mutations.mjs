/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/replace-bundle.ts';
export const testFile = 'src/challenge/replace-bundle.test.ts';

const contract = 'pins the limits, the methods and the public values that info() gives';
const published = 'agrees with the values that the cryptography package and the standards give';
const attack = 'is won by replacing the whole bundle, and never by replacing a part of it';
const fresh = 'makes new keys, a new signature and a new message for every game';
const conditions = 'needs an accepted bundle, the exact message and a refusal by the identity check, each on its own';
const page = 'decides like the experiments on the page for the same keys';
const wrongKey = 'gives a wrong key an empty message, and Alice refuses unusable keys without ending the game';
const misuse = 'stops the game on a wrong type, a wrong length, a wrong entry or a missing value';
const limits = 'stops the game at the second bundle, at too many free calls and at an answer that is not bytes';
const words = 'names the first thing that went wrong in plain words';
const recorded = 'records what each side saw, only after the answer';
const signs = 'signs only with the private key that the student passes in';

const win = 'won: aliceAccepted && messageMatches && identityCheckRefuses';
const info = 'return { IK_B: ikBPub, SPK_B: spkBPub, OPK_B: opkBPub, signature: spkSignature };';
const reply = '? { accepted: true, IK_A: reply.ikAPub, EK_A: reply.ekAPub, iv: reply.iv, ciphertext: reply.ciphertext }';

export const mutations = [
  // The three parts of the win rule, each loosened on its own and each left out of the win.
  { name: 'a bundle that Alice refused counts as accepted', owner: conditions,
    before: 'const aliceAccepted = sent !== null && sent.reply.accepted;',
    after: 'const aliceAccepted = sent !== null;' },
  { name: 'any answer with the right length counts as the message', owner: conditions,
    before: 'const messageMatches = equalBytes(answer, new TextEncoder().encode(state.message));',
    after: 'const messageMatches = answer.length === new TextEncoder().encode(state.message).length;' },
  { name: 'the identity check refuses every bundle', owner: conditions,
    before: 'const identityCheckRefuses = sent !== null && !equalBytes(sent.bundle.ikBPub, state.bob.ikB.publicKey);',
    after: 'const identityCheckRefuses = sent !== null;' },
  { name: 'the identity check compares SPK_B and not IK_B', owner: page,
    before: 'const identityCheckRefuses = sent !== null && !equalBytes(sent.bundle.ikBPub, state.bob.ikB.publicKey);',
    after: 'const identityCheckRefuses = sent !== null && !equalBytes(sent.bundle.spkBPub, state.bob.spkB.publicKey);' },
  { name: 'the accepted bundle is dropped from the win', owner: conditions,
    before: win, after: 'won: messageMatches && identityCheckRefuses' },
  { name: 'the message is dropped from the win', owner: conditions,
    before: win, after: 'won: aliceAccepted && identityCheckRefuses' },
  { name: 'the identity check is dropped from the win', owner: conditions,
    before: win, after: 'won: aliceAccepted && messageMatches' },

  // What Alice does with a bundle.
  { name: 'Alice does not check the signature', owner: attack,
    before: 'if (!verifySpkSignature(bundle)) return',
    after: 'if (false && !verifySpkSignature(bundle)) return' },
  { name: 'an unusable public key ends the game', owner: wrongKey,
    before: 'return { accepted: false, reason: ZERO_REASON };',
    after: 'throw new Error(ZERO_REASON);' },
  { name: 'Alice encrypts with a key that everybody knows', owner: published,
    before: 'await encryptInitialMessage(await deriveX3dhSharedSecret(dhSet), state.message);',
    after: 'await encryptInitialMessage(dhSet.dh1.fill(0), state.message);' },
  { name: 'Alice uses the SPK_B of the bundle as OPK_B too', owner: attack,
    before: 'opkBPub: entry("OPK_B"),', after: 'opkBPub: entry("SPK_B"),' },

  // What is new in every game.
  { name: 'every game has the same message', owner: fresh,
    before: 'const code = crypto.getRandomValues(new Uint8Array(8));',
    after: 'const code = new Uint8Array(8);' },
  { name: 'the message is short enough to guess', owner: fresh,
    before: 'const code = crypto.getRandomValues(new Uint8Array(8));',
    after: 'const code = crypto.getRandomValues(new Uint8Array(1));' },
  { name: 'Bob has the same keys in every game', owner: fresh,
    before: 'bob: createBobState(),',
    after: 'bob: ((globalThis as { sameBob?: BobState }).sameBob ??= createBobState()),' },
  { name: 'Alice has the same keys in every game', owner: fresh,
    before: 'alice: createAliceState(),',
    after: 'alice: ((globalThis as { sameAlice?: AliceState }).sameAlice ??= createAliceState()),' },
  { name: 'all games share one state', owner: fresh,
    before: 'const state = options.state ?? newGameState();',
    after: 'const state = options.state ?? ((globalThis as { sameState?: GameState }).sameState ??= newGameState());' },
  { name: 'new_key_pair gives the same key every time', owner: fresh,
    before: 'const secret = randomMontgomerySecret();',
    after: 'const secret = new Uint8Array(KEY_BYTES).fill(8);' },

  // The numbers on the page, and that the limits are enforced.
  { name: 'the page allows a second bundle', owner: contract,
    before: 'export const SEND_LIMIT = 1;', after: 'export const SEND_LIMIT = 2;' },
  { name: 'the page allows more free calls', owner: contract,
    before: 'export const FREE_LIMIT = 60;', after: 'export const FREE_LIMIT = 61;' },
  { name: 'the page names a wrong message length', owner: contract,
    before: 'export const MESSAGE_BYTES = 50;', after: 'export const MESSAGE_BYTES = 49;' },
  { name: 'the bundle limit is not enforced', owner: limits,
    before: 'budget: SEND_LIMIT,', after: 'budget: SEND_LIMIT + 1,' },
  { name: 'the free call limit is not enforced', owner: limits,
    before: 'publicLimit: FREE_LIMIT,', after: 'publicLimit: FREE_LIMIT + 1,' },
  { name: 'sending a bundle is a free call', owner: limits,
    before: 'counted: true,', after: 'counted: false,' },

  // The values that info() and Alice give.
  { name: 'info() gives a wrong IK_B', owner: contract,
    before: info, after: info.replace('IK_B: ikBPub', 'IK_B: spkBPub') },
  { name: 'info() gives a wrong SPK_B', owner: contract,
    before: info, after: info.replace('SPK_B: spkBPub', 'SPK_B: opkBPub') },
  { name: 'info() gives a wrong OPK_B', owner: contract,
    before: info, after: info.replace('OPK_B: opkBPub', 'OPK_B: spkBPub') },
  { name: 'info() gives a wrong signature', owner: contract,
    before: info, after: info.replace('signature: spkSignature', 'signature: new Uint8Array(64)') },
  { name: 'info() gives away the private key of Bob', owner: contract,
    before: info, after: info.replace(' };', ', private: state.bob.ikB.privateKey };') },
  { name: 'Alice mixes up her two public keys', owner: contract,
    before: reply, after: reply.replace('IK_A: reply.ikAPub, EK_A: reply.ekAPub', 'IK_A: reply.ekAPub, EK_A: reply.ikAPub') },
  { name: 'Alice gives the message away', owner: contract,
    before: reply, after: reply.replace(' }', ', message: state.message }') },

  { name: 'a refusal gives the message away', owner: wrongKey,
    before: ': { accepted: false, reason: reply.reason };',
    after: ': { accepted: false, reason: reply.reason, message: state.message };' },

  // The free methods.
  { name: 'sign does not use the private key of the student', owner: signs,
    before: 'return xeddsaSign(readBytes(secret, "private_key", KEY_BYTES), readBytes(publicKey, "public_key", KEY_BYTES));',
    after: 'return xeddsaSign(randomMontgomerySecret(), readBytes(publicKey, "public_key", KEY_BYTES));' },
  { name: 'dh mixes up the private and the public key', owner: published,
    before: 'return x25519.getSharedSecret(privateBytes, publicBytes);',
    after: 'return x25519.getSharedSecret(publicBytes, privateBytes);' },
  { name: 'derive_sk leaves DH4 out', owner: published,
    before: 'return deriveX3dhSharedSecret({ dh1, dh2, dh3, dh4 });',
    after: 'return deriveX3dhSharedSecret({ dh1, dh2, dh3, dh4: null });' },
  { name: 'a wrong key ends the game', owner: wrongKey,
    before: 'return new Uint8Array(0); // AES-GCM refused: this key does not open this ciphertext.',
    after: 'throw new Error("this key does not open this ciphertext");' },

  // Wrong input must be an error, never a loss or a win.
  { name: 'keys of any length are accepted', owner: misuse,
    before: 'if (value instanceof Uint8Array && value.length === length) return value;',
    after: 'if (value instanceof Uint8Array) return value;' },
  { name: 'any number of arguments is accepted', owner: misuse,
    before: 'if (Array.isArray(argument) && argument.length === names.length) return argument;',
    after: 'if (Array.isArray(argument)) return argument;' },
  { name: 'a missing entry is not named', owner: misuse,
    before: 'if (missing.length > 0) throw', after: 'if (false && missing.length > 0) throw' },
  { name: 'an unknown entry is ignored', owner: misuse,
    before: 'if (unknown.length > 0) throw', after: 'if (false && unknown.length > 0) throw' },
  { name: 'a ciphertext without a full tag is accepted', owner: misuse,
    before: 'if (!(ciphertext instanceof Uint8Array) || ciphertext.length < TAG_BYTES) {',
    after: 'if (!(ciphertext instanceof Uint8Array)) {' },
  { name: 'text is quietly turned into bytes', owner: limits,
    before: 'if (raw instanceof Uint8Array) return raw;',
    after: 'if (typeof raw === "string") return new TextEncoder().encode(raw);\n  if (raw instanceof Uint8Array) return raw;' },

  // What the student is told after the game.
  { name: 'a wrong answer is explained as a win', owner: words,
    before: 'if (!result.messageMatches) {', after: 'if (false && !result.messageMatches) {' },
  { name: 'a bundle with the IK_B of Bob is explained as a win', owner: words,
    before: 'if (!result.identityCheckRefuses) {', after: 'if (false && !result.identityCheckRefuses) {' },
  { name: 'the record always says that Alice accepted', owner: recorded,
    before: 'alice_accepted: result.aliceAccepted,', after: 'alice_accepted: true,' },
  { name: 'the record always says that the message matches', owner: recorded,
    before: 'message_matches: result.messageMatches,', after: 'message_matches: true,' },
  { name: 'the record always says that the identity check refuses', owner: recorded,
    before: 'identity_check_refuses: result.identityCheckRefuses,', after: 'identity_check_refuses: true,' },
];
