import "crypto-lab-hidden-bit/experiments/style.css";
import { addNativeKitNotice } from "./native-kit-notice";
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace
} from "crypto-lab-hidden-bit/experiments";
import solution from "../python/solutions/replace_bundle.py?raw";
import starter from "../python/starters/replace_bundle.py?raw";
import { FREE_LIMIT, MESSAGE_BYTES, createReplaceBundleGame } from "./challenge/replace-bundle";

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = "async function attack() { return new Uint8Array(0); }";

const API_HINT =
  "def recover(oracle) -> bytes. The methods are info(), new_key_pair(), sign(private_key, public_key), send_bundle(bundle), dh(private_key, public_key), derive_sk(dh1, dh2, dh3, dh4) and decrypt(sk, iv, ciphertext). The text above says what each one gives you.";

export const replaceBundle: StudentExercise<Uint8Array> = {
  id: "x3dh-replace-bundle",
  label: "Read Alice’s first message",
  description:
    "The signature in a bundle proves that the owner of IK_B chose SPK_B. It does not prove that this owner is Bob.",
  inputHint: `Return the message as bytes, exactly as oracle.decrypt gives it to you. It is ${MESSAGE_BYTES} bytes of plain text, so you can print it and read it.`,
  apiHint: API_HINT,
  metric: {
    kind: "recovery",
    explanation:
      "Success is the share of fresh games you won. A game counts as won only when Alice accepts your bundle, you return exactly the message she wrote, and an Alice who compares IK_B with a copy she trusts would refuse the same bundle. The result is about this lab’s X3DH model with an Alice who leaves that comparison out. It says nothing about a real messenger."
  },
  card: {
    construction:
      "X3DH as on this page. Bob’s prekey bundle holds his identity key IK_B, his signed prekey SPK_B with a signature, and a one-time prekey OPK_B. Alice checks the signature with the IK_B that is in the same bundle. Then she computes four Diffie-Hellman (DH) values and the key SK, and encrypts her message with SK.",
    game:
      "You are the server. Bob left his bundle with you and went offline. Give Alice a bundle, take her answer, and return the text of her message. An identity check means that Alice compares the IK_B in the bundle with a copy she trusts. This page calls that copy a pin. The Alice in this game leaves the check out.",
    budget: `Alice asks for one bundle, so you can call oracle.send_bundle once per game. All other methods are free, up to ${FREE_LIMIT} calls per game. You get one answer per game.`,
    predict:
      "Before you run anything, decide how many of the four entries in Bob’s bundle you must replace to read the message.",
    notes: [
      'oracle.info() gives you the bundle that Bob left. It is a dictionary with four entries: "IK_B", "SPK_B" and "OPK_B" (32 bytes each) and "signature" (64 bytes).',
      'oracle.new_key_pair() gives you a new key pair of your own. It is a dictionary with the entries "private" and "public" (32 bytes each).',
      "oracle.sign(private_key, public_key) gives you a signature on a public key, made with a private key that you have.",
      'oracle.send_bundle(bundle) gives Alice a dictionary with the same four entries. Her answer is a dictionary too. If she accepts your bundle, "accepted" is True, "IK_A" and "EK_A" are her two public keys, and "iv" and "ciphertext" are her encrypted message. If she refuses it, "accepted" is False and "reason" says why.',
      "oracle.dh(private_key, public_key) gives you the DH value of two keys. oracle.derive_sk(dh1, dh2, dh3, dh4) gives you the key SK that belongs to four DH values.",
      'oracle.decrypt(sk, iv, ciphertext) gives you the message, or b"" when the key does not open it.',
      "Alice computes DH1 from IK_A and SPK_B, DH2 from EK_A and IK_B, DH3 from EK_A and SPK_B, and DH4 from EK_A and OPK_B. Panel 3 shows the other side when you choose “Bob’s view”. The prekey ids on the page are left out here, because they only tell Bob which private key to use."
    ],
    links: [
      { href: "https://signal.org/docs/specifications/x3dh/", label: "The X3DH specification" },
      { href: "https://doi.org/10.17487/RFC7748", label: "RFC 7748, section 6.1: both sides compute the same DH value" }
    ]
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: "Replace every key and take the place of Bob",
    prediction: "Every fresh game is won: 100% success.",
    explanation:
      "The program makes three key pairs, puts its own public keys in the bundle and signs SPK_B with its own identity key. Alice checks that signature with the IK_B in the same bundle, so it is valid. The program has the private keys that belong to this bundle, so it computes the same four DH values and the same SK as Alice. It never learns a private key of Alice or Bob, and it cannot sign as Bob. It must replace all four entries. If it keeps Bob’s OPK_B, for example, Alice still accepts the bundle, but the program cannot compute DH4. An Alice who compares IK_B with a copy she trusts sees a different key and stops before she writes anything."
  },
  createGame: () => createReplaceBundleGame()
};

export function mountX3dhChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add("student-workspace");
  const workspace = mountStudentWorkspace(panel, {
    exercises: [replaceBundle],
    kind: "Recover",
    level: "Intermediate",
    heading: "Challenge",
    kicker: "STUDENT-WRITTEN PYTHON",
    goal: "Replace Bob’s prekey bundle and read the first message that Alice writes to him.",
    intro:
      "You are the server that keeps Bob’s prekey bundle, the set of public keys that lets Alice write to Bob while he is offline. Alice checks the signature in the bundle, but she does not check whose identity key the bundle contains. The experiment “Replace whole bundle”, which you can unlock in Panel 5, runs this attack for you. Here you write the attack yourself in Python and measure how often it works.",
    rules:
      "Every game makes new keys for Alice and Bob and a new message. You win a game when Alice accepts your bundle, your program returns exactly the message she wrote, and an Alice who compares the identity key with a copy she trusts would refuse the same bundle. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.",
    runtimeHint:
      "Every game starts your program again from the beginning, with new keys and a new message. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.",
    traceHint:
      "This shows what your program sent and received, and what Alice did. The private keys of Alice and Bob are never shown to your program.",
    languages: ["python"],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Write down which entries of Bob’s bundle you think you must replace, and why.",
        "Run the starter without changing it. Alice accepts the bundle, but you cannot read her message. Explain who can.",
        "Replace SPK_B and the signature, and keep Bob’s IK_B. Explain why Alice refuses this bundle.",
        "Write the full attack and compare your measured success with your prediction.",
        "Name the one comparison that this Alice leaves out. Explain why a signature inside the bundle cannot take its place."
      ],
      handIn: "Hand in your program, the exported results and one or two sentences that answer the last step."
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: "x3dh-wire-python-kit.zip", label: "Download the Python kit" },
    exportFilename: "x3dh-wire-challenge.json"
  });
  addNativeKitNotice(panel);
  return workspace;
}
