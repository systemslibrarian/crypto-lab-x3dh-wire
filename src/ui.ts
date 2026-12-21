import {
  buildDemoState,
  bytesToHex,
  createAliceState,
  createBobState,
  DEFAULT_SCENARIO,
  X3DH_INFO_STRING,
  type AliceState,
  type BobState,
  type Scenario
} from "./x3dh";

type DemoData = Awaited<ReturnType<typeof buildDemoState>>;
type ProcessedDemoData = Extract<DemoData, { status: "processed" }>;

// ── Hex helpers ──────────────────────────────────────────────────────────
// A newcomer drowns in 64-char hex, so full values collapse to head…tail with
// a click-to-expand. The disclosure exposes the full value to assistive
// technology when it is shown.
let hexChipSequence = 0;
function shortHex(hex: string): string {
  if (hex.length <= 20) return hex;
  return `${hex.slice(0, 8)}…${hex.slice(-8)}`;
}

function hexChip(bytes: Uint8Array | null, owner: "alice" | "bob" | "pub", secret: boolean, label: string, byteType = secret ? "private key" : "public key"): string {
  if (!bytes) {
    return `<span class="hexchip hexchip--absent" data-owner="${owner}">— (omitted)</span>`;
  }
  const hex = bytesToHex(bytes);
  const kind = secret ? "private" : "public";
  const valueId = `hexchip-value-${++hexChipSequence}`;
  const short = shortHex(hex);
  const context = `${label}: ${byteType}, ${hex.length / 2} bytes.`;
  return `<button type="button" class="hexchip hexchip--${owner} hexchip--${kind}" data-full="${hex}" data-short="${short}" data-context="${context}" aria-label="${context} ${short}. Show full hex." aria-pressed="false"><span class="hexchip-dot" aria-hidden="true"></span><span class="hexchip-hex" id="${valueId}">${short}</span></button>`;
}

// ── Key/value rows ───────────────────────────────────────────────────────
// Every `.kv-grid` row is an `overflow-x: auto` scroll container: it holds
// 64-char hex and non-wrapping code tokens that scroll sideways rather than
// blow the grid out of the viewport. A region that scrolls has to be operable
// by keyboard, so each row carries `tabindex="0"` + `role="group"` + an
// `aria-label` naming what it contains — axe `scrollable-region-focusable`
// (serious), and the fleet rule in audits/_MASTER-TEMPLATE.md §4.2. Applied to
// every row, not just the ones that happen to overflow at today's viewport
// width, because which rows scroll shifts with content length and screen size.
function kvRow(label: string, value: string): string {
  return `<div role="group" tabindex="0" aria-label="${label}"><strong>${label}</strong>${value}</div>`;
}

// ── Glossary ─────────────────────────────────────────────────────────────
// First-use tooltips: a dotted term expands its one-line definition inline via
// a popover-like <button> with aria-describedby wiring for screen readers.
const GLOSSARY: Record<string, string> = {
  prekey:
    "A key pair Bob prepares in advance. He publishes the public half and keeps the private half so Alice can start a session while he is offline.",
  "signed prekey":
    "A medium-term prekey (SPK) signed under the bundle's identity key. Alice must independently verify that identity key belongs to Bob; a valid signature alone does not prove it.",
  "ephemeral key":
    "A single-use key (EK_A) Alice generates for this handshake. X3DH discards its private half after deriving the shared secret.",
  opk:
    "One-time prekey: Bob publishes the public half to the server, which assigns it at most once. Alice and Bob include DH4 when an OPK is available for the handshake.",
  "forward secrecy":
    "Forward secrecy protects past sessions against specified later key compromises. In X3DH, that protection depends on which prekeys were used and which private keys were deleted.",
  xeddsa:
    "Signal's scheme for making Ed25519-style signatures with an X25519 key, so ONE identity key can both do Diffie-Hellman and sign. X3DH requires it, and this demo implements it: SPK_B is signed with Bob's IK_B secret and verified against IK_B itself.",
  "associated data":
    "AD = Encode(IK_A) ‖ Encode(IK_B), which real X3DH supplies to the AEAD to authenticate the two encoded identity keys alongside the initial ciphertext. This demo omits AD — see the note on Panel 5.",
  "domain separator":
    "X3DH prefixes the concatenated DH outputs with 32 bytes of 0xFF for X25519 and 57 bytes for X448. This separates the HKDF input from XEdDSA’s internal hash inputs.",
  "info string":
    "X3DH asks each application to choose an ASCII info string. This lab uses 'WhisperText'. HKDF incorporates the string into key derivation so applications can separate their contexts."
};

// The suffix keeps every tooltip id unique across the DOCUMENT, not just
// within one template: "ephemeral key" is rendered by both the who-holds-what
// grid and Panel 2, and a repeated id referenced from aria-describedby is a
// WCAG 4.1.2 failure (axe: duplicate-id-aria). The counter never resets — ids
// change across re-renders, but each aria-describedby is emitted in the same
// template string as its target, so the pair always agrees.
let glossSeq = 0;

function term(text: string, key: string): string {
  const def = GLOSSARY[key.toLowerCase()];
  if (!def) return text;
  const id = `gloss-${key.toLowerCase().replace(/[^a-z]+/g, "-")}-${++glossSeq}`;
  return `<button type="button" class="gloss" aria-labelledby="${id}-term" aria-describedby="${id}"><span class="gloss-term" id="${id}-term">${text}</span><span class="gloss-pop" role="tooltip" id="${id}">${def}</span></button>`;
}

// ── Primitive chips ──────────────────────────────────────────────────────
function renderPrimitiveChips(): string {
  return `
    <ul class="primitive-chips" aria-label="Cryptographic primitives used">
      <li>X25519</li>
      <li>HKDF-SHA-256</li>
      <li>XEdDSA</li>
    </ul>
  `;
}

// ── Timeline strip (asynchrony) ──────────────────────────────────────────
// The whole reason X3DH exists: Bob is offline at first contact. This makes
// the three beats visible instead of merely asserting them.
function renderTimeline(activeBeat: 0 | 1 | 2): string {
  const beats = [
    { t: "t0", who: "Bob", state: "offline", text: "publishes prekey bundle to the server, then goes dark" },
    { t: "t1", who: "Alice", state: "online", text: "fetches the bundle and verifies the signed prekey before deriving SK" },
    { t: "t2", who: "Bob", state: "online", text: "comes online, derives SK from his side and checks the initial message" }
  ];
  return `
    <ol class="timeline" aria-label="Asynchronous handshake steps">
      ${beats
        .map((b, i) => {
          const cls = i === activeBeat ? "active" : i < activeBeat ? "done" : "";
          const bobOffline = (i === 0);
          return `<li class="tl-beat ${cls}" aria-current="${i === activeBeat ? "step" : "false"}">
            <span class="tl-dot" aria-hidden="true"></span>
            <span class="tl-t">${b.t}</span>
            <span class="tl-who tl-who--${bobOffline ? "offline" : b.state}">${b.who} ${bobOffline || b.state === "offline" ? "(offline)" : "(online)"}</span>
            <span class="tl-text">${b.text}</span>
          </li>`;
        })
        .join("")}
    </ol>
  `;
}

// ── Who-holds-what diagram ───────────────────────────────────────────────
// The central insight: Alice mixes HER privates with Bob's PUBLIC bundle; Bob
// later reconstructs the SAME secret from HIS privates + Alice's publics.
function renderHoldsWhat(data: DemoData): string {
  const b = data.bundle;
  return `
    <section class="holds panel-card" aria-labelledby="holds-heading">
      <h2 id="holds-heading">Who holds what</h2>
      <p class="holds-lead">
        Alice combines <strong>her own private keys</strong> with the
        <strong>public bundle</strong> fetched from the server. Bob later combines
        <strong>his private keys</strong> with the <strong>public keys</strong> Alice
        sent — different material on each side, converging on one secret only when the offered keys are Bob's.
        ${data.scenario.substituteBundle ? "Here the server substituted an attacker's complete bundle: Alice's DH values meet the attacker's, not Bob's." : ""}
      </p>
      <div class="holds-grid">
        <div class="holds-box holds-box--alice">
          <h3>Alice — initiator</h3>
          <p class="holds-tag">privates never leave her device</p>
          <dl class="holds-keys">
            <dt>IK_A <span class="keytag keytag--priv">private</span></dt>
            <dd>${hexChip(data.alice.ikA.privateKey, "alice", true, "Alice identity private key")}</dd>
            <dt>EK_A <span class="keytag keytag--priv">private</span> · ${term("ephemeral key", "ephemeral key")}</dt>
            <dd>${hexChip(data.alice.ekA.privateKey, "alice", true, "Alice ephemeral private key")}</dd>
          </dl>
        </div>

        <div class="holds-box holds-box--server">
          <h3>Server bundle <span class="keytag keytag--pub">public</span></h3>
          <p class="holds-tag">Public keys offered to Alice by the server</p>
          <dl class="holds-keys">
            <dt>IK_B</dt><dd>${hexChip(b.ikBPub, "pub", false, "Offered identity public key")}</dd>
            <dt>SPK_B · ${term("signed prekey", "signed prekey")}</dt><dd>${hexChip(b.spkBPub, "pub", false, "Offered signed prekey public")}</dd>
            <dt>OPK_B · ${term("OPK", "opk")}</dt><dd>${data.withOpk ? hexChip(b.opkBPub, "pub", false, "Offered one-time prekey public") : hexChip(null, "pub", false, "OPK")}</dd>
          </dl>
        </div>

        <div class="holds-box holds-box--bob">
          <h3>Bob — recipient</h3>
          <p class="holds-tag">reconstructs SK when he returns</p>
          <dl class="holds-keys">
            <dt>IK_B <span class="keytag keytag--priv">private</span></dt>
            <dd>${hexChip(data.bob.ikB.privateKey, "bob", true, "Bob identity private key")}</dd>
            <dt>SPK_B <span class="keytag keytag--priv">private</span></dt>
            <dd>${hexChip(data.bob.spkB.privateKey, "bob", true, "Bob signed prekey private")}</dd>
            <dt>OPK_B <span class="keytag keytag--priv">private</span></dt>
            <dd>${data.withOpk ? hexChip(data.bob.opkB.privateKey, "bob", true, "Bob one-time prekey private") : "No one-time prekey selected in this transcript."}</dd>
          </dl>
        </div>
      </div>
      <p class="holds-legend" aria-hidden="true">
        <span class="lg lg--alice">Alice</span>
        <span class="lg lg--bob">Bob</span>
        <span class="lg lg--pub">public</span>
        <span class="lg lg--priv">private</span>
      </p>
    </section>
  `;
}

// ── Interactive lab controls ─────────────────────────────────────────────
function renderControls(scenario: Scenario): string {
  const toggle = (key: keyof Scenario, on: boolean, label: string, desc: string) => `
    <button type="button" class="lab-toggle ${on ? "on" : ""}" data-scenario="${key}" aria-pressed="${on}">
      <span class="lab-toggle-label">${label}</span>
      <span class="lab-toggle-state">${on ? "ON" : "off"}</span>
      <span class="lab-toggle-desc">${desc}</span>
    </button>`;
  return `
    <section class="lab-controls panel-card" aria-labelledby="lab-heading">
      <h2 id="lab-heading">Break it yourself</h2>
      <p class="lab-lead">Changing a toggle recomputes the example with the same classroom key fixture, letting you vary one condition at a time. Regenerate all keys makes a new fixture.</p>
      <div class="lab-grid">
        <button type="button" class="lab-regen" id="lab-regenerate" aria-label="Regenerate all keys and re-run the handshake">↻ Regenerate all keys</button>
        ${toggle("tamperSpkSignature", scenario.tamperSpkSignature, "Tamper SPK signature", "flip a byte → XEdDSA verify fails")}
        ${toggle("substituteSpk", scenario.substituteSpk, "Relay swaps SPK_B", "attacker's prekey, signed by the attacker → rejected by IK_B")}
        ${toggle("substituteBundle", scenario.substituteBundle, "Replace whole bundle", "signature still valid; trusted Bob fingerprint differs")}
        ${toggle("dropOpk", scenario.dropOpk, "Drop one-time prekey", "omit DH4 → weaker forward secrecy, SK still forms")}
        ${toggle("corruptEkA", scenario.corruptEkA, "Corrupt EK_A byte on wire", "flip a byte → Bob's SK diverges, decrypt fails")}
      </div>
    </section>
  `;
}

// ── Status strip: live consequences ──────────────────────────────────────
function renderStatus(data: DemoData): string {
  if (data.status === "aborted") {
    return `<div class="status-strip" role="status" aria-live="polite" aria-label="Live handshake status">
      <span class="status-pill bad">✗ Signature INVALID</span>
      <span class="status-pill bad">Handshake aborted</span>
      <span class="status-pill bad">SK not derived</span>
      <span class="status-pill bad">Message not sent</span>
    </div>`;
  }
  const sig = data.signatureOk;
  const match = data.matchingSecrets;
  const decrypted = data.decryptedByBob !== null;
  const pill = (ok: boolean, okText: string, badText: string) =>
    `<span class="status-pill ${ok ? "ok" : "bad"}">${ok ? "✓ " + okText : "✗ " + badText}</span>`;
  return `
    <div class="status-strip" role="status" aria-live="polite" aria-label="Live handshake status">
      ${pill(sig, "Signature valid", "Signature INVALID")}
      ${pill(data.identityMatchesPin, "Trusted Bob key matches", "Trusted Bob key MISMATCH")}
      <span class="status-pill note">${data.withOpk ? "One-time prekey used (DH4)" : "No one-time prekey (DH4 omitted)"}</span>
      ${pill(match, "Alice SK = Bob SK", "SK MISMATCH")}
      ${pill(decrypted, "Bob decrypted", "Decrypt FAILED")}
      ${data.scenario.substituteBundle ? pill(data.decryptedByAttacker === null, "Attacker could not decrypt", "Attacker decrypted") : ""}
    </div>
  `;
}

// ── Panel 1: Key registry ────────────────────────────────────────────────
function renderPanel1(data: DemoData): string {
  return `
    <section class="panel-card">
      <h2>Panel 1: Key Registry — offered prekey bundle</h2>
      ${renderPrimitiveChips()}
      ${renderTimeline(0)}
      <p>
        Bob publishes a ${term("prekey", "prekey")} bundle to the server, then can go offline.
        Alice fetches an offered bundle and begins a session <em>asynchronously</em> — the whole point of X3DH.
      </p>
      <div class="kv-grid">
        ${kvRow("IK_B public (X25519)", hexChip(data.bundle.ikBPub, "pub", false, "IK_B public"))}
        ${kvRow("SPK_B public (X25519)", hexChip(data.bundle.spkBPub, "pub", false, "SPK_B public"))}
        ${kvRow("Offered signed prekey ID", `<code>${data.bundle.spkId}</code>`)}
        ${kvRow("OPK_B public (X25519)", data.withOpk ? hexChip(data.bundle.opkBPub, "pub", false, "OPK_B public") : hexChip(null, "pub", false, "OPK_B"))}
        ${data.withOpk ? kvRow("Offered one-time prekey ID", `<code>${data.bundle.opkId}</code>`) : ""}
        ${kvRow("SPK signature — Sig(IK_B, SPK_B)", hexChip(data.bundle.spkSignature, "bob", false, "SPK signature", "XEdDSA signature"))}
        ${kvRow("Verified against", `<code class="inline-code">IK_B public — no separate signing key</code>`)}
        ${kvRow("Signature verification", `<code class="verdict ${data.signatureOk ? "verdict--ok" : "verdict--bad"}">${data.signatureOk ? "valid" : data.spkSubstituted ? "INVALID — SPK_B is not signed by this IK_B" : "INVALID — tampered"}</code>`)}
        ${kvRow("Trusted Bob fingerprint (SHA-256 of IK_B)", `<code class="inline-code">${bytesToHex(data.pinnedFingerprint)}</code>`)}
        ${kvRow("Offered bundle fingerprint", `<code class="inline-code">${bytesToHex(data.offeredFingerprint)}</code>`)}
        ${kvRow("Compare with trusted pin", `<code class="verdict ${data.identityMatchesPin ? "verdict--ok" : "verdict--bad"}">${data.identityMatchesPin ? "match" : "MISMATCH — abort if pin is enforced"}</code>`)}
      </div>
      <p class="small-note" id="signed-prekey-encoding">
        <a href="https://signal.org/docs/specifications/x3dh/#publishing-keys" target="_blank" rel="noreferrer">X3DH §3.2</a>
        signs <code class="inline-code">Encode(SPK_B)</code> with the bundle’s identity key. This browser signs the
        32 raw X25519 public-key bytes shown above. The
        <a href="https://signal.org/docs/specifications/x3dh/#x3dh-parameters">encoding recommended in §2.1</a>
        puts a curve-identifying byte before those bytes. The verifier must use the same encoding as the signer.
        XEdDSA derives the signing public key from <code class="inline-code">IK_B</code> using
        <code class="inline-code">y = (u − 1)/(u + 1)</code>.
      </p>
      <p class="small-note small-note--caution">
        <strong>Read the guarantee precisely.</strong> A valid signature proves that <em>whoever holds the secret behind
        this IK_B</em> chose this SPK_B — so a relay that swaps in its own prekey is caught. It does <em>not</em> prove
        that IK_B is Bob's. No field inside a bundle can prove that: an attacker who replaces the entire bundle produces
        one that is internally consistent and verifies. Real deployments close that gap out of band, by having users
        compare identity-key fingerprints over an authenticated channel. Signal provides safety numbers for this purpose.
      </p>
      <p class="small-note small-note--caution">
        <strong>Trusted-reference teaching view:</strong> the pin verdict compares all 32 bytes of the offered identity key
        with Bob’s trusted identity key. The SHA-256 fingerprints above are summaries of those keys. Establish the trusted
        reference through an authenticated channel. Signal’s safety numbers use a separate encoding.
        ${data.scenario.substituteBundle ? "The valid-signature attack run below deliberately follows the unpinned path to show what a pin check would stop." : ""}
        See <a href="https://signal.org/docs/specifications/x3dh/#authentication" target="_blank" rel="noreferrer">X3DH §4.1</a>
        and <a href="https://signal.org/docs/specifications/x3dh/#identity-binding" target="_blank" rel="noreferrer">§4.8</a>.
      </p>
    </section>
  `;
}

// ── Panel 2: Alice initiates ─────────────────────────────────────────────
function renderPanel2(data: DemoData): string {
  return `
    <section class="panel-card">
      <h2>Panel 2: Alice Initiates</h2>
      ${renderPrimitiveChips()}
      ${renderTimeline(1)}
      <p>Alice already has her long-term identity key IK_A. She fetches the offered bundle while Bob is offline and verifies the signed prekey against the identity key in that bundle. A trusted comparison is needed to establish whose identity key she received. Then she creates a fresh ${term("ephemeral key", "ephemeral key")} EK_A for this handshake. The browser creates both example keys up front and keeps them fixed as you compare classroom scenarios. ${data.scenario.substituteBundle ? "This offered bundle belongs to an attacker, even though its signed prekey verifies against its own identity key." : ""}</p>
      <div class="kv-grid">
        ${kvRow("IK_A public", hexChip(data.alice.ikA.publicKey, "alice", false, "IK_A public"))}
        ${kvRow("EK_A public", hexChip(data.alice.ekA.publicKey, "alice", false, "EK_A public"))}
        ${kvRow("Fetched IK_B public", hexChip(data.bundle.ikBPub, "pub", false, "IK_B public"))}
        ${kvRow("Fetched SPK_B public", hexChip(data.bundle.spkBPub, "pub", false, "SPK_B public"))}
        ${kvRow("Fetched OPK_B public", data.withOpk ? hexChip(data.bundle.opkBPub, "pub", false, "OPK_B public") : hexChip(null, "pub", false, "OPK_B"))}
        ${kvRow("Fetched OPK id", `<code>${data.withOpk ? data.bundle.opkId : "— (none)"}</code>`)}
      </div>
    </section>
  `;
}

// ── Panel 3: Four DH ops with crossing diagram + view toggle ─────────────
type DhView = "alice" | "bob";
type Leg = 1 | 2 | 3 | 4;

// Each DH leg names the concrete key each side supplies. Alice's view puts HER
// private keys on the left and BOB's public keys on the right; Bob's view is the
// literal mirror — his private keys left, Alice's public keys right. The endpoint
// names below are what the crossing diagram anchors its lines to, so the drawn
// line for DHn always starts at its true left key and ends at its true right key.
function dhLegLabel(view: DhView, n: Leg): { left: string; right: string; label: string } {
  const A = {
    1: { left: "IK_A", right: "SPK_B", label: "mutual auth" },
    2: { left: "EK_A", right: "IK_B", label: "binds ephemeral → identity" },
    3: { left: "EK_A", right: "SPK_B", label: "forward secrecy" },
    4: { left: "EK_A", right: "OPK_B", label: "one-time forward secrecy" }
  } as const;
  const B = {
    1: { left: "SPK_B", right: "IK_A", label: "mutual auth" },
    2: { left: "IK_B", right: "EK_A", label: "binds ephemeral → identity" },
    3: { left: "SPK_B", right: "EK_A", label: "forward secrecy" },
    4: { left: "OPK_B", right: "EK_A", label: "one-time forward secrecy" }
  } as const;
  return view === "alice" ? A[n] : B[n];
}

// The colour of each DH line/label, keyed by leg so the SAME leg keeps the SAME
// colour across the viewpoint flip — that persistence is what makes the mirror
// legible: DH3 is teal on both sides, so you can watch one line re-anchor.
const LEG_CLASS: Record<Leg, string> = { 1: "1", 2: "2", 3: "3", 4: "4" };

// Ordered list of the UNIQUE key nodes in each column for a given view, so a key
// that participates in several DHs (EK_A in three of them) is drawn once and
// multiple lines fan out from the single node a learner can point at.
function crossNodes(view: DhView, withOpk: boolean): { left: string[]; right: string[] } {
  if (view === "alice") {
    return {
      left: ["IK_A", "EK_A"],
      right: withOpk ? ["SPK_B", "IK_B", "OPK_B"] : ["SPK_B", "IK_B"]
    };
  }
  return {
    left: withOpk ? ["SPK_B", "IK_B", "OPK_B"] : ["SPK_B", "IK_B"],
    right: ["IK_A", "EK_A"]
  };
}

// Vertical centre (0..100) of node i of a column of n evenly-spaced nodes.
function nodeY(index: number, count: number): number {
  const band = 100 / count;
  return band * index + band / 2;
}

function ownerClassOf(name: string): "alice" | "bob" | "pub" {
  if (name === "IK_A" || name === "EK_A") return "alice";
  return "pub"; // Bob's bundle keys are the public material on the wire
}

function renderCrossing(withOpk: boolean, view: DhView): string {
  const legs: Leg[] = withOpk ? [1, 2, 3, 4] : [1, 2, 3];
  const { left, right } = crossNodes(view, withOpk);
  const leftTitle = view === "alice" ? "Alice's privates" : "Bob's privates";
  const rightTitle = view === "alice" ? "Bob's publics" : "Alice's publics";
  const leftOwner = view === "alice" ? "alice" : "pub";
  const rightOwner = view === "alice" ? "pub" : "alice";

  const leftIndex = (name: string) => left.indexOf(name);
  const rightIndex = (name: string) => right.indexOf(name);

  const lines = legs
    .map((n) => {
      const leg = dhLegLabel(view, n);
      const y1 = nodeY(leftIndex(leg.left), left.length);
      const y2 = nodeY(rightIndex(leg.right), right.length);
      // Anchor a hair inside the node columns (x 8 → 92) so the line visibly
      // touches each labelled node rather than the card edge.
      return `<line class="cross-line cross-line--${LEG_CLASS[n]}" data-leg="${n}" x1="8" y1="${y1}" x2="92" y2="${y2}"><title>DH${n}: ${leg.left} × ${leg.right}</title></line>`;
    })
    .join("");

  const col = (names: string[]) =>
    names
      .map((name, i) => {
        const y = nodeY(i, names.length);
        return `<span class="cross-node cross-node--${ownerClassOf(name)}" data-key="${name}" style="top:${y}%">${name}</span>`;
      })
      .join("");

  return `
    <div class="cross" data-view="${view}">
      <div class="cross-headrow">
        <span class="cross-head cross-head--${leftOwner}">${leftTitle}</span>
        <span class="cross-head cross-head--${rightOwner}">${rightTitle}</span>
      </div>
      <div class="cross-stage">
        <div class="cross-nodecol cross-nodecol--left">${col(left)}</div>
        <svg class="cross-svg" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">${lines}</svg>
        <div class="cross-nodecol cross-nodecol--right">${col(right)}</div>
      </div>
      <ul class="cross-labels">
        ${legs
          .map((n) => {
            const leg = dhLegLabel(view, n);
            return `<li class="cross-label cross-label--${LEG_CLASS[n]}"><b>DH${n}</b> <span class="cross-label-pair">${leg.left} × ${leg.right}</span></li>`;
          })
          .join("")}
      </ul>
    </div>
  `;
}

// Naming note for this widget and the Panel 4 figure: a bare <div> maps to the
// `generic` role, which PROHIBITS aria-label/aria-labelledby — the label is
// silently discarded (axe: aria-prohibited-attr, surfaced only in its
// `incomplete` bucket). Each labelled <div> therefore carries role="group".
//
// The one idea that makes X3DH click: DH(a, B) = DH(b, A) because both equal the
// point g^(ab)=g^(ba). We take ONE real leg (DH2: EK_A × IK_B) and show Alice's
// computation (her EK_A private × Bob's IK_B public) beside Bob's (his IK_B
// private × Alice's EK_A public), then reveal that the two 32-byte outputs are
// byte-for-byte identical. The bytes come straight from the live DH sets — if
// they ever differed, the highlight would show it honestly.
function renderCommutativity(data: ProcessedDemoData): string {
  const aliceOut = data.aliceDh.dh2; // DH(EK_A_priv, IK_B_pub)
  const bobOut = data.bobDh.dh2; // DH(IK_B_priv, EK_A_pub)
  const aliceHex = bytesToHex(aliceOut);
  const bobHex = bytesToHex(bobOut);
  const identical = equalBytesHex(aliceHex, bobHex);
  return `
    <div class="commute" role="group" aria-labelledby="commute-heading">
      <h3 id="commute-heading" class="commute-h">When do two different computations agree?</h3>
      <p class="commute-lead">
        Take one pair — <b>DH2</b>. With matching peer keys, Alice and Bob feed
        <em>opposite</em> inputs into X25519 and get the same 32 bytes.
        Alice pairs her ephemeral private key with Bob’s identity public key.
        Bob pairs his identity private key with Alice’s ephemeral public key.
        Alice’s long-term identity key enters at DH1.
        If either public key differs from the one its owner generated for this pair, the inputs no longer correspond.
        In elliptic-curve notation, both sides obtain the same point because <code class="inline-code">[a]([b]P) = [b]([a]P)</code>.
        X25519 returns its encoded <i>u</i>-coordinate.
      </p>
      <div class="commute-grid">
        <div class="commute-side commute-side--alice">
          <span class="commute-who">Alice computes</span>
          <code class="commute-expr">DH( EK_A<sub>priv</sub> , IK_B<sub>pub</sub> )</code>
          <span class="commute-arrow" aria-hidden="true">↓ X25519</span>
          <code class="commute-out" tabindex="0" role="region" aria-label="Alice's DH2 output, 32 bytes">${aliceHex}</code>
        </div>
        <div class="commute-side commute-side--bob">
          <span class="commute-who">Bob computes</span>
          <code class="commute-expr">DH( IK_B<sub>priv</sub> , EK_A<sub>pub</sub> )</code>
          <span class="commute-arrow" aria-hidden="true">↓ X25519</span>
          <code class="commute-out" tabindex="0" role="region" aria-label="Bob's DH2 output, 32 bytes">${bobHex}</code>
        </div>
      </div>
      <p class="commute-verdict ${identical ? "commute-verdict--same" : "commute-verdict--diff"}">
        ${identical
          ? "✓ Identical — byte for byte. Opposite inputs, one shared point."
          : "✗ These differ (a break-it toggle changed one side's input)."}
      </p>
      <button type="button" class="commute-regen" id="commute-regenerate" aria-label="Regenerate keys and recompute both sides">↻ New keys — watch it hold again</button>
    </div>
  `;
}

function equalBytesHex(a: string, b: string): boolean {
  return a.length === b.length && a === b;
}

function renderPanel3(data: ProcessedDemoData, view: DhView): string {
  const rows: { n: 1 | 2 | 3 | 4; formA: string; formB: string; why: string; threat: string; dh: Uint8Array | null }[] = [
    { n: 1, formA: "DH(IK_A, SPK_B)", formB: "DH(SPK_B, IK_A)", why: "authentication depends on the offered identity key", threat: "Alice's long-term identity IK_A contributes to DH1 with the offered signed prekey. The SPK signature binds that prekey to the offered IK_B, but Alice only knows IK_B belongs to Bob after an authenticated comparison. A self-consistent attacker bundle passes signature verification and redirects the exchange to its owner.", dh: data.aliceDh.dh1 },
    { n: 2, formA: "DH(EK_A, IK_B)", formB: "DH(IK_B, EK_A)", why: "binds Alice's ephemeral to the offered identity key", threat: "Alice's fresh ephemeral is mixed with the identity key in the offered bundle. It belongs to Bob only if that key was independently authenticated. Under whole-bundle substitution the attacker holds its private half and Bob does not.", dh: data.aliceDh.dh2 },
    { n: 3, formA: "DH(EK_A, SPK_B)", formB: "DH(SPK_B, EK_A)", why: "fresh ephemeral contribution toward forward secrecy", threat: "DH3 combines Alice's single-use ephemeral key with Bob's signed prekey. Without a one-time prekey, forward secrecy against compromise of Bob’s identity key and the signed prekey used depends on deleting that signed prekey’s private half.", dh: data.aliceDh.dh3 },
    { n: 4, formA: "DH(EK_A, OPK_B)", formB: "DH(OPK_B, EK_A)", why: "one-time prekey component adding one-time forward secrecy", threat: "DH4 uses Bob’s one-time prekey. In the protocol, Bob deletes its private half after successful decryption. Under X3DH §4.6, deletion protects the earlier shared secret if Bob’s identity and signed-prekey secrets are compromised later.", dh: data.aliceDh.dh4 }
  ];
  const visible = data.withOpk ? rows : rows.slice(0, 3);
  return `
    <section class="panel-card">
      <h2>Panel 3: ${data.withOpk ? "Four" : "Three"} DH Operations</h2>
      ${renderPrimitiveChips()}
      <p>${data.withOpk ? "Four" : "Three"} X25519 Diffie-Hellman terms are computed from the two sides' keys. Each line connects the selected side's private key to the public key it uses. Alice uses keys from the offered bundle. Bob uses keys from the received initial message. ${data.scenario.substituteBundle ? "Alice is using a different bundle from Bob’s." : ""} ${data.scenario.corruptEkA ? "Bob received a different ephemeral public key from the one Alice generated." : ""}</p>
      <p id="dh-authentication">DH1 and DH2 contribute to mutual authentication together. Establish whose identity keys you are using through a trusted comparison. See <a href="https://signal.org/docs/specifications/x3dh/#sending-the-initial-message">X3DH §3.3</a> and <a href="https://signal.org/docs/specifications/x3dh/#authentication">§4.1</a>.</p>
      <p>The formulas follow the selected viewpoint. The byte chips in the term list show Alice’s measurements in both views. The DH2 comparison labels each side’s measurement separately.</p>
      <div class="view-toggle" role="group" aria-label="Diagram viewpoint">
        <button type="button" class="view-btn ${view === "alice" ? "active" : ""}" data-view="alice" aria-pressed="${view === "alice"}">Alice's view</button>
        <button type="button" class="view-btn ${view === "bob" ? "active" : ""}" data-view="bob" aria-pressed="${view === "bob"}">Bob's view</button>
      </div>
      ${renderCrossing(data.withOpk, view)}
      ${renderCommutativity(data)}
      <div class="dh-list">
        ${visible
          .map(
            (r) => `
          <article class="dh-item dh-item--${r.n}">
            <h3>DH${r.n} = ${view === "alice" ? r.formA : r.formB}</h3>
            <p>${r.why}.</p>
            <details class="dh-threat">
              <summary>What it defends against</summary>
              <p>${r.threat}</p>
            </details>
            ${hexChip(r.dh, "alice", false, `Alice’s DH${r.n} output`, "shared DH output")}
          </article>`
          )
          .join("")}
        ${!data.withOpk ? `<article class="dh-item dh-item--absent"><h3>DH4 — omitted</h3><p>No one-time prekey this session, so DH4 is dropped. The secret still forms from DH1–DH3; it just loses the extra one-time forward-secrecy term.</p></article>` : ""}
      </div>
    </section>
  `;
}

// The X3DH key material KM concatenates the DH blocks. HKDF receives F ‖ KM. This
// makes that concrete: each colored DH chip is a 32-byte block; on entry they
// slide into a single contiguous KM strip (with its true byte length shown),
// which then feeds one HKDF box that emits the 32-byte SK. Reusing the owner
// colors keeps every DHn region identifiable inside the assembled KM.
function renderConvergence(legs: Leg[], skHex: string): string {
  const kmBytes = legs.length * 32;
  const inputBytes = 32 + kmBytes;
  const skShort = `${skHex.slice(0, 8)}…${skHex.slice(-8)}`;
  const fBlock = `<span class="km-block km-block--f" style="--i:0"><span class="km-block-label">F</span><span class="km-block-bytes">32 B · 0xFF…</span></span>`;
  const dhBlocks = legs
    .map(
      (n, idx) =>
        `<span class="km-block km-block--${LEG_CLASS[n]}" style="--i:${idx + 1}"><span class="km-block-label">DH${n}</span><span class="km-block-bytes">32 B</span></span>`
    )
    .join("");
  return `
    <div class="converge2" role="group" aria-label="How the shared secret is assembled from concatenated DH outputs">
      <p class="converge2-cap">
        <b>Step 1 — concatenate.</b> The ${legs.length} DH outputs form <code class="inline-code">KM</code> (${kmBytes} bytes).
        Prepending the 32-byte domain separator <b>F</b> gives an HKDF input of ${inputBytes} bytes:
      </p>
      <div class="km-strip" role="img" aria-label="HKDF input: F followed by ${legs.length} DH outputs, ${inputBytes} bytes total">
        ${fBlock}${dhBlocks}
        <span class="km-len">= ${inputBytes} bytes</span>
      </div>
      <div class="converge2-flow" aria-hidden="true">
        <span class="km-arrow">↓ feed F ‖ KM into HKDF</span>
      </div>
      <p class="converge2-cap">
        <b>Step 2 — derive.</b> HKDF-SHA-256 extracts and expands those ${inputBytes} bytes
        into exactly 32 bytes of session key:
      </p>
      <div class="km-hkdf-row">
        <span class="hkdf-box hkdf-box--anim">HKDF-SHA-256</span>
        <span class="km-out-arrow" aria-hidden="true">→</span>
        <span class="km-sk"><span class="km-sk-label">SK</span><code class="km-sk-hex">${skShort}</code><span class="km-sk-bytes">32 B</span></span>
      </div>
      <p class="small-note converge2-note">The 32-byte shared secret is the output of HKDF-SHA-256. Here the salt is 32 zero bytes, as specified for SHA-256 in X3DH, and the lab selects the application info string.</p>
    </div>
  `;
}

// ── Panel 4: Convergence into HKDF ───────────────────────────────────────
function renderPanel4(data: ProcessedDemoData): string {
  const legs: (1 | 2 | 3 | 4)[] = data.withOpk ? [1, 2, 3, 4] : [1, 2, 3];
  const aliceHex = bytesToHex(data.aliceSk);
  const bobHex = bytesToHex(data.bobSk);
  const match = data.matchingSecrets;

  // Byte-level diff so an expert can see WHERE tampered inputs made them differ.
  const diff = (() => {
    if (match) return "";
    const a = aliceHex;
    const b = bobHex;
    const len = Math.max(a.length, b.length);
    let out = "";
    for (let i = 0; i < len; i += 2) {
      const pa = a.slice(i, i + 2);
      const pb = b.slice(i, i + 2);
      out += pa === pb ? `<span>${pa}</span>` : `<span class="diff-byte">${pa || "··"}</span>`;
    }
    return `<div class="sk-diff"><span class="sk-diff-label">Diff (Alice vs Bob, red = differing byte):</span><code class="sk-diff-code" tabindex="0" role="region" aria-label="Byte diff of the two shared secrets">${out}</code></div>`;
  })();

  return `
    <section class="panel-card">
      <h2>Panel 4: KDF → Shared Secret</h2>
      ${renderPrimitiveChips()}
      ${renderTimeline(2)}
      <p>
        X3DH forms <code class="inline-code">KM = DH1 ‖ DH2 ‖ DH3${data.withOpk ? " ‖ DH4" : ""}</code>. HKDF-SHA-256 takes <code class="inline-code">F ‖ KM</code> as input.
        <strong>F</strong> is 32 bytes of 0xFF — the ${term("domain separator", "domain separator")}. The ${term("info string", "info string")}
        <code class="inline-code">"${X3DH_INFO_STRING}"</code> binds the output to this application.
      </p>

      ${renderConvergence(legs, aliceHex)}

      <div class="sk-compare ${match ? "sk-compare--match" : "sk-compare--mismatch"}">
        <div class="sk-row">
          <span class="sk-label sk-label--alice">Alice SK</span>
          <code class="sk-hex" tabindex="0" role="region" aria-label="Alice derived shared secret">${aliceHex}</code>
        </div>
        <div class="sk-verdict">${match ? "▲ byte-for-byte identical ▼" : "✗ secrets differ — see diff below"}</div>
        <div class="sk-row">
          <span class="sk-label sk-label--bob">Bob SK</span>
          <code class="sk-hex" tabindex="0" role="region" aria-label="Bob derived shared secret">${bobHex}</code>
        </div>
      </div>
      ${diff}
      ${data.scenario.substituteBundle ? `<p class="small-note small-note--caution">Alice and the attacker's derived secrets match: <strong>${data.attackerSk !== null && bytesToHex(data.attackerSk) === aliceHex ? "yes" : "no"}</strong>. Bob's differs. A trusted identity pin would have stopped Alice before this unpinned teaching continuation.</p>` : ""}
      <p class="small-note">
        Signal X3DH specification: <a href="https://signal.org/docs/specifications/x3dh/" target="_blank" rel="noreferrer">signal.org/docs/specifications/x3dh</a>
      </p>
    </section>
  `;
}

// ── Panel 5: Handoff ─────────────────────────────────────────────────────
function renderPanel5(data: ProcessedDemoData): string {
  const ok = data.decryptedByBob !== null;
  return `
    <section class="panel-card">
      <h2>Panel 5: Handoff to Double Ratchet</h2>
      ${renderPrimitiveChips()}
      <p>
        In this abbreviated teaching view, Alice’s initial message identifies the signed prekey and includes a one-time prekey identifier only if she used one. Bob uses these identifiers to select the corresponding private keys in X3DH. The browser displays classroom identifiers and uses a single key fixture.
        Bob reconstructs SK from his side. The result below reports whether authenticated decryption of this initial message succeeded.
      </p>
      <div class="kv-grid">
        ${kvRow("Header: EK_A public", hexChip(data.initialMessage.ekAPub, "alice", false, "EK_A on wire"))}
        ${kvRow("Header: IK_A public", hexChip(data.initialMessage.ikAPub, "alice", false, "IK_A on wire"))}
        ${kvRow("Header: SPK_B id", `<code>${data.initialMessage.spkId}</code>`)}
        ${data.initialMessage.opkId === null ? "" : kvRow("Header: OPK_B id", `<code>${data.initialMessage.opkId}</code>`)}
        ${kvRow("AES-GCM IV", hexChip(data.initialMessage.iv, "pub", false, "AES-GCM IV", "nonce"))}
        ${kvRow("First encrypted message: ciphertext and tag", hexChip(data.initialMessage.ciphertext, "pub", false, "Ciphertext", "encrypted message followed by a 16-byte authentication tag"))}
        ${kvRow("Bob decrypts", `<code class="verdict ${ok ? "verdict--ok" : "verdict--bad"}">${ok ? data.decryptedByBob : "✗ authenticated decryption failed"}</code>`)}
        ${data.scenario.substituteBundle ? kvRow("Attacker decrypts (unpinned path)", `<code class="verdict ${data.decryptedByAttacker !== null ? "verdict--bad" : "verdict--ok"}">${data.decryptedByAttacker ?? "✗ authentication failed"}</code>`) : ""}
      </div>
      <p class="small-note small-note--caution">
        <strong>Documented omission: no associated data.</strong> Real X3DH computes
        ${term("AD", "associated data")} <code class="inline-code">= Encode(IK_A) ‖ Encode(IK_B)</code> and passes it to the
        AEAD as associated data (<a href="https://signal.org/docs/specifications/x3dh/#sending-the-initial-message" target="_blank" rel="noreferrer">X3DH §3.3</a>).
        This demo calls AES-GCM with <em>no</em> AD field at all, so the ciphertext here is authenticated under the derived
        key, without the spec’s explicit AEAD binding to the two encoded identity keys.
        <a href="https://signal.org/docs/specifications/x3dh/#protocol-replay" target="_blank" rel="noreferrer">Replay is a separate issue</a>:
        X3DH can accept a replay under the same identities when no one-time prekey was used, even with AD. A replay that is accepted can make Bob derive the same SK again. <a href="https://signal.org/docs/specifications/x3dh/#replay-and-key-reuse" target="_blank" rel="noreferrer">X3DH §4.3</a> requires the follow-on protocol to randomize Bob’s encryption key before he sends encrypted data.
      </p>
      <p class="small-note" id="prekey-lifecycle">
        <strong>Prekey lifecycle:</strong>
        ${data.withOpk
          ? "The server removes the public one-time prekey when it hands it out. Bob keeps the matching private key until he successfully decrypts the initial message."
          : "There is no one-time prekey to consume in this handshake."}
        ${data.withOpk
          ? "This transcript used a one-time prekey. In X3DH, after Bob deletes its private key following successful decryption, someone who later obtains both Bob’s identity private key and this signed prekey’s private key would still lack the input for DH4. The earlier shared secret stays protected against that key compromise."
          : "This transcript used no one-time prekey. A later compromise of Bob’s identity private key and this signed prekey’s private key can expose the initial secret while Bob still holds the signed prekey’s private key."}
        Rotating signed prekeys limits that exposure once Bob deletes the old private key.
        This browser shows one initial message. It does not maintain a prekey inventory, delete a used key, or test replay handling.
        See <a href="https://signal.org/docs/specifications/x3dh/#sending-the-initial-message">X3DH §3.3</a>,
        <a href="https://signal.org/docs/specifications/x3dh/#receiving-the-initial-message">X3DH §3.4</a>
        and <a href="https://signal.org/docs/specifications/x3dh/#key-compromise">X3DH §4.6</a>.
      </p>
      <p class="bridge-text">
        ${ok ? "A successful X3DH shared secret can initialize a Double Ratchet. Bob starts with SK as his root key. Alice mixes SK with a fresh Diffie–Hellman result to derive her initial root and sending chain keys." : "Bob could not authenticate this first message, so this run has no successful handoff."}
        This panel ends before the ratchet runs. See <a href="https://signal.org/docs/specifications/doubleratchet/#initialization" target="_blank" rel="noreferrer">Double Ratchet §3.3</a> and <a href="https://github.com/systemslibrarian/crypto-lab-ratchet-wire" target="_blank" rel="noreferrer">Ratchet Wire</a>.
      </p>
    </section>
  `;
}

const PANEL_LABELS = [
  "Key Registry",
  "Alice Initiates",
  "Diffie–Hellman Operations",
  "KDF + Shared Secret",
  "Handoff to Double Ratchet"
];

// ── App-level render state ───────────────────────────────────────────────
type LabState = {
  scenario: Scenario;
  seed: { bob: BobState; alice: AliceState; attacker: BobState };
  panelIndex: number;
  dhView: DhView;
  // The final panel offers the option to reveal the experiment controls.
  experimentsUnlocked: boolean;
};

function renderPanel(data: DemoData, state: LabState): string {
  if (data.status === "aborted") {
    return `${renderPanel1(data)}
      <section class="panel-card" aria-labelledby="abort-heading">
        <h2 id="abort-heading">Handshake aborted</h2>
        <p>Alice rejected the signed-prekey signature before any DH computation,
        key derivation or initial message. No session key or ciphertext was produced.</p>
        <p><a href="https://signal.org/docs/specifications/x3dh/#sending-the-initial-message"
          target="_blank" rel="noreferrer">Signal X3DH §3.3 requires this abort</a>.
        Turn off the invalid-signature experiment to try a valid bundle.</p>
      </section>`;
  }
  switch (state.panelIndex) {
    case 0:
      return renderPanel1(data);
    case 1:
      return renderPanel2(data);
    case 2:
      return renderPanel3(data, state.dhView);
    case 3:
      return renderPanel4(data);
    default:
      return renderPanel5(data);
  }
}

function renderStaticSections(): string {
  return `
    <section class="why-matters panel-card" aria-labelledby="why-heading">
      <h2 id="why-heading">Why this matters</h2>
      <p><strong>Asynchronous messaging:</strong> Alice can start a secure session while Bob is offline by using Bob's prekey bundle.</p>
      <p><strong>Offline recipients:</strong> Bob publishes a signed public prekey ahead of time and can supply optional public one-time prekeys, enabling first-contact encryption.</p>
      <p><strong>Forward secrecy from first message:</strong> ephemeral keys and consumed OPKs reduce damage from future key compromise.</p>
    </section>

    <nav class="links-row" aria-label="Related demos and resources">
      <a class="badge" href="https://github.com/systemslibrarian/crypto-lab-ratchet-wire" target="_blank" rel="noreferrer">Related: crypto-lab-ratchet-wire</a>
      <a class="badge" href="https://github.com/systemslibrarian/crypto-compare" target="_blank" rel="noreferrer">Category: crypto-compare Key Agreement</a>
      <a class="badge" href="https://github.com/systemslibrarian/crypto-lab" target="_blank" rel="noreferrer">crypto-lab landing page</a>
      <a class="badge" href="https://github.com/systemslibrarian/crypto-lab-x3dh-wire" target="_blank" rel="noreferrer">GitHub: crypto-lab-x3dh-wire</a>
    </nav>
  `;
}

// Opening the final panel enables the invitation to reveal the experiments.
function renderExperimentGate(state: LabState, atLastPanel: boolean): string {
  if (state.experimentsUnlocked) return "";
  const ready = atLastPanel;
  return `
    <section class="exp-gate ${ready ? "exp-gate--ready" : "exp-gate--waiting"}" aria-labelledby="exp-gate-heading">
      <h2 id="exp-gate-heading">${ready ? "Now try breaking it" : "Break-it experiments — locked"}</h2>
      <p class="exp-gate-lead">${
        ready
          ? "You're at the final panel. If you jumped here, the earlier panels show how Alice and Bob computed the shared secret. You can now unlock the experiments."
          : "The earlier panels show how Alice and Bob build a shared secret. Open the final panel to make the experiments available."
      }</p>
      <button type="button" id="unlock-experiments" class="exp-gate-btn" ${ready ? "" : "disabled"} aria-label="Unlock the break-it experiments">
        ${ready ? "↯ Unlock break-it experiments" : "Reach Panel 5 to unlock"}
      </button>
    </section>
  `;
}

function renderAppShell(data: DemoData, state: LabState): string {
  const panelIndex = state.panelIndex;
  const atLastPanel = panelIndex === PANEL_LABELS.length - 1;
  return `
    <main id="main-content" class="app-shell" aria-label="X3DH Protocol Demo">
      <header class="cl-hero">
        <!-- role="note", not the aside's implicit "complementary": this hero
             lives INSIDE <main>, and a complementary landmark nested in another
             landmark fails axe's landmark-complementary-is-top-level. -->
        <div class="cl-hero-main">
          <h1 class="cl-hero-title">X3DH</h1>
          <p class="cl-hero-sub">Extended Triple Diffie-Hellman · X25519 + HKDF</p>
          <p class="cl-hero-desc">Derives a shared secret from an offline prekey bundle using three X25519 DH terms, plus a fourth when a one-time prekey is available. Check whose identity key the bundle belongs to before trusting the session.</p>
        </div>
        <aside class="cl-hero-why" role="note" aria-label="Why it matters">
          <span class="cl-hero-why-label">WHY IT MATTERS</span>
          <p class="cl-hero-why-text">Secure messengers must let people start a conversation without both parties being online at once. X3DH is the classical foundation of Signal’s asynchronous session setup, and its forward secrecy limits the damage if a key is later stolen.</p>
        </aside>
      </header>
      <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>

      <p class="guide-lead">Historical scope: Signal announced <a href="https://signal.org/blog/pqxdh/">PQXDH on September 19, 2023</a> for session setup, then <a href="https://signal.org/blog/spqr/">SPQR / Triple Ratchet on October 2, 2025</a> for continuing post-quantum ratcheting. This is the classical X3DH lesson. Quantum computers exist today. A fault-tolerant machine can still be too small or slow for Q-Day, when it could compromise an exchange like X25519 at real key sizes. Explore <a href="https://systemslibrarian.github.io/crypto-lab-pqxdh-wire/">PQXDH Wire</a> and <a href="https://systemslibrarian.github.io/crypto-lab-ratchet-wire/">Ratchet Wire</a>; the latter’s ML-KEM setup plus classical Double Ratchet is not SPQR. Announcement dates do not imply every session or adopter switched that day.</p>
      <p class="guide-lead" id="research-update">Research update (15 November 2026):
        <a href="https://www.usenix.org/conference/usenixsecurity26/presentation/truong">Truong, Terzo and Paterson (USENIX Security 2026)</a>
        report that affected recipients saw a safety-number-change alert in the one-to-one incident they studied.
        Comparing the displayed safety numbers in that case still showed a match.
        Signal patched the reported issue. The example concerns how the application binds a session to an identity.
        In Panel 1, the classroom pin compares the complete offered and trusted X25519 identity keys. The displayed SHA-256 fingerprints summarize those keys.
      </p>
      <p class="guide-lead">Follow the five panels in order — each shows the real bytes at that step. Bob is offline until the last beat; watch Alice derive a shared secret he can later reconstruct.</p>

      ${renderHoldsWhat(data)}

      <nav class="stepper" aria-label="Protocol step selector">
        ${PANEL_LABELS.map((label, idx) => {
          const current = idx === panelIndex;
          return `<button class="step-btn ${current ? "active" : ""}" data-step="${idx}" aria-label="Panel ${idx + 1}: ${label}" aria-current="${current ? "step" : "false"}" ${data.status === "aborted" && idx > 0 ? "disabled" : ""}>Panel ${idx + 1}</button>`;
        }).join("")}
      </nav>

      <section id="panel-host" tabindex="-1" role="region" aria-label="Step ${panelIndex + 1} of ${PANEL_LABELS.length}: ${PANEL_LABELS[panelIndex]}">${renderPanel(data, state)}</section>

      <div class="walkthrough-controls" role="group" aria-label="Panel navigation">
        <button id="prev-panel" type="button" aria-label="Previous panel" ${panelIndex === 0 ? "disabled" : ""}>Previous</button>
        <button id="next-panel" type="button" aria-label="Next panel" ${atLastPanel || data.status === "aborted" ? "disabled" : ""}>Next</button>
      </div>

      ${renderExperimentGate(state, atLastPanel)}
      ${state.experimentsUnlocked ? `<div class="experiments" id="experiments">${renderStatus(data)}${renderControls(state.scenario)}</div>` : ""}

      ${renderStaticSections()}
    </main>
  `;
}

// ── Hex chip expand/collapse (delegated) ─────────────────────────────────
function wireHexChips() {
  document.addEventListener("click", (event) => {
    const chip = (event.target as HTMLElement).closest<HTMLButtonElement>(".hexchip");
    if (!chip || chip.classList.contains("hexchip--absent")) return;
    const hexEl = chip.querySelector<HTMLElement>(".hexchip-hex");
    if (!hexEl) return;
    const expanded = chip.classList.toggle("expanded");
    const value = expanded ? chip.dataset.full : chip.dataset.short;
    hexEl.textContent = value ?? "";
    const action = expanded ? "Show abbreviated hex." : "Show full hex.";
    chip.setAttribute("aria-label", `${chip.dataset.context} ${value}. ${action}`);
    chip.setAttribute("aria-pressed", String(expanded));
    if (expanded) chip.setAttribute("aria-describedby", hexEl.id);
    else chip.removeAttribute("aria-describedby");
  });
}

// ── Main controller: re-render on every interaction ──────────────────────
export async function renderDemo() {
  const app = document.querySelector<HTMLDivElement>("#app");
  const progress = document.querySelector<HTMLElement>("#transcript-progress");
  if (!app || !progress) {
    throw new Error("Missing X3DH lesson container or transcript status.");
  }

  let renderGeneration = 0;
  const showRetry = () => {
    renderGeneration += 1;
    progress.textContent = "";
    app.innerHTML = `
      <main id="main-content" class="app-shell" aria-labelledby="transcript-error-heading">
        <section class="panel-card">
          <h1 id="transcript-error-heading">X3DH</h1>
          <p role="alert">The transcript could not be prepared. Retry to start with fresh classroom keys.</p>
          <button id="retry-lesson" type="button">Retry lesson</button>
        </section>
      </main>`;
    const retry = app.querySelector<HTMLButtonElement>("#retry-lesson");
    retry?.addEventListener("click", () => window.location.reload(), { once: true });
    retry?.focus();
  };

  let seed: LabState["seed"];
  try {
    seed = { bob: createBobState(), alice: createAliceState(), attacker: createBobState() };
  } catch {
    showRetry();
    return;
  }
  const state: LabState = {
    scenario: { ...DEFAULT_SCENARIO },
    seed,
    panelIndex: 0,
    dhView: "alice",
    experimentsUnlocked: false
  };

  // Navigation keeps one transcript. New scenario or key objects start a new run.
  let transcript: {
    scenario: LabState["scenario"];
    seed: LabState["seed"];
    result: ReturnType<typeof buildDemoState>;
  } | undefined;
  let aborted = false;
  const showTranscriptStatus = (message: string) => {
    progress.textContent = message;
    const panel = app.querySelector<HTMLElement>("#panel-host");
    if (panel) {
      panel.textContent = message;
    } else {
      app.textContent = message;
    }
  };
  const rerender = async (focus: "panel" | "experiments" | "view" | "none" | { control: string }) => {
    const generation = ++renderGeneration;
    const startingFocus = document.activeElement;
    let preparing = false;
    if (transcript?.scenario !== state.scenario || transcript.seed !== state.seed) {
      preparing = true;
      app.querySelector(".holds")?.remove();
      app.querySelector(".status-strip")?.replaceChildren();
      showTranscriptStatus("Preparing the new transcript…");
      transcript = {
        scenario: state.scenario,
        seed: state.seed,
        result: buildDemoState(state.scenario, state.seed)
      };
    }
    let data: DemoData;
    try {
      data = await transcript.result;
    } catch {
      if (generation !== renderGeneration) return;
      transcript = undefined;
      showRetry();
      return;
    }
    // An older asynchronous valid run cannot repaint accepted outputs after
    // a newer signed-prekey rejection (or other scenario change).
    if (generation !== renderGeneration) return;
    progress.textContent = "";
    aborted = data.status === "aborted";
    if (aborted) state.panelIndex = 0;
    const active = document.activeElement;
    const moved = preparing && active instanceof HTMLElement &&
      active !== startingFocus && active !== document.body ? active : null;
    const movedControl = moved?.id ? `#${CSS.escape(moved.id)}`
      : moved?.dataset.step !== undefined ? `[data-step="${CSS.escape(moved.dataset.step)}"]`
      : moved?.dataset.scenario !== undefined ? `[data-scenario="${CSS.escape(moved.dataset.scenario)}"]`
      : null;
    app.innerHTML = renderAppShell(data, state);
    // A slow new transcript should not undo keyboard navigation during the wait.
    if (moved?.isConnected) return;
    const replacement = movedControl && app.querySelector<HTMLElement>(`${movedControl}:not(:disabled)`);
    if (replacement) {
      replacement.focus({ preventScroll: true });
      return;
    }
    if (typeof focus === "object") {
      (app.querySelector<HTMLElement>(focus.control) ?? app.querySelector<HTMLElement>("#panel-host"))?.focus();
    } else if (focus === "panel") {
      document.querySelector<HTMLElement>("#panel-host")?.focus();
    } else if (focus === "view") {
      app.querySelector<HTMLElement>('.view-btn[aria-pressed="true"]')?.focus();
    } else if (focus === "experiments") {
      const exp = document.querySelector<HTMLElement>("#experiments");
      if (exp) {
        exp.setAttribute("tabindex", "-1");
        exp.focus();
        exp.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
  };

  await rerender("none");
  wireHexChips();

  // Delegated interaction handling survives every re-render.
  app.addEventListener("click", async (event) => {
    const el = event.target as HTMLElement;

    const stepBtn = el.closest<HTMLButtonElement>(".step-btn");
    if (stepBtn) {
      if (stepBtn.disabled || aborted && stepBtn.dataset.step !== "0") return;
      state.panelIndex = Number(stepBtn.dataset.step ?? "0");
      await rerender("panel");
      return;
    }
    if (el.closest("#prev-panel")) {
      state.panelIndex = Math.max(0, state.panelIndex - 1);
      await rerender("panel");
      return;
    }
    if (el.closest("#next-panel")) {
      if (aborted) return;
      state.panelIndex = Math.min(PANEL_LABELS.length - 1, state.panelIndex + 1);
      await rerender("panel");
      return;
    }
    const viewBtn = el.closest<HTMLButtonElement>(".view-btn");
    if (viewBtn) {
      state.dhView = (viewBtn.dataset.view as DhView) ?? "alice";
      await rerender("view");
      return;
    }
    if (el.closest("#unlock-experiments")) {
      state.experimentsUnlocked = true;
      await rerender("experiments");
      return;
    }
    // Both the "who holds what" regenerate and the commutativity "new keys"
    // button reseed the same live crypto so every value on the page recomputes.
    const regenerate = el.closest<HTMLButtonElement>("#lab-regenerate, #commute-regenerate");
    if (regenerate) {
      try {
        state.seed = { bob: createBobState(), alice: createAliceState(), attacker: createBobState() };
      } catch {
        showRetry();
        return;
      }
      await rerender({ control: `#${regenerate.id}` });
      return;
    }
    const labToggle = el.closest<HTMLButtonElement>(".lab-toggle");
    if (labToggle) {
      const key = labToggle.dataset.scenario as keyof Scenario;
      const next = !state.scenario[key];
      state.scenario = { ...state.scenario, [key]: next };
      // Keep signature failure and whole-bundle replacement distinct lessons.
      if (next && key === "substituteBundle") {
        state.scenario.tamperSpkSignature = false;
        state.scenario.substituteSpk = false;
      } else if (next && (key === "tamperSpkSignature" || key === "substituteSpk")) {
        state.scenario.substituteBundle = false;
      }
      await rerender({ control: `[data-scenario="${key}"]` });
      return;
    }
  });

  // Arrow-key navigation on the stepper.
  app.addEventListener("keydown", async (event) => {
    const button = (event.target as HTMLElement).closest<HTMLButtonElement>(".stepper .step-btn");
    if (!button || button.disabled || aborted) return;
    const focused = Number(button.dataset.step);
    const last = PANEL_LABELS.length - 1;
    let next: number;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = Math.min(last, focused + 1);
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = Math.max(0, focused - 1);
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = last;
    else return;
    event.preventDefault();
    state.panelIndex = next;
    await rerender({ control: `.stepper .step-btn[data-step="${next}"]:not(:disabled)` });
  });
}
