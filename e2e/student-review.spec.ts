import { createHash, createPublicKey, hkdfSync, verify } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the stepper follows the keyboard-focused panel button', async ({ page }) => {
  await page.goto('./');
  // The stepper is the page's exhibit strip; its numbers are aria-hidden, so each button is named by its panel's title.
  const stepper = page.getByRole('navigation', { name: 'Exhibits' });
  const first = stepper.getByRole('button', { name: 'Key Registry', exact: true });
  const fourth = stepper.getByRole('button', { name: 'KDF + Shared Secret', exact: true });
  const fifth = stepper.getByRole('button', { name: 'Handoff to Double Ratchet', exact: true });
  const panel = page.locator('#panel-host');

  await first.focus();
  for (let index = 0; index < 3; index++) await page.keyboard.press('Tab');
  await expect(fourth).toBeFocused();
  await expect(first).toHaveAttribute('aria-current', 'step');
  await page.keyboard.press('ArrowRight');
  await expect(fifth).toBeFocused();
  await expect(fifth).toHaveAttribute('aria-current', 'step');
  await expect(panel).toContainText('Bob decrypts');
  await page.keyboard.press('ArrowLeft');
  await expect(fourth).toBeFocused();
  await expect(fourth).toHaveAttribute('aria-current', 'step');
  await page.keyboard.press('Home');
  await expect(first).toBeFocused();
  await page.keyboard.press('End');
  await expect(fifth).toBeFocused();
  await expect(panel).toContainText('Bob decrypts');
});

test('the initiation step separates signature verification from identifying Bob', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  await page.locator('[data-step="1"]').press('Enter');
  const panel = page.locator('#panel-host');
  await expect(panel).toContainText('verifies the signed prekey against the identity key in that bundle');
  await expect(panel).toContainText('A trusted comparison is needed to establish whose identity key she received');
  const axe = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
  await page.locator('[data-step="4"]').press('Enter');
  await expect(panel.getByRole('group', { name: 'Bob decrypts' })).toContainText('Hi Bob');
});

test('the final panel explains a skipped walkthrough and the two ratchet starting states', async ({ page }) => {
  await page.goto('./');
  await expect(page.locator('#unlock-experiments')).toBeDisabled();
  await page.getByRole('button', { name: 'Handoff to Double Ratchet', exact: true }).click();
  await expect(page.locator('#unlock-experiments')).toBeEnabled();

  const gate = page.locator('.exp-gate');
  await expect(gate).toContainText("If you jumped here, the earlier panels show how");
  await expect(gate).not.toContainText("You've watched");

  const handoff = page.locator('.bridge-text');
  await expect(handoff).toContainText('Bob starts with SK as his root key.');
  await expect(handoff).toContainText('Alice mixes SK with a fresh Diffie–Hellman result');
  await expect(handoff).toContainText('This panel ends before the ratchet runs.');
});

test('student review: a stable transcript, byte labels and keyboard viewpoint', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('[data-step="2"]').click();
  const bob = page.getByRole('button', { name: "Bob's view" });
  await bob.focus();
  await page.keyboard.press('Enter');
  await expect(bob).toBeFocused();
  await expect(bob).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#panel-host')).not.toHaveAttribute('aria-live', /.+/);
  await expect(page.locator('#panel-host')).not.toHaveAttribute('aria-atomic', /.+/);
  await expect(page.locator('#panel-host')).toContainText('byte chips in the term list show Alice’s measurements in both views');
  await expect(page.locator('#panel-host')).toContainText('X25519 returns its encoded u-coordinate.');
  await expect(page.getByRole('heading', { name: 'DH1 = DH(SPK_B, IK_A)' })).toBeVisible();
  await expect(page.getByRole('button', { name: /^Alice’s DH1 output: shared DH output, 32 bytes/ })).toBeVisible();

  await page.locator('[data-step="4"]').click();
  const nonce = page.getByRole('button', { name: /^AES-GCM IV: nonce/ });
  const ciphertext = page.getByRole('button', { name: /^Ciphertext: encrypted message followed by a 16-byte authentication tag/ });
  const firstNonce = await nonce.getAttribute('data-full');
  const firstCiphertext = await ciphertext.getAttribute('data-full');
  const recovered = await page.getByRole('group', { name: 'Bob decrypts' }).locator('code').innerText();
  expect(firstNonce).toHaveLength(24);
  expect(firstCiphertext).toHaveLength(2 * (Buffer.byteLength(recovered, 'utf8') + 16));
  await expect(page.locator('#panel-host')).toContainText('abbreviated teaching view');
  await expect(page.getByRole('group', { name: 'Header: OPK_B id' })).toBeVisible();

  await page.locator('[data-step="3"]').click();
  await expect(page.locator('#panel-host')).toContainText('KM = DH1 ‖ DH2 ‖ DH3 ‖ DH4');
  await page.locator('[data-step="4"]').click();
  await expect(nonce).toHaveAttribute('data-full', firstNonce!);
  await expect(ciphertext).toHaveAttribute('data-full', firstCiphertext!);
  const axe = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);

  await page.locator('#unlock-experiments').click();
  await page.locator('[data-scenario="dropOpk"]').click();
  await expect(page.getByRole('group', { name: 'Header: OPK_B id' })).toHaveCount(0);
  await expect(page.locator('#panel-host')).toContainText('Hi Bob');
  await expect(nonce).not.toHaveAttribute('data-full', firstNonce!);
  const optionalPrekey = page.getByRole('status', { name: 'Live handshake status' })
    .getByText('No one-time prekey (DH4 omitted)', { exact: true });
  await expect(optionalPrekey).toBeVisible();
  await expect(optionalPrekey).not.toHaveClass(/\bbad\b/);
  await page.getByRole('button', { name: 'Diffie–Hellman Operations', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Panel 3: Three DH Operations' })).toBeVisible();
});

test('X3DH key schedule and prekey limits agree with the honest transcript', async ({ page }) => {
  await page.goto('./');

  async function expectSchedule(terms: number) {
    await page.locator('[data-step="2"]').click();
    const panel = page.locator('#panel-host');
    const outputs = panel.getByRole('button', { name: /^Alice’s DH[1-4] output: shared DH output/ });
    await expect(outputs).toHaveCount(terms);
    const dh = await outputs.evaluateAll(buttons => buttons.map(button => button.getAttribute('data-full')!));
    const input = Buffer.concat([Buffer.alloc(32, 0xff), ...dh.map(hex => Buffer.from(hex, 'hex'))]);
    expect(input.length).toBe(32 * (terms + 1));
    const expected = Buffer.from(hkdfSync('sha256', input, Buffer.alloc(32), 'WhisperText', 32)).toString('hex');

    const signedPrekey = panel.locator('.dh-item--3');
    await signedPrekey.locator('summary').click();
    await expect(signedPrekey).toContainText('depends on deleting that signed prekey');

    await page.locator('[data-step="3"]').click();
    await expect(panel).toContainText('the salt is 32 zero bytes');
    await expect(panel).toContainText('the lab selects the application info string');
    await expect(panel.getByRole('region', { name: 'Alice derived shared secret' })).toHaveText(expected);
    await expect(panel.getByRole('region', { name: 'Bob derived shared secret' })).toHaveText(expected);
    await page.locator('[data-step="4"]').click();
    await expect(panel).toContainText('Hi Bob');
    await expect(panel).toContainText('even with AD');
    await expect(panel).toContainText('randomize Bob’s encryption key before he sends encrypted data');
    await expect(panel.getByRole('link', { name: 'X3DH §4.3' })).toHaveAttribute(
      'href', 'https://signal.org/docs/specifications/x3dh/#replay-and-key-reuse',
    );
    const lifecycle = panel.locator('#prekey-lifecycle');
    await expect(lifecycle).toContainText('does not maintain a prekey inventory');
    await expect(lifecycle).toContainText('once Bob deletes the old private key');
    if (terms === 4) {
      await expect(lifecycle).toContainText('The server removes the public one-time prekey when it hands it out.');
      await expect(lifecycle).toContainText('Bob keeps the matching private key until he successfully decrypts the initial message.');
    } else {
      await expect(lifecycle).toContainText('There is no one-time prekey to consume in this handshake.');
    }
    await expect(lifecycle.getByRole('link', { name: 'X3DH §3.3' })).toHaveAttribute(
      'href', 'https://signal.org/docs/specifications/x3dh/#sending-the-initial-message',
    );
    await expect(lifecycle.getByRole('link', { name: 'X3DH §4.6' })).toHaveAttribute(
      'href', 'https://signal.org/docs/specifications/x3dh/#key-compromise',
    );
  }

  await expectSchedule(4);
  await page.locator('#unlock-experiments').click();
  await page.locator('[data-scenario="dropOpk"]').click();
  await expectSchedule(3);
  await expect(page.getByRole('group', { name: 'Header: OPK_B id' })).toHaveCount(0);
});

test('the signed-prekey lesson identifies the exact bytes verified', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const panel = page.locator('#panel-host');
  await expect(panel.locator('#signed-prekey-encoding')).toContainText('32 raw X25519 public-key bytes');
  await expect(panel.getByRole('link', { name: 'encoding recommended in §2.1' })).toHaveAttribute(
    'href', 'https://signal.org/docs/specifications/x3dh/#x3dh-parameters',
  );
  const readBytes = async (label: RegExp) =>
    Buffer.from((await panel.getByRole('button', { name: label }).getAttribute('data-full'))!, 'hex');
  const identity = await readBytes(/^IK_B public: public key, 32 bytes/);
  const prekey = await readBytes(/^SPK_B public: public key, 32 bytes/);
  const signature = await readBytes(/^SPK signature: XEdDSA signature, 64 bytes/);

  // Derive the Ed25519 verification key independently from the displayed X25519 identity.
  const p = (1n << 255n) - 19n;
  const u = BigInt('0x' + Buffer.from(identity).reverse().toString('hex'));
  let inverse = 1n;
  let base = (u + 1n) % p;
  for (let exponent = p - 2n; exponent > 0n; exponent >>= 1n) {
    if (exponent & 1n) inverse = inverse * base % p;
    base = base * base % p;
  }
  const y = (u + p - 1n) * inverse % p;
  const edwards = Buffer.from(y.toString(16).padStart(64, '0'), 'hex').reverse();
  const key = createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), edwards]),
    type: 'spki',
    format: 'der',
  });
  expect(verify(null, prekey, key, signature)).toBe(true);
  expect(verify(null, Buffer.concat([Buffer.from([0x05]), prekey]), key, signature)).toBe(false);
  const axe = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('Alice’s long-term identity and per-handshake ephemeral key have different lifetimes', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('#panel-host');
  await page.locator('[data-step="1"]').click();
  await expect(panel).toContainText('Alice already has her long-term identity key IK_A');
  await expect(panel).toContainText('she creates a fresh ephemeral key');
  await expect(panel).toContainText('keeps them fixed as you compare classroom scenarios');
  const keys = ['IK_A public', 'EK_A public'].map(name => panel.getByRole('button', { name: new RegExp('^' + name + ':') }));
  const initial = await Promise.all(keys.map(key => key.getAttribute('data-full')));
  expect(initial.every(value => /^[0-9a-f]{64}$/.test(value ?? ''))).toBe(true);

  await page.locator('[data-step="4"]').click();
  await page.locator('#unlock-experiments').click();
  await page.locator('[data-scenario="dropOpk"]').click();
  await page.locator('[data-step="1"]').click();
  for (const [index, key] of keys.entries()) await expect(key).toHaveAttribute('data-full', initial[index]!);

  await page.locator('#lab-regenerate').click();
  await page.locator('[data-step="1"]').click();
  for (const [index, key] of keys.entries()) await expect(key).not.toHaveAttribute('data-full', initial[index]!);
});


test('the ordinary transcript distinguishes the raw identity pin from its fingerprint', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('#panel-host');
  const key = panel.getByRole('button', { name: /^IK_B public: public key/ });
  const raw = Buffer.from((await key.getAttribute('data-full'))!, 'hex');
  expect(raw).toHaveLength(32);
  const fingerprint = createHash('sha256').update(raw).digest('hex');
  await expect(panel.getByRole('group', { name: 'Offered bundle fingerprint' })).toContainText(fingerprint);
  await expect(panel.getByRole('group', { name: /^Trusted Bob fingerprint/ })).toContainText(fingerprint);
  await expect(panel.getByRole('group', { name: 'Compare with trusted pin' })).toContainText('match');
  await expect(panel).toContainText('the pin verdict compares all 32 bytes');

  await page.getByRole('button', { name: 'KDF + Shared Secret', exact: true }).press('Enter');
  const separator = panel.getByRole('button', { name: 'domain separator' });
  await expect(separator).toHaveAccessibleDescription(/32 bytes of 0xFF for X25519 and 57 bytes for X448/);
  await expect(separator).toHaveAccessibleDescription(/separates the HKDF input from XEdDSA’s internal hash inputs/);
  const { violations } = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});


test('the DH diagram explains the source of each side’s public inputs', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await page.locator('[data-step="2"]').click();
  const panel = page.locator('#panel-host');
  await expect(panel).toContainText('Alice uses keys from the offered bundle. Bob uses keys from the received initial message.');
  await expect(panel.locator('#dh-authentication')).toContainText('DH1 and DH2 contribute to mutual authentication together');
  await expect(panel.locator('#dh-authentication')).toContainText('trusted comparison');
  const alice = await page.getByRole('region', { name: "Alice's DH2 output, 32 bytes" }).textContent();
  await expect(page.getByRole('region', { name: "Bob's DH2 output, 32 bytes" })).toHaveText(alice!);
  await page.getByRole('button', { name: "Bob's view" }).press('Enter');
  await expect(page.getByRole('button', { name: "Bob's view" })).toBeFocused();
  const comparison = panel.locator('.commute');
  await expect(comparison).toContainText('Alice pairs her ephemeral private key with Bob’s identity public key.');
  await expect(comparison).toContainText('Bob pairs his identity private key with Alice’s ephemeral public key.');
  await expect(comparison).toContainText('Alice’s long-term identity key enters at DH1.');
  const { violations } = await new AxeBuilder({ page }).include('#dh-authentication')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
