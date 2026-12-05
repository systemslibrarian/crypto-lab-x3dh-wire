import { hkdfSync } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the final panel explains a skipped walkthrough and the two ratchet starting states', async ({ page }) => {
  await page.goto('./');
  await expect(page.locator('#unlock-experiments')).toBeDisabled();
  await page.getByRole('button', { name: /^Panel 5:/ }).click();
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
  await expect(page.locator('#panel-host')).toContainText('byte chips in the term list show Alice’s measurements in both views');
  await expect(page.locator('#panel-host')).toContainText('X25519 returns its encoded u-coordinate.');
  await expect(page.getByRole('heading', { name: 'DH1 = DH(SPK_B, IK_A)' })).toBeVisible();
  await expect(page.getByRole('button', { name: /^Alice’s DH1 output: shared DH output, 32 bytes/ })).toBeVisible();

  await page.locator('[data-step="4"]').click();
  const nonce = page.getByRole('button', { name: /^AES-GCM IV: nonce/ });
  const ciphertext = page.getByRole('button', { name: /^Ciphertext: authenticated ciphertext/ });
  const firstNonce = await nonce.getAttribute('data-full');
  const firstCiphertext = await ciphertext.getAttribute('data-full');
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
  await page.getByRole('button', { name: 'Panel 3: Diffie–Hellman Operations' }).click();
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
    await expect(panel.getByRole('region', { name: 'Alice derived shared secret' })).toHaveText(expected);
    await expect(panel.getByRole('region', { name: 'Bob derived shared secret' })).toHaveText(expected);
    await page.locator('[data-step="4"]').click();
    await expect(panel).toContainText('Hi Bob');
    await expect(panel).toContainText('even with AD');
    const lifecycle = panel.locator('#prekey-lifecycle');
    await expect(lifecycle).toContainText('does not maintain a prekey inventory');
    await expect(lifecycle).toContainText('once Bob deletes the old private key');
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
