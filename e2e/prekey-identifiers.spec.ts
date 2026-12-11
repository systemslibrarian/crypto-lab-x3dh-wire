import { createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

const pkcs8Header = Buffer.from('302e020100300506032b656e04220420', 'hex');
const spkiHeader = Buffer.from('302a300506032b656e032100', 'hex');

function computeDh(privateHex: string, publicHex: string): Buffer {
  return diffieHellman({
    privateKey: createPrivateKey({
      key: Buffer.concat([pkcs8Header, Buffer.from(privateHex, 'hex')]), format: 'der', type: 'pkcs8'
    }),
    publicKey: createPublicKey({
      key: Buffer.concat([spkiHeader, Buffer.from(publicHex, 'hex')]), format: 'der', type: 'spki'
    })
  });
}

test('initial message identifies the signed prekey and only the selected one-time prekey', async ({ page }) => {
  await page.goto('./');
  const panel = page.locator('#panel-host');
  const step = (index: number) => page.locator(`[data-step="${index}"]`).press('Enter');
  const hex = async (name: RegExp) => {
    const value = await page.getByRole('button', { name }).getAttribute('data-full');
    expect(value).toMatch(/^[a-f0-9]{64}$/);
    return value!;
  };
  const field = (name: string) => panel.getByRole('group', { name, exact: true }).locator('code');
  const timeline = panel.getByRole('list', { name: 'Asynchronous handshake steps' });
  await expect(timeline).toContainText('verifies the signed prekey before deriving SK');

  const signed = await field('Offered signed prekey ID').innerText();
  const oneTime = await field('Offered one-time prekey ID').innerText();
  expect(signed).toMatch(/^\d{6}$/);
  expect(oneTime).toMatch(/^\d{6}$/);
  const aliceIdentity = await hex(/^Alice identity private key:/);
  const aliceEphemeral = await hex(/^Alice ephemeral private key:/);
  const bobIdentity = await hex(/^Offered identity public key:/);
  const signedKey = await hex(/^Offered signed prekey public:/);
  const oneTimeKey = await hex(/^Offered one-time prekey public:/);

  const dh = [
    computeDh(aliceIdentity, signedKey), computeDh(aliceEphemeral, bobIdentity),
    computeDh(aliceEphemeral, signedKey), computeDh(aliceEphemeral, oneTimeKey)
  ];
  for (const count of [4, 3]) {
    await step(3);
    await expect(timeline.locator('[aria-current="step"]')).toContainText('checks the initial message');
    const input = Buffer.concat([Buffer.alloc(32, 0xff), ...dh.slice(0, count)]);
    const secret = Buffer.from(hkdfSync('sha256', input, Buffer.alloc(32), 'WhisperText', 32)).toString('hex');
    await expect(panel.getByRole('region', { name: 'Alice derived shared secret' })).toHaveText(secret);
    await expect(panel.getByRole('region', { name: 'Bob derived shared secret' })).toHaveText(secret);

    await step(4);
    await expect(field('Header: SPK_B id')).toHaveText(signed);
    await expect(panel).toContainText('Hi Bob');
    const lifecycle = panel.locator('#prekey-lifecycle');
    await expect(lifecycle).toContainText('does not maintain a prekey inventory');
    if (count === 4) {
      await expect(field('Header: OPK_B id')).toHaveText(oneTime);
      await expect(lifecycle).toContainText('This transcript used a one-time prekey.');
      await expect(lifecycle).toContainText('after Bob deletes its private key');
      await expect(lifecycle).toContainText('would still lack the input for DH4');
      await page.locator('#unlock-experiments').press('Enter');
      await page.locator('[data-scenario="dropOpk"]').press('Enter');
      await step(0);
      await expect(field('Offered signed prekey ID')).toHaveText(signed);
      await expect(field('Offered one-time prekey ID')).toHaveCount(0);
      await expect(page.locator('.holds-box--bob')).toContainText('No one-time prekey selected in this transcript.');
    } else {
      await expect(field('Header: OPK_B id')).toHaveCount(0);
      await expect(lifecycle).toContainText('This transcript used no one-time prekey.');
      await expect(lifecycle).toContainText('while Bob still holds the signed prekey’s private key');
    }
  }
  const result = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});
