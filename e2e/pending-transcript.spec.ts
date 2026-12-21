import { expect, test, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

async function pauseNextTranscript(page: Page): Promise<void> {
  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let resume = () => {};
    const wait = new Promise<void>((resolve) => { resume = resolve; });
    const button = document.createElement('button');
    button.id = 'finish-transcript';
    button.addEventListener('click', resume, { once: true });
    crypto.subtle.digest = async (...args) => {
      crypto.subtle.digest = digest;
      document.body.append(button);
      await wait;
      return digest(...args);
    };
  });
}

test('a new X3DH transcript retires the earlier decrypted-message evidence immediately', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('[data-step="4"]').click();
  await page.locator('#unlock-experiments').click();
  const panel = page.locator('#panel-host');
  const progress = page.getByRole('status', { name: 'Transcript progress' });
  const strip = page.getByRole('status', { name: 'Live handshake status' });
  const toggle = page.locator('[data-scenario="dropOpk"]');
  await expect(strip).toContainText('Bob decrypted');
  await expect(panel.getByRole('group', { name: 'Header: OPK_B id' })).toBeVisible();

  await pauseNextTranscript(page);

  await toggle.click();
  await expect(page.locator('#finish-transcript')).toBeAttached();
  await expect.soft(panel).toContainText('Preparing the new transcript', { timeout: 750 });
  await expect(progress).toHaveText('Preparing the new transcript…');
  await expect.soft(strip).not.toContainText('Bob decrypted', { timeout: 750 });
  await expect.soft(panel.getByRole('group', { name: 'Header: OPK_B id' })).toHaveCount(0, { timeout: 750 });
  await page.locator('#finish-transcript').evaluate((button: HTMLElement) => {
    button.click();
    button.remove();
  });

  await expect(strip).toContainText('No one-time prekey (DH4 omitted)');
  await expect(strip).toContainText('Bob decrypted');
  await expect(progress).toBeEmpty();
  await expect(panel.getByRole('group', { name: 'Header: OPK_B id' })).toHaveCount(0);
  await expect(toggle).toBeFocused();
  const axe = await new AxeBuilder({ page }).include('#panel-host')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});


test('the completed ordinary transcript keeps the keyboard destination chosen while waiting', async ({ page }) => {
  await page.goto('.');
  await page.locator('[data-step="4"]').click();
  await page.locator('#unlock-experiments').click();
  const progress = page.getByRole('status', { name: 'Transcript progress' });
  const strip = page.getByRole('status', { name: 'Live handshake status' });
  const toggle = page.locator('[data-scenario="dropOpk"]');
  const firstStep = page.locator('[data-step="0"]');

  await pauseNextTranscript(page);
  await toggle.press('Enter');
  const release = page.locator('#finish-transcript');
  await expect(release).toBeAttached();
  await expect(progress).toContainText('Preparing the new transcript');
  await firstStep.focus();
  await release.evaluate((button: HTMLElement) => {
    button.click();
    button.remove();
  });

  await expect(progress).toBeEmpty();
  await expect(strip).toContainText('No one-time prekey (DH4 omitted)');
  await expect(firstStep).toBeFocused();
  await expect(page.locator('[data-step="4"]')).toHaveAttribute('aria-current', 'step');
});
