import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('published lesson preserves the evidence-backed review corrections', async ({ page }) => {
  await page.goto('.');

  const policy = page.locator('#policy');
  await expect(policy.getByText('Three separate rungs of downgrade defense')).toBeVisible();
  await expect(policy).toContainText('does not prove that the result met either endpoint’s policy');
  await expect(policy).toContainText('historical research proposal, not a current standard');

  const history = page.locator('#history');
  await expect(history.getByRole('row', { name: 'FREAK Algorithm Implementation Modification Broken' })).toBeVisible();
  await expect(history.getByRole('row', { name: 'Logjam Algorithm Design Modification Broken' })).toBeVisible();
  await expect(history.getByRole('row', { name: 'POODLE Version Implementation Dropping Broken' })).toBeVisible();
  await expect(history).toContainText('not an exhaustive inventory of current attacks');
  await expect(history).toContainText('38 Bluetooth devices (32 unique chips) plus 19 BLE devices');
  await expect(history).toContainText('not claims about present-day prevalence');
});

test('the sentinel lesson shows the required protective check and derivation scope', async ({ page }) => {
  await page.goto('.');
  const sentinel = page.locator('#sentinel');
  await expect(sentinel.getByLabel('Client checks the sentinel')).toBeChecked();
  await expect(sentinel).toContainText('must check for both defined markers and abort');
  await expect(sentinel).toContainText('intentionally nonconforming behavior');
  await expect(sentinel).toContainText('original TLS 1.2 master-secret derivation');
  await expect(sentinel.getByRole('status')).toContainText('Rollback DETECTED');
  await expect(sentinel.getByRole('status')).toContainText('44 4f 57 4e 47 52 44 01');

  const { violations } = await new AxeBuilder({ page }).include('#sentinel').include('#history')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
