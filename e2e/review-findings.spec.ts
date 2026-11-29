import { expect, test } from '@playwright/test';

test('published lesson preserves the evidence-backed review corrections', async ({ page }) => {
  await page.goto('.');

  const policy = page.locator('#policy');
  await expect(policy.getByText('Three separate rungs of downgrade defense')).toBeVisible();
  await expect(policy).toContainText('does not prove that the result met either endpoint’s policy');
  await expect(policy).toContainText('historical research proposal, not a current standard');

  const history = page.locator('#history');
  await expect(history.getByRole('row', { name: 'FREAK Algorithm Implementation Modification Broken' })).toBeVisible();
  await expect(history.getByRole('row', { name: 'Logjam Algorithm Trust model Modification Broken' })).toBeVisible();
  await expect(history.getByRole('row', { name: 'POODLE Version Implementation Dropping Broken' })).toBeVisible();
  await expect(history).toContainText('not an exhaustive inventory of current attacks');
  await expect(history).toContainText('38 Bluetooth devices (32 unique chips) plus 19 BLE devices');
  await expect(history).toContainText('not claims about present-day prevalence');
});
