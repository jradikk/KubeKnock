import type { Page } from '@playwright/test'
import { expect, login, open, test } from './common'

// These run in order against the server in a test cluster. test/e2e/access_test.go
// starts them while a connection of strict/c-none to port 8103 waits.
test.describe.configure({ mode: 'serial' })

async function loginAs(page: Page, user: string) {
  await page.goto('/')
  await page.getByRole('link', { name: 'Log in' }).click()
  await page.locator('input[name=login]').fill(`${user}@example.com`)
  await page.locator('input[name=password]').fill(process.env.UI_PASSWORD!)
  await page.locator('button[type=submit]').click()
}

test('without a role there is nothing to see', async ({ page }) => {
  await loginAs(page, 'eve')
  await expect(page.getByRole('heading', { name: 'No access yet' })).toBeVisible()
})

test('a viewer sees the request but cannot decide', async ({ page }) => {
  await loginAs(page, 'vic')
  await open(page, 'Approvals')
  await expect(page.getByRole('row', { name: /strict\/c-none.*8103/ })).toBeVisible()
  await expect(page.getByRole('button', { name: /^Allow/ })).toHaveCount(0)
  await expect(page.getByRole('button', { name: /^Always/ })).toHaveCount(0)
})

test('an approver releases the waiting connection', async ({ page, context }) => {
  await loginAs(page, 'ada')
  await open(page, 'Approvals')
  const c = (await context.cookies()).find(c => c.name === '__Host-session')!
  expect(c.httpOnly && c.secure).toBe(true)
  const row = page.getByRole('row', { name: /strict\/c-none.*8103/ })
  await row.getByRole('checkbox').check()
  await page.getByLabel('Reason').fill('seen in the browser')
  await page.getByRole('button', { name: 'Allow for 1 hour' }).click()
  await expect(row).toHaveCount(0)
})

test('the administrator finds the decision in the interface', async ({ page }) => {
  await login(page)
  await open(page, 'Approvals')
  await page.getByLabel('State').selectOption('Allowed')
  await expect(page.getByRole('row', { name: /strict\/c-none.*8103/ })).toContainText('ada')
  await open(page, 'Workloads')
  await expect(page.getByRole('region', { name: 'Namespace strict' }).getByRole('row', { name: /^c-none/ })).toBeVisible()
})
