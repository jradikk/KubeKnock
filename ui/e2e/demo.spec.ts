import { readFile } from 'node:fs/promises'
import type { Page } from '@playwright/test'
import { expect, login, open, test } from './common'

// These run in order against the sample data of hack/ui-demo.sh.
test.describe.configure({ mode: 'serial' })

const shot = async (page: Page, name: string) => {
  if (process.env.UI_SHOTS) await page.screenshot({ path: `${process.env.UI_SHOTS}/${name}.png`, fullPage: true })
}

test('a wrong token is refused', async ({ page }) => {
  await page.goto('/')
  await page.getByLabel('Administrator token').fill('wrong')
  await page.getByRole('button', { name: 'Log in with the token' }).click()
  await expect(page.getByRole('alert')).toContainText('not valid')
  await shot(page, 'login')
})

test('login lasts over a reload and ends with the logout', async ({ page, context }) => {
  await login(page)
  const c = (await context.cookies()).find(c => c.name === '__Host-session')!
  expect(c.httpOnly && c.secure).toBe(true)
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByLabel('Administrator token')).toBeVisible()
})

test('overview', async ({ page }) => {
  await login(page)
  await expect(page.locator('.tiles')).toContainText('Waiting for approval4')
  await expect(page.getByRole('row', { name: /shop\/web/ })).toBeVisible()
  const band = (await page.locator('.band').nth(20).boundingBox())!
  await page.mouse.move(band.x + band.width / 2, band.y + band.height / 2)
  await expect(page.locator('.tooltip')).toContainText('Allowed, no rule')
  await shot(page, 'overview')
  await page.getByText('Show as a table').click()
  await page.getByLabel('Period').selectOption('Last 7 days')
  await expect(page.getByText('Connections per 6 hours')).toBeVisible()
})

test('approvals: filter, sort, and decide several', async ({ page }) => {
  await login(page)
  await open(page, 'Approvals')
  const rows = page.locator('tbody tr')
  await expect(rows).toHaveCount(4)
  await expect(rows.first()).toContainText('bank/ledger') // the oldest
  await expect(page.getByRole('row', { name: /old-report/ })).toContainText('Workload gone')
  await expect(page.getByRole('row', { name: /old-report/ })).toContainText('to 198.51.100.3Address · <img src=x onerror=alert(1)>.example') // as text
  await shot(page, 'approvals')
  await page.getByRole('searchbox', { name: 'Filter' }).fill('shop/web')
  await expect(rows).toHaveCount(3) // also as the peer of another workload
  await page.getByLabel('Select all').check()
  await page.getByRole('searchbox', { name: 'Filter' }).fill('payments')
  await expect(page.getByText('1 selected')).toBeVisible() // what is hidden is not decided
  await page.getByLabel('Reason').fill('needed for the checkout')
  await page.getByRole('button', { name: 'Allow for 1 hour' }).click()
  await expect(rows).toHaveCount(0)
  await page.getByRole('searchbox', { name: 'Filter' }).fill('')
  await expect(rows).toHaveCount(3)
  await page.getByLabel('Select shop/old-report').check()
  await page.getByRole('button', { name: 'Dismiss' }).click()
  await expect(rows).toHaveCount(2)
  await page.getByLabel('State').selectOption('Allowed')
  await expect(rows).toHaveCount(1)
  await expect(rows.first()).toContainText('needed for the checkout')
})

test('connections: filter and create a rule from one', async ({ page }) => {
  await login(page)
  await open(page, 'Connections')
  await page.getByLabel('Only what restrictive mode would block').check()
  await expect(page.getByRole('row', { name: /kube-dns/ })).toHaveCount(0)
  await shot(page, 'connections')
  const row = page.getByRole('row', { name: /bank\/ledger.*rates\.example.*TCP 443/ })
  await row.getByRole('button', { name: 'Create rule' }).click()
  await expect(page.getByRole('textbox', { name: 'Host name' })).toHaveValue('rates.example')
  await shot(page, 'editor')
  await page.getByRole('dialog').getByLabel('Name', { exact: true }).fill('rates')
  await page.getByRole('button', { name: 'Save rule' }).click()
  await expect(row).toHaveCount(0)
})

test('rules: edit, history, roll back, export, import, delete', async ({ page }) => {
  await login(page)
  await open(page, 'Rules')
  const row = page.getByRole('row', { name: /^rates / })
  await row.getByRole('button', { name: 'Edit' }).click()
  await page.getByLabel('Ports').fill('TCP 99999')
  await page.getByRole('button', { name: 'Save rule' }).click()
  await expect(page.getByRole('alert')).toContainText('is not a port')
  await page.getByLabel('Ports').fill('TCP 8443, UDP')
  await page.getByRole('button', { name: 'Save rule' }).click()
  await expect(row).toContainText('TCP 8443, UDP all ports')
  await shot(page, 'rules')
  await row.getByRole('button', { name: 'History' }).click()
  await expect(page.getByRole('dialog').locator('tbody tr')).toHaveCount(2)
  await page.getByRole('button', { name: 'Restore' }).click()
  await expect(row).toContainText('TCP 443')
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export' }).click()
  const text = await readFile(await (await download).path(), 'utf8')
  expect(text).toContain('rates.example')
  await page.getByRole('button', { name: 'Import' }).click()
  await page.getByLabel('YAML').fill(text.replaceAll('name: rates\n', 'name: rates-copy\n'))
  await page.getByRole('button', { name: 'Check the file' }).click()
  await expect(page.getByRole('status')).toContainText('1 new')
  await page.getByRole('dialog').getByRole('button', { name: 'Import' }).click()
  const copy = page.getByRole('row', { name: /^rates-copy/ })
  await expect(copy).toBeVisible()
  await copy.getByRole('button', { name: 'Delete' }).click()
  await page.getByRole('button', { name: 'Delete rule' }).click()
  await expect(copy).toHaveCount(0)
})

test('suggestions become rules', async ({ page }) => {
  await login(page)
  await page.getByLabel('Cluster', { exact: true }).selectOption('c1')
  await open(page, 'Suggestions')
  await page.getByLabel('Namespace').selectOption('bank')
  await expect(page.locator('tbody tr')).toHaveCount(1)
  await expect(page.locator('tbody tr')).toContainText('TCP 80')
  await shot(page, 'suggestions')
  await page.getByRole('button', { name: 'Save 1 rule' }).click()
  await expect(page.getByText('Nothing to suggest')).toBeVisible()
})

test('workloads: what restrictive mode would block, and the change', async ({ page }) => {
  await login(page)
  await page.getByLabel('Cluster', { exact: true }).selectOption('c1')
  await open(page, 'Workloads')
  await expect(page.getByRole('row', { name: /exporter/ })).toContainText('Cannot be protected')
  await expect(page.getByRole('row', { name: /ledger/ })).toContainText('Waiting for approval (1)')
  await expect(page.getByRole('row', { name: /^web/ })).toContainText('1 of 2')
  await shot(page, 'workloads')
  await page.getByRole('row', { name: /^db/ }).getByRole('button', { name: 'Mode' }).click()
  await page.getByRole('dialog').getByLabel('Mode').selectOption('Restrictive: only what rules allow')
  await expect(page.getByRole('dialog')).toContainText('backup.example')
  await expect(page.getByRole('dialog')).not.toContainText('tracker.example') // denied already
  await shot(page, 'mode')
  await page.getByRole('button', { name: 'Cancel' }).click()
  const bank = page.getByRole('region', { name: 'Namespace bank' })
  await bank.getByRole('button', { name: 'Mode of the namespace' }).click()
  await expect(page.getByRole('dialog')).toContainText('The rules cover every connection')
  await page.getByRole('button', { name: 'Set to restrictive' }).click()
  await expect(bank.getByRole('row', { name: /ledger/ })).toContainText('Restrictive')
})

test('settings: access, built-in rules, audit log', async ({ page }) => {
  await login(page)
  await open(page, 'Settings')
  const access = page.getByRole('region', { name: 'Access' })
  await access.getByLabel('Name', { exact: true }).fill('ops')
  await access.getByLabel('Role', { exact: true }).selectOption('Approver')
  await access.getByRole('button', { name: 'Give the role' }).click()
  await expect(access.getByRole('row', { name: /ops/ })).toContainText('Approver')
  await access.getByRole('row', { name: /ops/ }).getByRole('button', { name: 'Remove' }).click()
  await expect(access.getByRole('row', { name: /ops/ })).toHaveCount(0)
  const builtin = page.getByRole('region', { name: 'Built-in rules' })
  await builtin.getByLabel('Built-in rule', { exact: true }).selectOption('cluster-dns')
  await builtin.getByLabel('Namespace of the setting').fill('bank')
  await builtin.getByRole('button', { name: 'Save' }).click()
  await expect(builtin.getByRole('row', { name: /cluster-dns/ })).toContainText('Off')
  await page.getByRole('region', { name: 'Audit log' }).getByRole('button', { name: 'Show' }).click()
  await expect(page.getByRole('row', { name: /exemption\.set/ })).toBeVisible()
  await shot(page, 'settings')
})
