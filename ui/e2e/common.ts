import { expect, test as base, type Page } from '@playwright/test'

export async function login(page: Page) {
  await page.goto('/')
  await page.getByLabel('Login', { exact: true }).fill('admin')
  await page.getByLabel('Password', { exact: true }).fill(process.env.UI_TOKEN!)
  await page.getByRole('button', { name: 'Log in', exact: true }).click()
  await expect(page.getByRole('navigation', { name: 'Pages' })).toBeVisible()
}

export const open = async (page: Page, name: string) => {
  await page.getByRole('navigation', { name: 'Pages' }).getByRole('link', { name: new RegExp(`^${name}`) }).click()
  await expect(page.getByRole('heading', { level: 1, name })).toBeVisible()
}

// Every test also fails on an error in the browser, such as a blocked script.
export const test = base.extend({
  page: async ({ page }, use) => {
    const errors: string[] = []
    page.on('pageerror', e => errors.push(String(e)))
    page.on('console', m => { if (m.type() === 'error' && !/status of (4\d\d)/.test(m.text())) errors.push(m.text()) })
    page.on('dialog', d => { errors.push(`dialog: ${d.message()}`); void d.dismiss() })
    await use(page)
    expect(errors).toEqual([])
  },
})
export { expect }
