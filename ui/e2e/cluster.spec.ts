import { createHash } from 'node:crypto'
import type { Page } from '@playwright/test'
import { expect, login, open, test } from './common'

// These run in order against the server in a test cluster. test/e2e/access_test.go
// starts them while connections of strict/c-none to the ports 8103 and 8105 wait.
test.describe.configure({ mode: 'serial' })

async function loginAs(page: Page, user: string, to = '/') {
  await page.goto(to)
  await page.getByRole('link', { name: 'Continue with SSO' }).click()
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
  await expect(page.getByRole('region', { name: 'Decision' })).toHaveCount(0)
  await expect(page.getByRole('checkbox')).toHaveCount(0)
  await open(page, 'Settings')
  for (const name of ['Access', 'Alerts', 'Audit log']) await expect(page.getByRole('region', { name })).toHaveCount(0)
})

test('an approver releases the waiting connection', async ({ page, context }) => {
  await loginAs(page, 'ada')
  await open(page, 'Approvals')
  const c = (await context.cookies()).find(c => c.name === '__Host-session')!
  expect(c.httpOnly && c.secure).toBe(true)
  const row = page.getByRole('row', { name: /strict\/c-none.*8103/ })
  await row.getByRole('checkbox').check()
  await page.getByLabel('Reason').fill('seen in the browser')
  await page.getByRole('button', { name: 'Allow', exact: true }).click()
  await expect(page.getByRole('status')).toContainText('for 1 hour.')
  await expect(row).toHaveCount(0)
})

test('the administrator finds the decision in the interface', async ({ page }) => {
  await login(page)
  await open(page, 'Approvals')
  await page.getByLabel('Show').selectOption('Allowed')
  await expect(page.getByRole('row', { name: /strict\/c-none.*8103/ })).toContainText('ada')
  await open(page, 'Workloads')
  await expect(page.getByRole('region', { name: 'Namespace strict' }).getByRole('group', { name: 'strict/c-none', exact: true })).toContainText('Protected')
})

test('an application acts for an approver, and no further', async ({ page, playwright }) => {
  const callback = 'http://127.0.0.1:8097/callback', verifier = 'v'.repeat(50), base = process.env.UI_URL!
  // The application has no cookies of the browser.
  const app = await playwright.request.newContext({ baseURL: base, ignoreHTTPSErrors: true })
  const use = async (token: string, tool: string, args: object) => {
    const r = await app.post('/mcp', { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-11-25' }, data: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool, arguments: args } } })
    return { status: r.status(), text: await r.text() }
  }
  expect((await use('nothing', 'list_requests', {})).status).toBe(401)
  const asked = await app.post('/mcp', { data: {} })
  expect(asked.headers()['www-authenticate']).toContain(`${base}/.well-known/oauth-protected-resource/mcp`)

  const { client_id } = await (await app.post('/oauth/register', { data: { client_name: 'Assistant', redirect_uris: [callback], token_endpoint_auth_method: 'none' } })).json() as { client_id: string }
  const answers: URL[] = []
  await page.route(`${callback}*`, r => { answers.push(new URL(r.request().url())); return r.fulfill({ contentType: 'text/plain', body: 'back' }) })
  await loginAs(page, 'ada', `/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id, redirect_uri: callback, state: 's', scope: 'read decide write', resource: `${base}/mcp`, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256' })}`)
  await expect(page.getByRole('heading', { name: 'Let Assistant use KubeKnock?' })).toBeVisible()
  await expect(page.getByRole('radio', { name: /change rules/ })).toBeDisabled() // ada is an approver
  await page.getByRole('radio', { name: /^Look and decide/ }).check()
  await page.getByRole('button', { name: 'Allow' }).click()
  await expect.poll(() => answers.length).toBe(1)
  const { access_token: token } = await (await app.post('/oauth/token', { form: { grant_type: 'authorization_code', code: answers[0].searchParams.get('code')!, client_id, redirect_uri: callback, code_verifier: verifier } })).json() as { access_token: string }

  // Not a rule, not the API, and nothing outside the namespace of ada.
  expect((await use(token, 'apply_rules', { yaml: '', comment: 'x' })).status).toBe(403)
  expect((await app.get('/api/v1/rules', { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(401)
  const connections = await use(token, 'list_connections', {})
  expect(connections.status).toBe(200)
  expect(connections.text).not.toContain('\\"namespace\\":\\"learn\\"')

  const { requests } = await (await page.request.get('/api/v1/requests')).json() as { requests: { id: string; port: number }[] }
  const id = requests.find(r => r.port === 8105)!.id
  expect((await use(token, 'list_requests', {})).text).toContain(id)
  const done = await use(token, 'decide_request', { id, action: 'allow', minutes: 5, comment: 'seen by the assistant' })
  expect(done.text).toContain('REQUEST_STATE_ALLOWED')

  await page.goto('/settings')
  await page.getByRole('button', { name: 'Disconnect Assistant' }).click()
  await expect(page.getByText('No app is connected')).toBeVisible()
  expect((await use(token, 'list_requests', {})).status).toBe(401)
  await app.dispose()
})

test('the audit log names the person and the application', async ({ page }) => {
  await login(page)
  await open(page, 'Settings')
  const audit = page.getByRole('region', { name: 'Audit log' })
  await expect(audit.getByRole('row', { name: /Allowed strict\/c-none.*8105/ })).toContainText('through Assistant')
  await expect(audit.getByRole('row', { name: /Allowed strict\/c-none.*8105/ })).toContainText('ada')
})
