import { defineConfig } from '@playwright/test'

// UI_URL and UI_TOKEN say which server to test. There are no retries: a test that
// passes only sometimes has found something.
export default defineConfig({
  testDir: 'e2e', workers: 1, retries: 0, timeout: 60_000, reporter: 'list', forbidOnly: true,
  use: { actionTimeout: 10_000, baseURL: process.env.UI_URL, ignoreHTTPSErrors: true, viewport: { width: 1360, height: 900 }, trace: 'retain-on-failure' },
})
