// Smoke tests for the web UI, run against the fake engine of `make ui-dev`
// (internal/api/ui_harness_test.go). Run with `make ui-test`, or from web/
// with `npx playwright test` once the UI is built (`make web`).
//
// PW_CHROMIUM may point at an already installed Chromium binary instead of
// the one `npx playwright install chromium` downloads.
import { defineConfig } from '@playwright/test';

const URL = 'http://127.0.0.1:18444/';

export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  expect: { timeout: 10_000 },
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['github']] : 'list',
  use: {
    baseURL: URL,
    browserName: 'chromium',
    trace: 'retain-on-failure',
    launchOptions: process.env.PW_CHROMIUM ? { executablePath: process.env.PW_CHROMIUM } : {},
  },
  webServer: {
    command: 'go test -tags uiharness -run UIHarness -timeout 0 ./internal/api',
    cwd: '..',
    url: URL,
    // First run compiles the Go test binary.
    timeout: 240_000,
    reuseExistingServer: !process.env.CI,
    stdout: 'ignore',
    stderr: 'pipe',
  },
});
