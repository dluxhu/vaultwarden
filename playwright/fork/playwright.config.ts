import { defineConfig } from '@playwright/test';

import * as utils from '../global-utils';

utils.loadEnv();

export default defineConfig({
    testDir: '.',
    workers: 1,
    forbidOnly: true,
    // A failed test leaves accounts and Sends that the next one depends on
    maxFailures: 1,
    reporter: [['list'], ['html', { open: 'never', outputFolder: '../playwright-report' }]],
    outputDir: '../test-results',
    timeout: 300_000,
    expect: { timeout: 30_000 },
    use: {
        actionTimeout: 30_000,
        navigationTimeout: 30_000,
        baseURL: process.env.DOMAIN,
        browserName: 'chromium',
        locale: 'en-GB',
        ignoreHTTPSErrors: true,
        permissions: ['clipboard-read', 'clipboard-write'],
        viewport: { width: 1280, height: 1000 },
        trace: 'retain-on-failure',
    },
});
