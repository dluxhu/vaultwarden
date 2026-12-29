import { defineConfig } from '@playwright/test';

import * as utils from '../global-utils';

utils.loadEnv();

export default defineConfig({
    testDir: '.',
    workers: 1,
    forbidOnly: true,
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
