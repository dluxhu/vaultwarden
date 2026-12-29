import upstream from '../playwright.config';

/** Upstream's own browser tests on a finished image. It replaces the test build in compose.override.yml. */
export default {
    ...upstream,
    testDir: '..',
    globalSetup: undefined,
    reporter: [['list'], ['html', { open: 'never', outputFolder: '../playwright-report' }]],
    use: { ...upstream.use, trace: 'retain-on-failure', video: 'off' },
};
