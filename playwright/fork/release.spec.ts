/**
 * The browser run of a release: updates a server with data to the new image, then goes through Item Sends with an
 * authenticator. Runs from ../ with NEW_IMAGE, OLD_IMAGE and VERSION set, see .github/workflows/fork-browser.yml.
 */
import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import * as OTPAuth from 'otpauth';

import * as utils from '../global-utils';
import { createAccount, logUser } from '../tests/setups/user';
import {
    HIDDEN,
    RECIPIENT,
    SHARING,
    clipboard,
    codeField,
    createLogin,
    createTextSend,
    expectCode,
    linkDialog,
    linkField,
    openAsRecipient,
    openShareDrawer,
    query,
    share,
    startMailServer,
    startVault,
    stopMailServer,
    toggle,
} from './helpers';

const users = utils.loadEnv();
const UNAVAILABLE = 'The Send you are trying to access does not exist or is no longer available.';
const FIELD = '__vw_authenticator_v1';

const accounts = {
    // Registered on the old version: the server can read the entries, apart from their encrypted values
    v1: {
        user: users.user1,
        securityVersion: null,
        refusal: 'This entry has an authenticator. Share it from the web vault.',
        totp: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
        otp: new OTPAuth.TOTP({ secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP' }),
    },
    // Registered on the new version: each entry is one sealed blob
    v2: {
        user: users.user2,
        securityVersion: 2,
        refusal: 'This entry may have an authenticator. Share it from the web vault.',
        totp: 'otpauth://totp/Example:test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=20',
        otp: new OTPAuth.TOTP({
            secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
            algorithm: 'SHA256',
            digits: 8,
            period: 20,
        }),
    },
};

/** Values that must not be in the log, and in the database only encrypted */
const secrets = new Set<string>();
let oldTextSend: string;

function sendId(url: string): string {
    const [accessId] = url.split('/').slice(-2);
    return Buffer.from(accessId, 'base64url').toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
}

/** Every text that the page got from the SDK, which decrypts the shared item. */
const decrypted = (page: Page): Promise<string[]> => page.evaluate(() => (window as any).decodedTexts);

/** The key that the page sends for a code, from its next request. */
async function nextKey(page: Page): Promise<string> {
    const request = await page.waitForRequest((request) => request.url().endsWith('/api/sends/access/authenticator'));
    return request.postDataJSON().key;
}

/** Takes pictures of the page in both themes, for a person to look at. */
async function screenshots(page: Page, name: string) {
    for (const theme of ['light', 'dark']) {
        await page.evaluate((theme) => {
            document.documentElement.classList.remove('theme_light', 'theme_dark');
            document.documentElement.classList.add(`theme_${theme}`);
        }, theme);
        await page.screenshot({ path: `screenshots/${name}-${theme}.png`, fullPage: true, animations: 'disabled' });
    }
}

test.beforeAll(startMailServer);
test.afterAll(stopMailServer);

test('An account with data on the old version', async ({ browser, page }) => {
    await startVault(browser, process.env.OLD_IMAGE);
    await createAccount(test, page, accounts.v1.user);
    await createLogin(page, 'Old entry', accounts.v1.totp);
    oldTextSend = await createTextSend(page, 'Old Send', 'Old text');
});

test('The update keeps the account, its entries and its Sends', async ({ browser, page, request }) => {
    await startVault(browser, process.env.NEW_IMAGE, SHARING);
    expect(await (await request.get('/api/version')).json()).toBe(process.env.VERSION);

    await logUser(test, page, accounts.v1.user);
    await page.getByRole('row').filter({ hasText: 'Old entry' }).getByRole('button', { name: 'Old entry' }).click();
    await page.getByTestId('copy-password').click();
    await utils.checkNotification(page, 'Password copied');
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('Entry password');

    const recipient = await (await browser.newContext()).newPage();
    await recipient.goto(oldTextSend, { waitUntil: 'domcontentloaded' });
    await expect(recipient.getByRole('heading', { name: 'View Send' })).toBeVisible();
    await expect(recipient.getByText('Old text').or(recipient.locator('textarea'))).toBeVisible();
});

test('An account on the new version', async ({ page }) => {
    await createAccount(test, page, accounts.v2.user);
    const versions = await query('SELECT email, security_version FROM users ORDER BY email');
    console.log(`Accounts: ${JSON.stringify(versions)}`);
    for (const { user, securityVersion } of Object.values(accounts)) {
        expect(versions).toContainEqual({ email: user.email, security_version: securityVersion });
    }
});

test('A new link stays on the screen until the user closes it', async ({ browser, page }) => {
    const texts: string[] = [];
    page.on('request', (request) => texts.push(request.url(), request.postData() ?? ''));
    page.on('console', (message) => texts.push(message.text()));
    await logUser(test, page, accounts.v2.user);
    await createLogin(page, 'Shared with a dialog');
    const dialog = linkDialog(page);
    const share = page.locator('#share-item-drawer_button_copy-link');
    const copy = dialog.getByRole('button', { name: 'Copy link' });
    const status = dialog.locator('#share-link-dialog_text_status');
    const announced = page.locator('.cdk-live-announcer-element');

    await openShareDrawer(page, 'Shared with a dialog');
    await share.press('Enter');
    await expect(linkField(page)).toHaveValue(/\/#\/send\/./);
    const url = await linkField(page).inputValue();
    expect(await clipboard(page)).toBe(url);
    await expect(linkField(page)).toHaveAttribute('readonly');
    await expect(dialog.getByRole('heading', { name: 'Share via link' })).toBeFocused();
    await expect(status).toHaveText('Link saved and copied to clipboard');
    await expect(announced).toHaveText('Link saved and copied to clipboard');
    await expect(announced).not.toHaveAttribute('aria-hidden', 'true');
    await expect(dialog).toContainText("The recipients don't get an email with this link");
    await expect(dialog).toContainText('for the next 7 days');
    await expect(dialog).toContainText(RECIPIENT);
    await screenshots(page, 'share-link-dialog');

    await test.step('Copy with the keyboard', async () => {
        await page.evaluate(() => navigator.clipboard.writeText(''));
        await copy.press('Enter');
        await expect(status).toHaveText('Link copied to clipboard');
        await expect(announced).toHaveText('Link copied to clipboard');
        expect(await clipboard(page)).toBe(url);
        await expect(copy).toBeFocused();
    });

    await test.step('Escape closes it, and the focus returns', async () => {
        await page.keyboard.press('Escape');
        await expect(dialog).toHaveCount(0);
        await expect(share).toBeFocused();
    });

    await test.step('The key of the link is not in a request, the console or the web storage', async () => {
        const key = url.split('/').pop();
        const base64 = key.replaceAll('-', '+').replaceAll('_', '/');
        const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
        for (const text of [...texts, stored]) {
            expect(text.includes(key) || text.includes(base64)).toBe(false);
        }
    });

    await test.step('The link works', async () => {
        const recipient = await openAsRecipient(browser, url);
        await expect(recipient.getByTestId('copy-password')).toBeVisible();
    });

    await test.step('It never claims a copy that failed', async () => {
        await page.evaluate(() => {
            document.execCommand = () => false;
        });
        await page.locator('#share-item-form_textarea_emails').fill(RECIPIENT);
        await page.locator('#share-item-form_checkbox_one-time').check();
        await share.click();
        await expect(dialog).toContainText('The link can be opened only once, by one of them.');
        await expect(linkField(page)).toHaveValue(/\/#\/send\/./);
        await expect(status).toHaveText('');
        await copy.click();
        await expect(status).toHaveText('Failed to copy share link to clipboard');
    });
});

for (const [version, { user, refusal, totp, otp }] of Object.entries(accounts)) {
    test(`${version}: a link that opens once keeps showing codes`, async ({ browser, page }) => {
        await logUser(test, page, user);
        await createLogin(page, 'With authenticator', totp);
        const url = await share(page, 'With authenticator', true);

        expect(await query('SELECT 1 FROM sends_authenticator WHERE send_uuid = $1', sendId(url))).toHaveLength(1);
        expect(await query('SELECT 1 FROM sends_authenticator_pending')).toHaveLength(0);

        const recipient = await openAsRecipient(browser, url);
        const answers: string[] = [];
        const codeRequests: number[] = [];
        recipient.on('response', async (response) => {
            if (response.url().endsWith('/api/sends/access/authenticator')) {
                codeRequests.push(response.status());
                answers.push(await response.text());
            }
        });
        await expect(codeField(recipient)).toHaveValue(HIDDEN);
        const texts = await decrypted(recipient);
        expect(texts).toEqual(expect.arrayContaining(['Entry password', FIELD]));
        expect(texts.join('\n').toUpperCase()).not.toContain(otp.secret.base32);
        await expect(recipient.getByText(FIELD)).toHaveCount(0);
        await expect(recipient.getByText('Authenticator key')).toHaveCount(0);
        expect(codeRequests).toHaveLength(0);
        await screenshots(recipient, `${version}-hidden`);

        await test.step('The link opened its only time', async () => {
            const second = await (await browser.newContext()).newPage();
            await second.goto(url, { waitUntil: 'domcontentloaded' });
            await expect(second.getByText(UNAVAILABLE)).toBeVisible();
        });

        await test.step('Reveal, refresh and hide', async () => {
            const [key] = await Promise.all([nextKey(recipient), toggle(recipient).click()]);
            expect(texts).toContain(key);
            [otp.secret.base32, key].forEach((secret) => secrets.add(secret));
            const first = await expectCode(recipient, otp);
            await expect(recipient.getByTestId('send-authenticator-remaining')).toBeVisible();
            await screenshots(recipient, `${version}-revealed`);
            await expectCode(recipient, otp, first);
            await toggle(recipient).click();
            await expect(codeField(recipient)).toHaveValue(HIDDEN);
            await expect(recipient.getByTestId('send-authenticator-remaining')).toHaveCount(0);
        });

        await test.step('Hides by itself after 2 minutes', async () => {
            codeRequests.length = 0;
            const start = Date.now();
            await toggle(recipient).click();
            await expectCode(recipient, otp);
            await expect(codeField(recipient)).toHaveValue(HIDDEN, { timeout: 140_000 });
            expect(Date.now() - start).toBeGreaterThan(115_000);
            expect(codeRequests.every((status) => status === 200)).toBe(true);
            expect(codeRequests.length).toBeLessThanOrEqual(Math.ceil(120 / otp.period) + 1);
        });

        answers.forEach((answer) => {
            expect(Object.keys(JSON.parse(answer)).sort()).toEqual(['code', 'period', 'remaining']);
        });
    });

    test(`${version}: deleting a link stops the codes that are shown`, async ({ browser, page }) => {
        await logUser(test, page, user);
        const url = await share(page, 'With authenticator');
        const id = sendId(url);
        const recipient = await openAsRecipient(browser, url);
        const [key] = await Promise.all([nextKey(recipient), toggle(recipient).click()]);
        secrets.add(key);
        await expectCode(recipient, otp);

        await page.locator(`#share-item-form_button_delete-link-${id}`).click();
        await expect(recipient.getByTestId('send-authenticator-error')).toHaveText(UNAVAILABLE, {
            timeout: (otp.period + 10) * 1000,
        });
        await expect(codeField(recipient)).toHaveValue(HIDDEN);
        expect(await query('SELECT 1 FROM sends_authenticator WHERE send_uuid = $1', id)).toHaveLength(0);
    });

    test(`${version}: a login that has only an authenticator`, async ({ browser, page }) => {
        await logUser(test, page, user);
        await createLogin(page, 'Only authenticator', totp, { onlyTotp: true });
        const recipient = await openAsRecipient(browser, await share(page, 'Only authenticator'));
        await toggle(recipient).click();
        await expectCode(recipient, otp);
        await screenshots(recipient, `${version}-only-authenticator`);
    });

    test(`${version}: a login without an authenticator`, async ({ browser, page }) => {
        await logUser(test, page, user);
        await createLogin(page, 'Password only');
        const recipient = await openAsRecipient(browser, await share(page, 'Password only'));
        await expect(recipient.getByTestId('copy-password')).toBeVisible();
        await expect(codeField(recipient)).toHaveCount(0);
    });

    test(`${version}: an app that doesn't hand the authenticator over is refused`, async ({ page }) => {
        await logUser(test, page, user);
        // Such an app doesn't make this request
        await page.route('**/api/sends/authenticator', (route) => route.fulfill({ status: 200 }));
        await openShareDrawer(page, 'With authenticator');
        const answer = page.waitForResponse(
            (response) => response.url().endsWith('/api/sends') && response.request().method() === 'POST',
        );
        await page.locator('#share-item-drawer_button_copy-link').click();
        expect((await answer).status()).toBe(400);
        expect(await (await answer).text()).toContain(refusal);
    });
}

test('The secrets are neither in the log nor in the database', async () => {
    expect(secrets.size).toBeGreaterThanOrEqual(6);
    const log = execFileSync('sh', ['-c', 'docker logs vaultwarden 2>&1'], { encoding: 'utf8' });
    expect(log).toContain('/api/sends/access/authenticator');
    const rows = JSON.stringify([
        await query('SELECT * FROM sends'),
        await query("SELECT encode(secret, 'escape') AS secret FROM sends_authenticator"),
    ]);
    for (const secret of secrets) {
        expect(log.includes(secret)).toBe(false);
        expect(rows.includes(secret)).toBe(false);
    }
    // Tokens have three parts, and each starts like this
    expect(log).not.toMatch(/eyJ[\w-]+\.eyJ/);
});
