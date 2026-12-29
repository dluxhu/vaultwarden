/**
 * The browser run of a release: updates a server with data to the new image, then goes through Item Sends with an
 * authenticator. Runs from ../ with NEW_IMAGE, OLD_IMAGE and VERSION set, see .github/workflows/fork-browser.yml.
 */
import { test, expect, type Browser, type Page } from '@playwright/test';
import { MailDev } from 'maildev';
import { execFileSync } from 'node:child_process';
import { createDecipheriv, createHmac, hkdfSync } from 'node:crypto';
import * as OTPAuth from 'otpauth';
import { Client } from 'pg';

import * as utils from '../global-utils';
import { retrieveEmailCode } from '../tests/setups/2fa';
import { createAccount, logUser } from '../tests/setups/user';

const users = utils.loadEnv();
const RECIPIENT = users.user3.email;
const HIDDEN = '••••••••';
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
let mailserver: MailDev;
let oldTextSend: string;

function docker(...args: string[]): string {
    return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

async function startVault(browser: Browser, image: string, env: Record<string, string> = {}) {
    try {
        docker('rm', '--force', 'vaultwarden');
    } catch {}
    const { POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_PORT, POSTGRES_DB } = process.env;
    const vars = {
        DATABASE_URL: `postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:${POSTGRES_PORT}/${POSTGRES_DB}`,
        DOMAIN: process.env.DOMAIN,
        ROCKET_PORT: process.env.ROCKET_PORT,
        ROCKET_TLS: '{certs="/ssl/localhost.crt",key="/ssl/localhost.key"}',
        SMTP_HOST: process.env.MAILDEV_HOST,
        SMTP_PORT: process.env.MAILDEV_SMTP_PORT,
        SMTP_SECURITY: 'off',
        SMTP_FROM: process.env.PW_SMTP_FROM,
        CLIENT_SUPPRESS_ONBOARDING: 'true',
        LOGIN_RATELIMIT_MAX_BURST: '100',
        ...env,
    };
    docker(
        'run', '--detach', '--name', 'vaultwarden', '--network', 'host',
        '--volume', 'vaultwarden-data:/data', '--volume', `${process.cwd()}/ssl:/ssl:ro`,
        ...Object.entries(vars).flatMap(([name, value]) => ['--env', `${name}=${value}`]),
        image,
    );
    await utils.waitFor('/', browser);
}

async function query(sql: string, ...params: unknown[]): Promise<any[]> {
    const client = new Client({
        host: '127.0.0.1',
        port: Number(process.env.POSTGRES_PORT),
        user: process.env.POSTGRES_USER,
        password: process.env.POSTGRES_PASSWORD,
        database: process.env.POSTGRES_DB,
    });
    await client.connect();
    try {
        return (await client.query(sql, params)).rows;
    } finally {
        await client.end();
    }
}

async function createLogin(page: Page, name: string, totp?: string, onlyTotp = false) {
    await test.step(`Create the login ${name}`, async () => {
        // An empty vault opens the form at once, otherwise there is a menu
        const login = page.getByRole('menuitem', { name: 'Login', exact: true });
        const itemName = page.getByRole('textbox', { name: 'Item name * (required)' });
        await page.getByRole('button', { name: /^(Add|Add item|New item)$/ }).first().click();
        await expect(login.or(itemName)).toBeVisible();
        if (await login.isVisible()) {
            await login.click();
        }
        await itemName.fill(name);
        if (!onlyTotp) {
            await page.getByRole('textbox', { name: 'Username' }).fill('someone');
            await page.getByRole('textbox', { name: 'Password' }).fill('Entry password');
        }
        if (totp) {
            await page.locator('input[formcontrolname="totp"]').fill(totp);
        }
        await page.getByRole('button', { name: 'Save' }).click();
        await utils.checkNotification(page, 'Item added');
        await page.getByRole('button', { name: 'Close' }).click();
    });
}

async function openShareDrawer(page: Page, name: string) {
    await page.getByRole('row').filter({ hasText: name }).getByLabel('Options').click();
    await page.getByRole('menuitem', { name: 'Share via link' }).click();
    await page.locator('#share-item-form_textarea_emails').fill(RECIPIENT);
}

/** Shares an entry with the recipient and returns the link. */
async function share(page: Page, name: string, oneTime = false): Promise<string> {
    return await test.step(`Share ${name}`, async () => {
        await openShareDrawer(page, name);
        if (oneTime) {
            await page.locator('#share-item-form_checkbox_one-time').check();
        }
        await page.evaluate(() => navigator.clipboard.writeText(''));
        await page.locator('#share-item-drawer_button_copy-link').click();
        const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
        await expect.poll(clipboard).toContain('/#/send/');
        return await clipboard();
    });
}

/** Opens a link as the recipient, who confirms the email address with a code. */
async function openAsRecipient(browser: Browser, url: string): Promise<Page> {
    return await test.step('Open the link as the recipient', async () => {
        const page = await (await browser.newContext()).newPage();
        const mails = mailserver.buffer(RECIPIENT);
        await page.goto(url, { waitUntil: 'domcontentloaded' });
        await expect(page.getByRole('heading', { name: 'Verify your email to view' })).toBeVisible();
        await page.getByRole('textbox', { name: 'Email * (required)' }).fill(RECIPIENT);
        await page.getByRole('button', { name: 'Send code' }).click();
        const code = await retrieveEmailCode(test, page, mails);
        mails.close();
        await page.getByRole('textbox', { name: 'Verification code' }).fill(code);
        await page.getByRole('button', { name: 'View Send' }).click();
        return page;
    });
}

/** The id and the item of a link, decrypted with the key in the link like the recipient's browser does. */
async function openSealed(url: string): Promise<{ id: string; item: any }> {
    const [accessId, key] = url.split('/').slice(-2);
    const id = Buffer.from(accessId, 'base64url').toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
    const [send] = await query('SELECT data FROM sends WHERE uuid = $1', id);
    const sealed: string = JSON.parse(send.data).data;
    expect(sealed.slice(0, 2)).toBe('2.');
    const [iv, data, mac] = sealed.slice(2).split('|').map((part) => Buffer.from(part, 'base64'));
    const keys = Buffer.from(hkdfSync('sha256', Buffer.from(key, 'base64url'), 'bitwarden-send', 'send', 64));
    expect(createHmac('sha256', keys.subarray(32)).update(iv).update(data).digest().equals(mac)).toBe(true);
    const decipher = createDecipheriv('aes-256-cbc', keys.subarray(0, 32), iv);
    return { id, item: JSON.parse(Buffer.concat([decipher.update(data), decipher.final()]).toString()) };
}

const codeField = (page: Page) => page.getByTestId('send-authenticator-code');
const toggle = (page: Page) => page.getByTestId('toggle-send-authenticator');

/** Waits for a code other than `previous`, and checks it against our own calculation. */
async function expectCode(page: Page, otp: OTPAuth.TOTP, previous?: string): Promise<string> {
    await expect(codeField(page)).not.toHaveValue(previous ?? HIDDEN, { timeout: (otp.period + 10) * 1000 });
    const code = await codeField(page).inputValue();
    const now = Date.now();
    const valid = [now - 5_000, now].map((timestamp) => otp.generate({ timestamp }));
    expect(valid).toContain(code.replace(' ', ''));
    return code;
}

/** Takes pictures of the page in both themes, for a person to look at. */
async function screenshots(page: Page, name: string) {
    for (const theme of ['light', 'dark']) {
        await page.evaluate((theme) => {
            document.documentElement.classList.remove('theme_light', 'theme_dark');
            document.documentElement.classList.add(`theme_${theme}`);
        }, theme);
        await page.screenshot({ path: `screenshots/${name}-${theme}.png`, fullPage: true });
    }
}

test.beforeAll(async () => {
    mailserver = new MailDev({
        port: process.env.MAILDEV_SMTP_PORT,
        web: { port: process.env.MAILDEV_HTTP_PORT },
    });
    await mailserver.listen();
});

test.afterAll(async () => {
    await mailserver.close();
});

test('An account with data on the old version', async ({ browser, page }) => {
    await startVault(browser, process.env.OLD_IMAGE);
    await createAccount(test, page, accounts.v1.user);
    await createLogin(page, 'Old entry', accounts.v1.totp);

    await page.getByRole('link', { name: 'Send' }).click();
    await page.getByRole('button', { name: /^(Create|New) Send$/ }).click();
    await page.getByRole('menuitem', { name: 'Text' }).click();
    await page.getByRole('textbox', { name: 'Send name * (required)' }).fill('Old Send');
    await page.getByRole('textbox', { name: 'Text to share * (required)' }).fill('Old text');
    await page.getByRole('button', { name: 'Save' }).click();
    await page.locator('footer').getByRole('button', { name: 'Copy link' }).click();
    oldTextSend = await page.evaluate(() => navigator.clipboard.readText());
});

test('The update keeps the account, its entries and its Sends', async ({ browser, page, request }) => {
    await startVault(browser, process.env.NEW_IMAGE, {
        EXPERIMENTAL_CLIENT_FEATURE_FLAGS: 'pm-34203-temporary-item-sharing',
    });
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

for (const [version, { user, refusal, totp, otp }] of Object.entries(accounts)) {
    test(`${version}: a link that opens once keeps showing codes`, async ({ browser, page }) => {
        await logUser(test, page, user);
        await createLogin(page, 'With authenticator', totp);
        const url = await share(page, 'With authenticator', true);

        const { id, item } = await openSealed(url);
        const key = item.fields.find((field: any) => field.name === FIELD).value;
        [otp.secret.base32, key].forEach((secret) => secrets.add(secret));
        expect(JSON.stringify(item)).not.toContain(otp.secret.base32);
        expect(item.login.password).toBe('Entry password');
        expect(await query('SELECT 1 FROM sends_authenticator WHERE send_uuid = $1', id)).toHaveLength(1);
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
            await toggle(recipient).click();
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
        const { id, item } = await openSealed(url);
        secrets.add(item.fields.find((field: any) => field.name === FIELD).value);

        const recipient = await openAsRecipient(browser, url);
        await toggle(recipient).click();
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
        await createLogin(page, 'Only authenticator', totp, true);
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
