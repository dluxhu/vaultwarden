/** What the browser tests of this fork share. */
import { test, expect, type Browser, type Page } from '@playwright/test';
import { MailDev } from 'maildev';
import { execFileSync } from 'node:child_process';
import * as OTPAuth from 'otpauth';
import { Client } from 'pg';

import * as utils from '../global-utils';
import { retrieveEmailCode } from '../tests/setups/2fa';

export const RECIPIENT = utils.loadEnv().user3.email;
export const HIDDEN = '••••••••';
/** The setting that turns on sharing entries */
export const SHARING = { EXPERIMENTAL_CLIENT_FEATURE_FLAGS: 'pm-34203-temporary-item-sharing' };

export let mailserver: MailDev;

export async function startMailServer() {
    mailserver = new MailDev({
        port: process.env.MAILDEV_SMTP_PORT,
        web: { port: process.env.MAILDEV_HTTP_PORT },
    });
    await mailserver.listen();
}

export async function stopMailServer() {
    await mailserver.close();
}

export function docker(...args: string[]): string {
    return execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

export async function startVault(browser: Browser, image: string, env: Record<string, string> = {}) {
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

export async function query(sql: string, ...params: unknown[]): Promise<any[]> {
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

export async function createLogin(page: Page, name: string, totp?: string, options: { onlyTotp?: boolean; owner?: string } = {}) {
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
        if (options.owner) {
            await page.locator('bit-select[formcontrolname="organizationId"]').getByRole('combobox').click();
            await page.getByRole('option', { name: options.owner, exact: true }).click();
        }
        if (!options.onlyTotp) {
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

export async function openShareDrawer(page: Page, name: string) {
    await page.getByRole('row').filter({ hasText: name }).getByLabel('Options').click();
    await page.getByRole('menuitem', { name: 'Share via link' }).click();
    await page.locator('#share-item-form_textarea_emails').fill(RECIPIENT);
}

/** The dialog that shows a new link */
export const linkDialog = (page: Page) => page.getByRole('dialog', { name: 'Share via link' });
export const linkField = (page: Page) => linkDialog(page).getByRole('textbox', { name: 'Send link' });
export const clipboard = (page: Page) => page.evaluate(() => navigator.clipboard.readText());

/** Shares an entry with the recipient and returns the link. */
export async function share(page: Page, name: string, oneTime = false): Promise<string> {
    return await test.step(`Share ${name}`, async () => {
        await openShareDrawer(page, name);
        if (oneTime) {
            await page.locator('#share-item-form_checkbox_one-time').check();
        }
        await page.evaluate(() => navigator.clipboard.writeText(''));
        await page.locator('#share-item-drawer_button_copy-link').click();
        await expect(linkField(page)).toHaveValue(/\/#\/send\/./);
        const url = await linkField(page).inputValue();
        expect(await clipboard(page)).toBe(url);
        await linkDialog(page).locator('#share-link-dialog_button_close').click();
        await expect(linkDialog(page)).toHaveCount(0);
        return url;
    });
}

/** Opens a link as the recipient, who confirms the email address with a code. */
export async function openAsRecipient(browser: Browser, url: string): Promise<Page> {
    return await test.step('Open the link as the recipient', async () => {
        const page = await (await browser.newContext()).newPage();
        await page.addInitScript(() => {
            const texts: string[] = ((window as any).decodedTexts = []);
            const decode = TextDecoder.prototype.decode;
            TextDecoder.prototype.decode = function (...args) {
                const text = decode.apply(this, args);
                texts.push(text);
                return text;
            };
        });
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

export const codeField = (page: Page) => page.getByTestId('send-authenticator-code');
export const toggle = (page: Page) => page.getByTestId('toggle-send-authenticator');

/** Waits for a code other than `previous`, and checks it against our own calculation. */
export async function expectCode(page: Page, otp: OTPAuth.TOTP, previous?: string): Promise<string> {
    await expect(codeField(page)).not.toHaveValue(previous ?? HIDDEN, { timeout: (otp.period + 10) * 1000 });
    const code = await codeField(page).inputValue();
    const now = Date.now();
    const valid = [now - 5_000, now].map((timestamp) => otp.generate({ timestamp }));
    expect(valid).toContain(code.replace(' ', ''));
    return code;
}

export async function createTextSend(page: Page, name: string, text: string): Promise<string> {
    return await test.step(`Create the Send ${name}`, async () => {
        await page.getByRole('link', { name: 'Send' }).click();
        await page.getByRole('button', { name: /^(Create|New) Send$|\bCreate$/ }).first().click();
        await page.getByRole('menuitem', { name: 'Text' }).click();
        await page.getByRole('textbox', { name: 'Send name * (required)' }).fill(name);
        await page.getByRole('textbox', { name: 'Text to share * (required)' }).fill(text);
        await page.getByRole('button', { name: 'Save' }).click();
        await page.locator('footer').getByRole('button', { name: 'Copy link' }).click();
        return await page.evaluate(() => navigator.clipboard.readText());
    });
}
