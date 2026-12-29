/**
 * Switches a server with data from the official image of the same version to ours and back, and compares the database.
 * Runs from ../ with OLD_IMAGE, OFFICIAL_IMAGE, NEW_IMAGE and VERSION set, see .github/workflows/fork-browser.yml.
 */
import { test, expect, type APIRequestContext, type Browser, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import * as OTPAuth from 'otpauth';

import * as utils from '../global-utils';
import * as orgs from '../tests/setups/orgs';
import { createAccount, logUser } from '../tests/setups/user';
import {
    SHARING,
    createLogin,
    createTextSend,
    docker,
    expectCode,
    mailserver,
    openAsRecipient,
    query,
    share,
    startMailServer,
    startVault,
    stopMailServer,
    toggle,
} from './helpers';

const users = utils.loadEnv();
const TOTP = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const otp = new OTPAuth.TOTP({ secret: TOTP });

/** An account from before v2 encryption, and one from the current version */
const accounts = { v1: users.user1, v2: users.user2 };
/** What each account has, by the image that it was created on */
const entries: Record<string, string[]> = { v1: [], v2: [] };
const textSends: { url: string; text: string }[] = [];

interface Data {
    columns: string;
    rows: Record<string, string[]>;
    files: string;
}
let before: Data;
let officialConfig: any;

/** Every row and column of the database, and the checksums of all files, while the server is stopped. */
async function snapshot(): Promise<Data> {
    docker('stop', 'vaultwarden');
    const columns = await query(`
        SELECT table_name, column_name, data_type, is_nullable, column_default
        FROM information_schema.columns WHERE table_schema = 'public' ORDER BY table_name, ordinal_position`);
    const rows: Record<string, string[]> = {};
    for (const table of new Set<string>(columns.map((column) => column.table_name))) {
        rows[table] = (await query(`SELECT row_to_json(t)::text AS row FROM "${table}" t ORDER BY 1`)).map((r) => r.row);
    }
    const files = docker(
        'run', '--rm', '--volume', 'vaultwarden-data:/data', '--entrypoint', 'sh', process.env.OFFICIAL_IMAGE,
        '-c', 'cd /data && find . -type f | sort | xargs sha256sum',
    );
    return { columns: JSON.stringify(columns), rows, files };
}

/** Starts another image, and checks that this alone changed none of the data. */
async function switchTo(browser: Browser, image: string, env = {}) {
    before = await snapshot();
    await startVault(browser, image, env);
    const after = await snapshot();
    docker('start', 'vaultwarden');
    await utils.waitFor('/', browser);

    const added = Object.keys(after.rows).filter((table) => !(table in before.rows));
    console.log(`Tables: ${Object.keys(before.rows).length}, rows: ${Object.values(before.rows).flat().length}, added: ${added}`);
    for (const table of Object.keys(before.rows)) {
        if (table === '__diesel_schema_migrations') {
            expect(after.rows[table]).toEqual(expect.arrayContaining(before.rows[table]));
        } else {
            expect(after.rows[table], table).toEqual(before.rows[table]);
        }
    }
    const old = (data: Data) => JSON.parse(data.columns).filter((column: any) => !added.includes(column.table_name));
    expect(old(after)).toEqual(old(before));
    expect(after.files).toBe(before.files);
    return added;
}

/** A tooltip can cover the button, so this doesn't click with the mouse. */
async function closeDialog(page: Page) {
    await page.getByTestId('bit-dialog-dismiss').dispatchEvent('click');
    await expect(page.getByTestId('bit-dialog-dismiss')).toHaveCount(0);
}

async function openAttachments(page: Page, name: string) {
    await page.getByRole('row').filter({ hasText: name }).getByLabel('Options').click();
    await page.getByRole('menuitem', { name: 'Attachments' }).click();
}

/** Creates an entry with an attachment and a text Send. */
async function addData(page: Page, version: string, name: string) {
    await logUser(test, page, accounts[version]);
    await createLogin(page, name, TOTP);
    entries[version].push(name);
    await openAttachments(page, name);
    await page.locator('app-cipher-attachments input[type="file"]').setInputFiles({
        name: 'notes.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from(`Attachment of ${name}`),
    });
    await page.locator('bit-dialog button[type="submit"]').click();
    await utils.checkNotification(page, 'Attachment saved');

    await logUser(test, page, accounts[version]);
    const text = `Text by ${version} from ${name}`;
    textSends.push({ text, url: await createTextSend(page, name, text) });
}

/** Goes through all that was created before. */
async function expectData(browser: Browser, page: Page) {
    for (const [version, names] of Object.entries(entries)) {
        await test.step(`The data of ${version}`, async () => {
            await logUser(test, page, accounts[version]);
            for (const name of names) {
                await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name, exact: true }).click();
                await page.getByTestId('copy-password').click();
                await utils.checkNotification(page, 'Password copied');
                expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('Entry password');
                await closeDialog(page);
                if (!name.startsWith('Shared')) {
                    await openAttachments(page, name);
                    const download = page.waitForEvent('download');
                    await page.getByRole('button', { name: 'Download notes.txt' }).click();
                    expect(readFileSync(await (await download).path(), 'utf8')).toBe(`Attachment of ${name}`);
                    await closeDialog(page);
                }
            }
        });
    }
    await test.step('The text Sends', async () => {
        for (const { url, text } of textSends) {
            const recipient = await (await browser.newContext()).newPage();
            await recipient.goto(url, { waitUntil: 'domcontentloaded' });
            await expect(recipient.getByRole('heading', { name: 'View Send' })).toBeVisible();
            await expect(recipient.locator('input, textarea').first()).toHaveValue(text);
            await recipient.context().close();
        }
    });
}

async function config(request: APIRequestContext) {
    return await (await request.get('/api/config')).json();
}

test.describe.configure({ mode: 'serial', timeout: 600_000 });
test.beforeAll(startMailServer);
test.afterAll(stopMailServer);

test('Data on the official version', async ({ browser, page, request }) => {
    await startVault(browser, process.env.OLD_IMAGE);
    await createAccount(test, page, accounts.v1);
    await startVault(browser, process.env.OFFICIAL_IMAGE);
    officialConfig = await config(request);
    await createAccount(test, page, accounts.v2);
    expect(await query('SELECT email, security_version FROM users ORDER BY security_version')).toEqual([
        { email: accounts.v2.email, security_version: 2 },
        { email: accounts.v1.email, security_version: null },
    ]);

    await addData(page, 'v1', 'Official v1');
    await addData(page, 'v2', 'Official v2');

    await test.step('An organisation with both accounts', async () => {
        await logUser(test, page, accounts.v1);
        await orgs.create(test, page, 'Test');
        await orgs.members(test, page, 'Test');
        const mails = mailserver.buffer(accounts.v2.email);
        await orgs.invite(test, page, 'Test', accounts.v2.email);
        const invitation = await mails.expect((mail) => mail.subject === 'Join Test');
        mails.close();
        const member = await (await browser.newContext()).newPage();
        await member.setContent(invitation.html);
        await member.goto(await member.getByTestId('invite').getAttribute('href'));
        await member.getByRole('button', { name: 'Continue' }).click();
        await member.getByRole('textbox', { name: 'Master password * (required)', exact: true }).fill(accounts.v2.password);
        await member.getByRole('button', { name: 'Log in', exact: true }).click();
        await utils.checkNotification(member, 'Successfully accepted your invitation');
        await logUser(test, page, accounts.v1);
        await orgs.members(test, page, 'Test');
        await orgs.confirm(test, page, 'Test', accounts.v2.email);

        await logUser(test, page, accounts.v1);
        await createLogin(page, 'Shared by the organisation', undefined, { owner: 'Test' });
        entries.v1.push('Shared by the organisation');
        entries.v2.push('Shared by the organisation');
    });
    await expectData(browser, page);
});

test('Our image without the setting behaves like the official one', async ({ browser, page, request }) => {
    const added = await switchTo(browser, process.env.NEW_IMAGE);
    expect(added.sort()).toEqual(['sends_authenticator', 'sends_authenticator_pending']);
    const { version, gitHash, ...ours } = await config(request);
    const { version: officialVersion, gitHash: officialGitHash, ...official } = officialConfig;
    expect(ours).toEqual(official);
    expect(version).toBe(officialVersion);

    await expectData(browser, page);
    for (const account of Object.values(accounts)) {
        await logUser(test, page, account);
        await page.getByRole('row').filter({ hasText: 'Official' }).getByLabel('Options').click();
        await expect(page.getByRole('menuitem', { name: 'Attachments' })).toBeVisible();
        await expect(page.getByRole('menuitem', { name: 'Share via link' })).toHaveCount(0);
        await page.keyboard.press('Escape');
    }
    await addData(page, 'v1', 'Ours v1');
    await addData(page, 'v2', 'Ours v2');
});

/** Shares an entry of each account, and opens the links. */
async function shareEntries(browser: Browser, page: Page) {
    for (const [version, account] of Object.entries(accounts)) {
        await logUser(test, page, account);
        const recipient = await openAsRecipient(browser, await share(page, `Ours ${version}`));
        await toggle(recipient).click();
        await expectCode(recipient, otp);
    }
}

test('Our image with the setting', async ({ browser, page }) => {
    expect(await switchTo(browser, process.env.NEW_IMAGE, SHARING)).toEqual([]);
    await expectData(browser, page);
    await shareEntries(browser, page);
});

test('Back on the official image, with shared entries left', async ({ browser, page }) => {
    // The setting stays, as a forgotten one would
    expect(await switchTo(browser, process.env.OFFICIAL_IMAGE, SHARING)).toEqual([]);
    await expectData(browser, page);

    // The official version lists a shared entry without its data, and its Send page fails on that. The front page of
    // this fork gives this line for the way back.
    expect(await query('SELECT 1 FROM sends WHERE atype = 2')).toHaveLength(2);
    await query('DELETE FROM sends WHERE atype = 2');
    expect(await query('SELECT 1 FROM sends_authenticator')).toHaveLength(0);
    await addData(page, 'v1', 'Back v1');
    await addData(page, 'v2', 'Back v2');
    await expectData(browser, page);
});

test('Our image again', async ({ browser, page }) => {
    expect(await switchTo(browser, process.env.NEW_IMAGE, SHARING)).toEqual([]);
    await expectData(browser, page);
    await shareEntries(browser, page);
});
