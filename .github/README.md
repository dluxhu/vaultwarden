# Vaultwarden, dluxhu's fork

A fork of [Vaultwarden](https://github.com/dani-garcia/vaultwarden) that adds a few patches to its stable releases.
It has no connection to Vaultwarden or Bitwarden. Report problems with this fork [here](https://github.com/dluxhu/vaultwarden/issues), not upstream.

## Patches

- **Share an entry by link** (Item Sends, upstream pull request 7783 by Diego Amorim): only the given email addresses can open the link, and it can be limited to one opening ([#1](https://github.com/dluxhu/vaultwarden/pull/1)).
- **Authenticator codes in a shared entry**: the recipient clicks to reveal the current code, and it refreshes for about 2 minutes. The server calculates the codes, so the recipient never gets the authenticator secret ([#2](https://github.com/dluxhu/vaultwarden/pull/2)). Its web vault part is in [vw_web_builds](https://github.com/dluxhu/vw_web_builds).
- **The link stays on the screen**: after an entry is shared, a dialog shows the link with a copy button. The recipients get no email with it, so you send it to them ([vw_web_builds#1](https://github.com/dluxhu/vw_web_builds/pull/1)).

## Use it

Each [release](https://github.com/dluxhu/vaultwarden/releases) lists its image, for linux/amd64 and based on Alpine: `ghcr.io/dluxhu/vaultwarden:<version>`.
There is no `latest` tag. Vaultwarden's own [documentation](https://github.com/dani-garcia/vaultwarden/wiki) applies.

Sharing entries needs SMTP and this setting:

```
EXPERIMENTAL_CLIENT_FEATURE_FLAGS=pm-34203-temporary-item-sharing
```

Add it to the list, separated by a comma, if you have other flags there. If you saved settings on the admin page, change it there, because those win. Without this setting, the image behaves like the official one.

Share logins from the web vault. The server refuses to share a login from another app when it has an authenticator, or when the server can't tell.

## Switch from the official image and back

Make a backup of the database and the data folder first. Then replace the image; the settings and the data stay. On its first start, the image adds two tables to the database and leaves the others as they are (on MySQL and MariaDB, it also makes the column `sends.data` larger).

The official image of the same version works on that database again. Before you go back, delete the shared entries, in the web vault under Send or all at once with this SQL statement:

```sql
DELETE FROM sends WHERE atype = 2;
```

The official version can't handle them: its Send page stays empty for an account that has one, and a mobile app may fail to sync.

Do the same if you keep this image but remove the setting: a user with a hidden shared entry can't rotate the account's encryption key until the entry is deleted, at the latest 31 days after it was shared.

Each release is tested this way on PostgreSQL 17, with accounts, entries, attachments, an organization and text Sends.

## Maintenance

[docs/fork/PATCHES.md](../docs/fork/PATCHES.md) has the patch list and the release steps. Vaultwarden's own README is [here](../README.md), and the license is the same: [AGPL-3.0](../LICENSE.txt).
