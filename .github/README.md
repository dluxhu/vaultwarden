# Vaultwarden, dluxhu's fork

A fork of [Vaultwarden](https://github.com/dani-garcia/vaultwarden) that adds a few patches to its stable releases.
It has no connection to Vaultwarden or Bitwarden. Report problems with this fork [here](https://github.com/dluxhu/vaultwarden/issues), not upstream.

## Patches

- **Share an entry by link** (Item Sends, upstream pull request 7783 by Diego Amorim): only the given email addresses can open the link, and it can be limited to one opening ([#1](https://github.com/dluxhu/vaultwarden/pull/1)).
- **Authenticator codes in a shared entry**: the recipient clicks to reveal the current code, and it refreshes for about 2 minutes. The server calculates the codes, so the recipient never gets the authenticator secret ([#2](https://github.com/dluxhu/vaultwarden/pull/2)). Its web vault part is in [vw_web_builds](https://github.com/dluxhu/vw_web_builds).

## Use it

Each [release](https://github.com/dluxhu/vaultwarden/releases) lists its image, for linux/amd64 and based on Alpine: `ghcr.io/dluxhu/vaultwarden:<version>`.
There is no `latest` tag. Vaultwarden's own [documentation](https://github.com/dani-garcia/vaultwarden/wiki) applies. Make a backup before you switch, because the patches change the database.

Sharing entries needs SMTP and this setting:

```
EXPERIMENTAL_CLIENT_FEATURE_FLAGS=pm-34203-temporary-item-sharing
```

Share logins from the web vault. The server refuses to share a login from another app when it has an authenticator, or when the server can't tell.

## Maintenance

[docs/fork/PATCHES.md](../docs/fork/PATCHES.md) has the patch list and the release steps. Vaultwarden's own README is [here](../README.md), and the license is the same: [AGPL-3.0](../LICENSE.txt).
