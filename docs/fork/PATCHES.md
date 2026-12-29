# Patches of this fork

The fork adds the patches below to the stable releases of [Vaultwarden](https://github.com/dani-garcia/vaultwarden).
`docs/fork/build-release.sh` reads the "Release order" list.

## Rules

- `main` mirrors upstream's `main`, and `upstream-stable` is upstream's newest stable tag. Neither has commits of ours.
- Each patch is one branch with one pull request in this fork. Its base is `upstream-stable`, or the branch it is stacked on.
- Nothing merges in the fork. A branch stays open until a stable upstream release has the change, or we drop it.
- Normal commits only: no amend, no force-push. Turn on `git config rerere.enabled true`.
- Only `dlux/fork-setup` changes this file, `.github/README.md` and the `fork-*` workflows.
- Offer nothing upstream without the owner's word.
- At most one release a week. Its version is `<upstream version>-dlux.<N>`.

## Release order

1. `dlux/item-sends` - from upstream: Item Sends, upstream pull request 7783 with its author's commits (#1). Drop it when a stable release has it.
2. `dlux/send-authenticator` - ours: the server calculates the authenticator codes of a shared login (#2). Stacked on `dlux/item-sends`. Not offered upstream. Needs the branch of the same name in dluxhu/vw_web_builds.
3. `dlux/fork-setup` - fork only: this file, the front page, the checks and the release workflow (#3).

## Web vault

These branches are in dluxhu/vw_web_builds. Their base is `upstream-stable` there, the commit that upstream's web vault release was built from.

- `dlux/send-authenticator` - ours: the web vault part of the server's branch of the same name. Not offered upstream.
- `dlux/share-link-dialog` - ours: a dialog shows the new link after an entry is shared (dluxhu/vw_web_builds#1). Needs only Item Sends. Not offered upstream.
- `dlux/next` - both, merged. The next release takes its commit as `<commit>`. After a change to one of the two, merge it into `dlux/next`.

## Follow a new upstream release

1. Fast-forward `main` to upstream's `main`, and `upstream-stable` to the new tag. Push both and the tag.
2. Merge the tag into each branch in release order. In a stacked branch, merge the branch it is stacked on instead. Resolve a conflict on the branch that owns the change.
3. Do the same in dluxhu/vw_web_builds, on the commit that upstream's web vault release was built from.
4. Push, and check each branch: `gh workflow run fork-ci.yml -f ref=<branch>`.

If upstream pull request 7783 got new commits, take them over into `dlux/item-sends` with `git cherry-pick`, and merge that branch into `dlux/send-authenticator`.

## Release

1. Test the branches together, without publishing. `<commit>` is the full id of the commit in dluxhu/vw_web_builds:
   `gh workflow run fork-release.yml -f version=<version> -f web-vault=<commit> -f ref=dlux/send-authenticator`
2. `docs/fork/build-release.sh` makes the branch `release/<version>` with one commit per patch, the tag and `release/latest`. It pushes nothing, and prints the push commands.
3. After the push: `gh workflow run fork-release.yml -f version=<version> -f web-vault=<commit> -f publish=true`

The workflow runs all checks and these browser tests (`playwright/fork`), all on PostgreSQL:

- update a server with data from the previous upstream release, and go through sharing;
- switch from the official image of the same version to ours and back, and compare every row and file;
- upstream's own browser tests, on the official image and on ours.

After a change to these tests, `gh workflow run fork-browser.yml` runs them on the image of an earlier run.

At the end, the release workflow pushes the tested image to `ghcr.io/dluxhu/vaultwarden:<version>` and creates the GitHub release with the web vault and its checksum.
Upstream's own release, cleanup and scheduled workflows are disabled in this fork.
