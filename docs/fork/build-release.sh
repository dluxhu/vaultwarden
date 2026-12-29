#!/usr/bin/env bash
# Makes release/<version>, its tag and release/latest from the patch branches on origin, see PATCHES.md. Pushes nothing.
# Usage: docs/fork/build-release.sh [<upstream tag>], by default the newest stable one
set -euo pipefail

die() {
    echo "build-release: $*" >&2
    exit 1
}

cd "$(git rev-parse --show-toplevel)"
for ident in GIT_AUTHOR_IDENT GIT_COMMITTER_IDENT; do
    [[ "$(git var "${ident}")" == *@users.noreply.github.com\>* ]] || die "${ident} is not a GitHub noreply address"
done
git fetch --quiet --tags upstream
git fetch --quiet --tags origin

stable='^[0-9]+\.[0-9]+\.[0-9]+$'
base="${1:-$(git tag --list | grep -E "${stable}" | sort -V | tail -n 1)}"
[[ "${base}" =~ ${stable} ]] || die "not a stable tag: ${base}"
last="$(git tag --list "${base}-dlux.*" | sed 's/.*\.//' | sort -n | tail -n 1)"
version="${base}-dlux.$((${last:-0} + 1))"

branches="$(git show origin/dlux/fork-setup:docs/fork/PATCHES.md |
    sed -n '/^## Release order/,/^## Follow/s/^[0-9]*\. `\([^`]*\)`.*/\1/p')"
[[ -n "${branches}" ]] || die "no release order in PATCHES.md"

worktree="$(mktemp -d)/release"
git worktree add --quiet -b "release/${version}" "${worktree}" "${base}"
trap 'git worktree remove --force "${worktree}"' EXIT

applied=()
for branch in ${branches}; do
    tip="$(git rev-parse "origin/${branch}^{commit}")"
    git merge-base --is-ancestor "${base}" "${tip}" || die "${branch} is not based on ${base}, merge it first"
    # A stacked branch has the commits of an earlier one, which are in the release already
    from="$(git rev-parse "${base}^{commit}")"
    for earlier in ${applied[@]+"${applied[@]}"}; do
        common="$(git merge-base "${earlier}" "${tip}")"
        if [[ "${common}" == "${earlier}" ]]; then
            from="${earlier}"
        elif ! git merge-base --is-ancestor "${common}" "${base}"; then
            die "${branch} is stacked on an older state of an earlier branch, merge that first"
        fi
    done
    applied+=("${tip}")

    patch="$(git commit-tree "${tip}^{tree}" -p "${from}" -m "${branch}")"
    git -C "${worktree}" -c rerere.autoUpdate=true cherry-pick --no-commit "${patch}" ||
        [[ -z "$(git -C "${worktree}" diff --name-only --diff-filter=U)" ]] ||
        die "conflict in ${branch}, resolve it there. Clean up with: git branch -D release/${version}"
    git -C "${worktree}" commit --quiet -m "${branch} (${tip:0:8})" \
        -m "$(git log --no-merges --format='Co-authored-by: %an <%ae>%n%(trailers:key=Co-authored-by)' "${from}..${tip}" |
            sed '/^$/d; s/^Co-Authored-By/Co-authored-by/' | sort -u)"
done

git -C "${worktree}" tag --annotate "${version}" -m "${version}"
git branch --force release/latest "${version}^{commit}"
git log --oneline "${base}..${version}"
echo "To publish it:"
echo "  git push origin release/${version} ${version} && git push --force-with-lease origin release/latest"
