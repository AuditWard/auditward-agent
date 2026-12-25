#!/usr/bin/env bash
# Creates the GitHub release of a published version (.github/workflows/release.yml).
#
#   github_release.sh <version> <packages>   <packages> is a checkout of the packages branch
#
# It needs gh with GH_TOKEN and GH_REPO. It stops without creating anything unless the tag v<version> exists, has no
# release yet, and every file matches the SHA256SUMS that the release key signed for this version.
set -euo pipefail

RELEASE_KEY=${AGENT_RELEASE_KEY:-95B4D244116DCF6C455BDB9BE3F527AE9C2D4C2A}
SITE=https://auditward.github.io/auditward-agent
KEY_FILE=auditward-agent.asc

fail() {
  echo "github_release.sh: $1" >&2
  exit 1
}

VERSION=${1-}
PACKAGES=${2:?usage: github_release.sh <version> <packages>}
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "'$VERSION' is not a release version (major.minor.patch)"
TAG="v$VERSION"

gh api --silent "repos/$GH_REPO/git/ref/tags/$TAG" || fail "the tag $TAG does not exist in $GH_REPO"
if gh release view "$TAG" >/dev/null 2>&1; then
  fail "$TAG already has a release, so nothing was changed"
fi

WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/github-release.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
OUT="$WORK/files"
mkdir "$OUT"
mkdir -m 0700 "$WORK/gnupg"
export GNUPGHOME="$WORK/gnupg"

RELEASE="$PACKAGES/releases/$VERSION"
cp "$RELEASE/SHA256SUMS" "$RELEASE/SHA256SUMS.sig" "$RELEASE/SHA256SUMS.sigstore.json" "$OUT/"
gpg --batch --quiet --dearmor --output "$WORK/key.gpg" "$PACKAGES/$KEY_FILE"
STATUS=$(gpgv --status-fd 1 --keyring "$WORK/key.gpg" "$OUT/SHA256SUMS.sig" "$OUT/SHA256SUMS" 2>/dev/null) ||
  fail 'the signature of SHA256SUMS does not verify'
grep -q "^\[GNUPG:\] VALIDSIG $RELEASE_KEY " <<<"$STATUS" || fail "SHA256SUMS is not signed with the release key $RELEASE_KEY"
[ "$(head -n 1 "$OUT/SHA256SUMS")" = "version $VERSION" ] || fail "SHA256SUMS is signed for another version, not $VERSION"

FILES=(
  "apt/pool/auditward-agent_${VERSION}_amd64.deb"
  "apt/pool/auditward-agent_${VERSION}_arm64.deb"
  "yum/x86_64/auditward-agent-$VERSION-1.x86_64.rpm"
  "yum/aarch64/auditward-agent-$VERSION-1.aarch64.rpm"
  "releases/$VERSION/auditward-agent-linux-amd64"
  "releases/$VERSION/auditward-agent-linux-arm64"
  "releases/$VERSION/auditward-agent-$VERSION.cdx.json"
  "releases/$VERSION/auditward-agent.service"
  "releases/$VERSION/install.sh"
)
LISTED=$(tail -n +2 "$OUT/SHA256SUMS" | awk '{ print $2 }' | LC_ALL=C sort)
[ "$LISTED" = "$(printf '%s\n' "${FILES[@]##*/}" | LC_ALL=C sort)" ] || fail 'SHA256SUMS does not list exactly the release files'
for file in "${FILES[@]}"; do
  cp "$PACKAGES/$file" "$RELEASE/${file##*/}.sigstore.json" "$OUT/"
done
(cd "$OUT" && tail -n +2 SHA256SUMS | sha256sum --check --strict) || fail 'a file does not match SHA256SUMS'

cat >"$WORK/notes.md" <<NOTES
Signed binaries and packages of the AuditWard agent for Linux servers, for x86_64 (amd64) and arm64.

## Install

\`\`\`
curl -fsSLO --proto '=https' --proto-redir '=https' $SITE/releases/$VERSION/install.sh && sudo sh install.sh
\`\`\`

The script asks for your project's enrollment token and checks the signature of what it downloads.

## Verify a download

Save \`SHA256SUMS\`, \`SHA256SUMS.sig\` and the files you want in one folder, then run this there:

\`\`\`
curl -fsSLO --proto '=https' --proto-redir '=https' $SITE/$KEY_FILE
gpg --dearmor $KEY_FILE
gpgv --keyring ./$KEY_FILE.gpg SHA256SUMS.sig SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
\`\`\`

\`gpgv\` must report a good signature from the key \`95B4 D244 116D CF6C 455B DB9B E3F5 27AE 9C2D 4C2A\`. \`sha256sum\` also warns about one line, which is the version at the top of the list.

The two "Source code" archives below are added by GitHub. You do not need them to install the agent.
NOTES

gh release create "$TAG" "$OUT"/* --verify-tag --title "AuditWard agent $VERSION" --notes-file "$WORK/notes.md"
echo "Created the release $TAG with $(find "$OUT" -type f | wc -l) files"
