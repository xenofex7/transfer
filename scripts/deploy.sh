#!/usr/bin/env bash
set -euo pipefail

# ─────────────────────────────────────────────────────────
# deploy.sh — Tag and release a new version of transfer
#
# Usage:
#   ./scripts/deploy.sh           # auto-increment patch (v1.0.1 -> v1.0.2)
#   ./scripts/deploy.sh patch     # auto-increment patch (v1.0.1 -> v1.0.2)
#   ./scripts/deploy.sh minor     # auto-increment minor (v1.0.1 -> v1.1.0)
#   ./scripts/deploy.sh major     # auto-increment major (v1.0.1 -> v2.0.0)
#   ./scripts/deploy.sh v1.2.0    # explicit version
#   -q, --quiet                   # accepted for parity; CI is always polled quietly
#
# Steps:
#   1. Validate version argument or auto-increment patch/minor/major
#   2. Check for clean working tree and current branch
#   3. Run go vet
#   4. Run go test -race
#   5. Generate CHANGELOG entry from git log (Claude CLI optional)
#   6. Commit CHANGELOG.md if it changed
#   7. Create annotated git tag with release notes
#   8. Push commit + tag to origin
#   9. Create GitHub Release (triggers GHCR build)
#  10. Wait for GitHub Actions to build + push the image to GHCR
#  11. Trigger Watchtower on br-docker (on-demand rollout)
# ─────────────────────────────────────────────────────────

cd "$(dirname "$0")/.."

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# ── 1. Resolve current and target version ─────────────────
VERSION_ARG=""
for arg in "$@"; do
  case "$arg" in
    -q|--quiet) ;;
    -*) error "Unknown option: $arg" ;;
    *)
      [[ -n "$VERSION_ARG" ]] && error "Only one version argument allowed"
      VERSION_ARG="$arg"
      ;;
  esac
done

# Latest tag, e.g. "v1.0.1". Empty if no tag yet.
CURRENT_TAG=$(git describe --tags --abbrev=0 2>/dev/null || echo "")
CURRENT_VERSION="${CURRENT_TAG#v}"

if [[ -z "$VERSION_ARG" || "$VERSION_ARG" =~ ^(patch|minor|major)$ ]]; then
  BUMP="${VERSION_ARG:-patch}"
  if [[ -z "$CURRENT_VERSION" ]]; then
    error "No previous tag found. Pass an explicit version, e.g. v0.1.0"
  fi
  IFS='.' read -r MAJOR MINOR PATCH <<< "$CURRENT_VERSION"
  case "$BUMP" in
    patch) PATCH=$((PATCH + 1)) ;;
    minor) MINOR=$((MINOR + 1)); PATCH=0 ;;
    major) MAJOR=$((MAJOR + 1)); MINOR=0; PATCH=0 ;;
  esac
  SEMVER="${MAJOR}.${MINOR}.${PATCH}"
  TAG="v${SEMVER}"
  info "Auto-incrementing ${BUMP}"
elif [[ "$VERSION_ARG" =~ ^v?([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  SEMVER="${BASH_REMATCH[1]}"
  TAG="v${SEMVER}"
else
  error "Invalid version format: $VERSION_ARG (expected vX.Y.Z, patch, minor, or major)"
fi

info "Current version: ${CURRENT_TAG:-none}"
info "New version:     ${TAG}"
echo ""

# Refuse to release a tag that already exists.
if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  error "Tag ${TAG} already exists"
fi

# ── 2. Working tree + branch ──────────────────────────────
if [[ -n "$(git status --porcelain)" ]]; then
  error "Working tree is not clean. Commit or stash your changes first."
fi

BRANCH=$(git branch --show-current)
if [[ "$BRANCH" != "main" ]]; then
  warn "You are on branch '${BRANCH}', not 'main'. Continue? (y/N)"
  read -r CONFIRM
  [[ "$CONFIRM" =~ ^[yY]$ ]] || exit 0
fi
ok "Working tree is clean (branch: ${BRANCH})"

if command -v gitleaks > /dev/null; then
  info "Scanning git history for secrets..."
  gitleaks git --redact --no-banner --verbose .
  ok "No secrets found"
else
  warn "gitleaks not installed (brew install gitleaks) - skipping secret scan"
fi

# ── 3. go vet ─────────────────────────────────────────────
info "Running go vet..."
go vet ./...
ok "go vet passed"

# ── 4. go test ────────────────────────────────────────────
info "Running go test -race..."
go test -race ./...
ok "tests passed"

# ── 5. Generate CHANGELOG entry ───────────────────────────
info "Collecting commits since ${CURRENT_TAG:-the beginning of history}..."

if [[ -n "$CURRENT_TAG" ]]; then
  COMMIT_RANGE="${CURRENT_TAG}..HEAD"
else
  COMMIT_RANGE="HEAD"
fi

COMMITS=""
while IFS= read -r line; do
  msg="${line#* }"
  case "$msg" in
    Release\ v*|Merge\ *) continue ;;
  esac
  COMMITS+="${msg}"$'\n'
done < <(git log "$COMMIT_RANGE" --oneline --no-merges 2>/dev/null || git log --oneline --no-merges)

if [[ -z "$(echo "$COMMITS" | tr -d '[:space:]')" ]]; then
  warn "No new commits since ${CURRENT_TAG}. Aborting."
  exit 1
fi

TODAY=$(date +%Y-%m-%d)

# Use Claude CLI to summarise commits if available; fall back to a raw list.
CHANGELOG_BODY=""
if command -v claude &> /dev/null; then
  info "Summarising commits with Claude..."
  PROMPT="Du schreibst den Changelog für transfer, ein selbst-gehostetes File-Sharing-Tool.

Schreibe basierend auf diesen Git-Commits einen kurzen, technisch-faktischen Changelog-Abschnitt auf Englisch.

Commits:
${COMMITS}

Regeln:
- Verwende diese Kategorien (nur wenn passend, leere weglassen): ### Added, ### Changed, ### Fixed, ### Removed
- Jeder Eintrag beginnt mit '- ' und beschreibt eine konkrete Aenderung
- Faktisch und knapp, kein Marketing-Text, keine Emojis
- Maximal 8 Eintraege insgesamt; trivial commits (typos, formatting, dependency bumps ohne Effekt) zusammenfassen oder weglassen
- Kein Text davor oder danach (keine Einleitung, keine Anmerkungen), nur die Kategorien mit Eintraegen
- Beispiel guter Eintrag: '- Auto-create the temp folder on startup so any TEMP_PATH value works'"

  CHANGELOG_BODY=$(echo "$PROMPT" | claude --print 2>/dev/null | awk '/^(### |- |$)/ { l[n++] = $0 } END { s = 0; e = n - 1; while (s < n && l[s] == "") s++; while (e >= s && l[e] == "") e--; for (i = s; i <= e; i++) print l[i] }' || echo "")
fi

if grep -q '^- ' <<< "$CHANGELOG_BODY"; then
  CHANGELOG_ENTRY="## [${SEMVER}] - ${TODAY}"$'\n\n'"${CHANGELOG_BODY}"
  ok "Changelog generated by Claude"
else
  CHANGELOG_ENTRY="## [${SEMVER}] - ${TODAY}"$'\n\n'"### Changes"
  while IFS= read -r line; do
    [[ -n "$line" ]] && CHANGELOG_ENTRY+=$'\n'"- ${line}"
  done <<< "$COMMITS"
  warn "Falling back to raw commit list"
fi

# Insert into CHANGELOG.md after [Unreleased] header.
if [[ -f CHANGELOG.md ]]; then
  TEMP_FILE=$(mktemp)
  ENTRY_FILE=$(mktemp)
  echo "$CHANGELOG_ENTRY" > "$ENTRY_FILE"
  awk '
    /^## \[Unreleased\]/ {
      print $0
      print ""
      while ((getline line < "'"$ENTRY_FILE"'") > 0) print line
      print ""
      skip = 1
      next
    }
    skip && /^## \[/ {
      skip = 0
    }
    !skip { print }
  ' CHANGELOG.md > "$TEMP_FILE"
  mv "$TEMP_FILE" CHANGELOG.md
  rm -f "$ENTRY_FILE"
  ok "CHANGELOG.md updated"
else
  cat > CHANGELOG.md <<EOF
# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

${CHANGELOG_ENTRY}
EOF
  ok "CHANGELOG.md created"
fi

echo ""
echo -e "${CYAN}-- Changelog Entry --------------------${NC}"
echo "$CHANGELOG_ENTRY"
echo -e "${CYAN}---------------------------------------${NC}"
echo ""

# ── 6. Commit CHANGELOG ───────────────────────────────────
if [[ -n "$(git status --porcelain CHANGELOG.md)" ]]; then
  info "Committing CHANGELOG.md..."
  git add CHANGELOG.md
  git commit -m "$(cat <<EOF
Release ${TAG}

- Update CHANGELOG with release notes
EOF
)"
  ok "Committed"
else
  warn "CHANGELOG.md unchanged - skipping commit"
fi

# ── 7. Annotated tag ──────────────────────────────────────
info "Creating tag ${TAG}..."
git tag -a "$TAG" -m "$(cat <<EOF
Release ${TAG}

${CHANGELOG_ENTRY}
EOF
)"
ok "Tag ${TAG} created"

# ── 8. Push branch + tag ──────────────────────────────────
info "Pushing to origin..."
git push origin "$BRANCH"
git push origin "$TAG"
ok "Pushed commit and tag"

# ── 9. GitHub Release (gh CLI) ────────────────────────────
if command -v gh &> /dev/null; then
  info "Creating GitHub Release..."
  gh release create "$TAG" \
    --title "Release ${TAG}" \
    --notes "$CHANGELOG_ENTRY" \
    --latest
  ok "GitHub Release created - GHCR build will start automatically"
else
  warn "gh CLI not installed - create the release manually on GitHub"
  REMOTE_PATH=$(git remote get-url origin | sed -e 's|.*github.com[:/]||' -e 's|\.git$||')
  warn "  https://github.com/${REMOTE_PATH}/releases/new?tag=${TAG}"
fi

# ── 10. Wait for GitHub Actions (build + push to GHCR) ────
# We must wait until the new image is on GHCR before triggering Watchtower -
# otherwise Watchtower would just pull the previous image again.
DEPLOY_OK=true
if command -v gh &> /dev/null; then
  info "Waiting for GitHub Actions (build + push to GHCR)..."
  SHA=$(git rev-parse HEAD)

  # Runs register one by one: the test run on the main push shows up before
  # the image build on the tag. Keep gathering until the image build is there.
  IMAGE_WORKFLOW="Build and publish container image"
  RUNS=""
  for _ in $(seq 1 24); do
    RUNS=$(gh run list --limit 20 --json databaseId,headSha,workflowName \
             --jq '.[] | select(.headSha=="'"$SHA"'") | "\(.databaseId) \(.workflowName)"' 2>/dev/null || echo "")
    grep -q "$IMAGE_WORKFLOW" <<< "$RUNS" && break
    sleep 5
  done
  RUN_IDS=$(awk '{print $1}' <<< "$RUNS")

  if ! grep -q "$IMAGE_WORKFLOW" <<< "$RUNS"; then
    warn "No image build found for ${SHA:0:7} - check GitHub Actions manually"
    DEPLOY_OK=false
  else
    for RUN_ID in $RUN_IDS; do
      while true; do
        STATUS=$(gh run view "$RUN_ID" --json status --jq '.status' 2>/dev/null || echo "completed")
        [[ "$STATUS" == "completed" ]] && break
        sleep 15
      done
      CONCLUSION=$(gh run view "$RUN_ID" --json conclusion --jq '.conclusion' 2>/dev/null || echo "")
      if [[ "$CONCLUSION" == "success" ]]; then
        ok "CI run ${RUN_ID} passed"
      else
        RUN_URL=$(gh run view "$RUN_ID" --json url --jq '.url' 2>/dev/null || echo "")
        warn "CI run ${RUN_ID} ${CONCLUSION:-failed}"
        [[ -n "$RUN_URL" ]] && warn "  Run: ${RUN_URL}"
        DEPLOY_OK=false
      fi
    done
  fi
else
  warn "gh CLI not installed - cannot confirm the build; skipping Watchtower trigger"
  DEPLOY_OK=false
fi

$DEPLOY_OK || error "Build/CI did not pass cleanly for ${TAG}. Image may not be on GHCR - Watchtower was NOT triggered."
ok "All CI runs passed - new image is on GHCR"

# ── 11. Trigger Watchtower (on-demand deploy) ─────────────
# Watchtower on br-docker only polls at 02:00, so we trigger it via its
# HTTP-API to roll the new image out immediately. Reuses the shared
# trigger-watchtower.sh, which sources WATCHTOWER_URL/TOKEN from its own
# sibling .env. Override the path via the WATCHTOWER_REFRESH env var.
#
# Called WITHOUT an image argument on purpose: the ?image= filter is a silent
# no-op on the running Watchtower version (HTTP 200, nothing pulled). Watchtower
# updates every container whose image actually changed, so a full sweep is both
# correct and cheap.
WATCHTOWER_REFRESH="${WATCHTOWER_REFRESH:-$HOME/Development/docker-hosts/br-docker/trigger-watchtower.sh}"
# Give GHCR a moment to settle the :latest pointer after the build push -
# triggering too early makes Watchtower see no newer image.
WATCHTOWER_PREDELAY="${WATCHTOWER_PREDELAY:-30}"

if [[ -x "$WATCHTOWER_REFRESH" ]]; then
  if (( WATCHTOWER_PREDELAY > 0 )); then
    info "Waiting ${WATCHTOWER_PREDELAY}s for the registry tag to settle..."
    sleep "$WATCHTOWER_PREDELAY"
  fi
  info "Triggering Watchtower on-demand update..."
  if "$WATCHTOWER_REFRESH"; then
    ok "Watchtower triggered - new version is rolling out"
  else
    warn "Watchtower trigger failed. The release is published and the image"
    warn "is on GHCR; roll out manually with:"
    warn "  ${WATCHTOWER_REFRESH}"
    warn "(otherwise it goes live on the next 02:00 poll)"
  fi
else
  warn "Watchtower refresh script not found/executable: ${WATCHTOWER_REFRESH}"
  warn "Skipping on-demand deploy - Watchtower picks the image up at 02:00."
fi

echo ""
echo -e "${GREEN}=========================================${NC}"
echo -e "${GREEN}  Release ${TAG} complete!${NC}"
echo -e "${GREEN}=========================================${NC}"
echo ""
echo "  GHCR multi-arch image built and pushed by GitHub Actions."
echo ""
