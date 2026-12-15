# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.12.1] - 2026-12-15

### Changed
- Build the Docker image with Go 1.27.5 on Alpine 3.25 (previously Go 1.26.10 on Alpine 3.24), and run the CI test matrix on Go 1.27.5 to match
- Update Go dependencies, including gorilla/mux 1.8.1, gorilla/handlers 1.5.2, bluemonday 1.0.27, go-htpasswd 1.2.5, urfave/cli 2.27.7 and golang.org/x/crypto 0.61.0
- Pin GitHub Actions in the CI workflows to fixed versions and update them

### Fixed
- Update golang.org/x/net to v0.64.0 for a security fix (now at v0.65.0)
- Write the Go and Alpine base image tags directly in the Dockerfile, so automated updates no longer produce image tags that do not exist

## [1.12.0] - 2026-12-09

### Added
- Reject uploads that exceed the size limit before sending and show a message with the limit

### Changed
- Rewrite error messages in plain language for non-technical users
- Mark changelog groups with a coloured dot instead of colouring the label text
- Use the neutral ink colour for the copied state of icon buttons

## [1.11.7] - 2026-12-07

### Fixed
- Prevent the admin file list from crashing when it contains empty files

## [1.11.6] - 2026-12-07

### Fixed
- Match logo size and position on the login page to the upload page

## [1.11.5] - 2026-12-07

### Added
- Upload files above 50 MB in 50 MiB chunks so they pass Cloudflare's 100 MB request limit
- Add `/upload-chunks` endpoints to start, append, finish and abort a chunked upload
- Retry failed chunks and resume from the offset the server reports
- Drop chunked uploads after one hour without activity

## [1.11.4] - 2026-12-06

### Added
- Accept `patch`, `minor` and `major` arguments in `scripts/deploy.sh` to choose which part of the version gets bumped
- Accept `-q`/`--quiet` in the deploy script to match the shared deploy template

### Changed
- Deploy script now rejects unknown options and more than one version argument

### Fixed
- Refresh the session cookie Max-Age on every authenticated request, so an active web login no longer expires 8h after sign-in

## [1.11.3] - 2026-12-06

### Changed
- Merge the Download button, QR code and direct URL on all download and preview pages into a single share card
- On wide screens the QR code sits next to the actions, on mobile it moves below them

### Added
- Copy button next to the direct URL, with a "Copied" tooltip and a toast
- Image previews now also show the direct URL

### Removed
- Separate QR and URL cards along with their unused styles

## [1.11.2] - 2026-12-03

### Changed
- Collapse the recently deleted list to five rows, with a More/Less toggle for the rest

## [1.11.1] - 2026-12-03

### Added
- Show the full release date and a relative day ("today", "2 weeks ago") next to each version in the changelog dialog
- Add a Close button to the changelog dialog footer

### Changed
- Render the changelog server-side with a dedicated parser instead of blackfriday/bluemonday; inline code stays formatted and HTML is escaped
- Hide the changelog preamble and the Unreleased section
- Colour the Added, Changed and Fixed group labels in the changelog dialog
- Rename the changelog dialog title to "What's new" and give it a fixed height so it does not jump while loading

## [1.11.0] - 2026-12-03

### Added
- Add separate create pages for users (`/admin/users/new`) and API tokens (`/account/tokens/new`), each with a back link and Cancel
- Add underline tabs for Files/Secrets, Settings and Account, selectable via `?tab=`
- Add a search field in the page head to filter files

### Changed
- Move the theme toggle from a floating button into the sidebar foot, next to the version
- Use full-width layout for Settings and the create pages so they match the other shell pages
- Show table headers in sentence case with tighter cell padding, and right-align the Size and Downloads headers
- Disable the delete button for the signed-in user (with a tooltip) instead of showing an alert dialog

### Removed
- Remove the GitHub link from the sidebar foot; it stays in the public footer

## [1.10.0] - 2026-12-03

### Added
- Open Graph and Twitter card meta tags on download and secret pages
- GitHub Pages landing site with SEO setup
- gitleaks secret scanning and Renovate dependency updates for the repository

### Changed
- Serve the preview page instead of the file to link-preview bots
- Admin and public pages now share the same design components
- Replace the per-row buttons in the admin file table with an actions menu
- Shorten site meta descriptions to fit search result snippets

### Fixed
- Admin file table no longer overflows, so the Expires and Links columns stay visible

## [1.9.1] - 2026-11-04

### Changed
- Reduce the default retention for signed-in uploads from 180 to 30 days

## [1.9.0] - 2026-11-04

### Changed
- Replace the Petrol look with a graphite and lime brand, dark theme by default, applied across all pages with slightly cooler graphite and neutral greys
- Redraw the favicon as a lime "t" on a graphite rounded square and show the logo and wordmark in the dark theme's ink and lime colours
- Mark the active sidebar item with a lime bar and icon instead of a tint, and round the active category tab as a pill
- Align styles with the DESIGN.md token and component specs and update the mobile breakpoint
- Update the README to match the current code and remove duplicated flag tables

### Fixed
- Harden archive routes, TOTP handling, access logging and panic responses
- Align the sidebar GitHub icon with the sign-out button
- Sync the docker-compose tagline default with the other tagline sources

## [1.8.4] - 2026-11-04

### Added
- Add a privacy policy link setting; when set, the link is shown in the footer
- Send an HSTS header and a Content-Security-Policy without `unsafe-inline`

### Changed
- Serve scripts and styles gzip-compressed
- Document the missing auth and heartbeat variables in `.env.example`

### Fixed
- Log the resolved client IP instead of the proxy address
- Make the mobile admin sidebar accessible

## [1.8.3] - 2026-11-03

### Added
- Add an "Auto-delete after ... days" field to Edit options so signed-in users can change an upload's retention
- Accept `maxDays` in the options PATCH endpoint, capped at the tier TTL; values that would put the expiry in the past are rejected

### Changed
- Store the upload time in the metadata and count Max-Days from it
- Show plain-text server errors in the save toast, with the HTTP status as fallback

## [1.8.2] - 2026-11-03

### Changed
- Create upload directories with 0750 and files with 0640 so host backup processes running under the group can read them
- Shrink the embedded logos to 600 px wide, from 822 KB and 314 KB down to 15 KB and 7 KB

## [1.8.1] - 2026-11-02

### Added
- Require the session CSRF token on every admin POST (users, settings, heartbeat, branding, secrets)
- Throttle failed password and TOTP attempts per IP and account, API token guesses per IP and download password attempts per file (10 per 15 minutes)
- Return 429 for throttled download password attempts

### Changed
- Reject the account password over Basic Auth when TOTP is enabled or required; API tokens keep working

### Fixed
- Validate the X-Real-Ip header before using it as the client address

## [1.8.0] - 2026-10-31

### Added
- Edit download limit and password directly from the admin file list

### Fixed
- Filter notes out of the changelog generated by deploy.sh
- Remove stray note from the v1.7.2 changelog entry

## [1.7.2] - 2026-10-30

### Added
- Show and edit the download limit and password of each uploaded file

### Changed
- Accept an https link as the footer contact in addition to an email address

### Fixed
- Make `deploy.sh` wait for the image build to finish before it continues

## [1.7.1] - 2026-10-30

### Changed
- Use Petrol-600 for links in the light theme and Petrol-200 plus a darker danger tone in the dark theme, so text contrast improves
- Keep success and status text in ink-soft and underline links on hover
- Build and test on Go 1.26.10 with Alpine 3.24
- Bump golang.org/x/text to v0.42.0 (GO-2026-5970) and golang.org/x/net to v0.60.0

### Fixed
- Reserve a fixed box for image and video previews so the layout no longer shifts while media loads
- Align the small border radius with DESIGN.md

### Removed
- Drop unused legacy alias tokens and dead component styles from the stylesheet

## [1.7.0] - 2026-10-30

### Added
- Show a QR code for one-time secret links
- Expire secrets after 24 hours for guests and after 7 days for signed-in users

### Changed
- Show the changelog only to signed-in users, including from the admin sidebar
- Sign out all of a user's sessions after an admin password reset
- Trust `X-Forwarded-For` only from private or loopback proxies and use the right-most public hop
- Generate tokens with `crypto/rand`, limit TOTP attempts to five per login and reject empty Basic Auth credentials

### Fixed
- Fix UI flicker: Inter is now self-hosted with preload, the theme toggle renders server-side, and dropzone drag and toast/modal transitions no longer flicker
- Fix storage and request edge cases: a malformed Referer no longer crashes the server, unsatisfiable Range requests return the whole file, and the text preview reader is now closed and size-limited

## [1.6.0] - 2026-09-15

### Added
- Add one-time secrets with client-side encryption, backed by a dedicated store, handlers and routes
- Add optional per-upload download passwords
- Add Files and Secrets tabs to the home page and the admin area
- Add public upload tiers and a sidebar layout for the admin area
- Trigger Watchtower from deploy.sh after the GHCR build, delayed by 30s

### Changed
- Apply the Petrol design baseline to the web UI and replace native browser hints and dialogs with own components
- Bind-mount the auth directory instead of the htpasswd file

### Fixed
- Fix TTL purge, the upload 2FA gate and secret id entropy; update to Go 1.25.11 and x/net v0.55.0 for govulncheck findings

## [1.5.3] - 2026-05-13

### Changed
- Restyle the auth and account pages to match the rest of the UI

## [1.5.2] - 2026-05-13

### Fixed
- Fix /login silently failing on a freshly booted container

## [1.5.1] - 2026-05-13

### Changed
- Restrict container image builds to release tags
- Skip image workflow runs for doc-only changes and cancel superseded runs
- Use time.Until in the account-token expiry test

## [1.5.0] - 2026-05-13

### Added
- Cookie-based login at `/login` with TOTP second factor, one-shot
  recovery codes, and CSRF tokens bound to the session
- Per-user API tokens at `/account` that authenticate via HTTP Basic
  Auth in place of the password, with optional expiry and revocation
- Server-side session store with sliding cookie expiry, 8h idle TTL
  and a 30d max lifetime by default
- Account self-service pages for 2FA enrolment, recovery-code
  regeneration and API token management
- `userMetaStore` sidecar (`<htpasswd>.meta.json`) for TOTP secrets,
  recovery code hashes and API token records
- `--auth-require-2fa`, `--auth-session-ttl` and
  `--auth-session-max-lifetime` flags

### Changed
- Browser routes (`/admin/*`, `/account`) now require a session
  cookie via the new `webAuthHandler`. API routes (upload, download,
  delete) keep HTTP Basic Auth, but a TOTP-enabled user must use an
  API token rather than their password on those routes
- Lowered bcrypt cost in tests so `go test -race` completes in
  seconds; production cost stays at 12

## [1.4.2] - 2026-05-07

### Added
- Dark-mode logo variant displayed in the README and web UI

### Fixed
- Restored the v1.4.1 changelog entry that was lost during a failed deploy auth

### Security
- Bump Go to 1.25.10 and golang.org/x/net to v0.53.0 to address govulncheck findings

## [1.4.1] - 2026-05-07

### Changed
- Pin the `:latest` container tag to release pushes only. Branch
  builds now stamp the binary with `git describe`, so the footer
  shows e.g. `v1.4.0-3-gabc1234` instead of a generic dev string.
- Rewrite the heartbeat section in the README in a friendlier
  first-person voice, mirroring the sibling-project style.
- Document the admin UI (`/admin/files`, `/admin/settings`,
  `/admin/users`), the webhook payload and the previously missing
  `--tagline` / `--web-path` flags. Fix mismatched defaults in the
  configuration tables.

### Fixed
- README badges were static and misleading. Replaced with shields
  pulling live data (latest tag, license, CI status, last commit,
  commit activity).

## [1.4.0] - 2026-05-06

### Added
- Heartbeat status card in admin settings showing current state and target
- Persisted toggle to enable or disable heartbeat at runtime

### Changed
- Heartbeat now defaults to on using a built-in target
- Heartbeat disabled in the dev launch config to avoid noise during local development
- Documented heartbeat default-on behavior including the source-IP caveat

### Removed
- Heartbeat-related variables from `.env.example` since configuration is now built-in and toggled in admin settings

## [1.3.1] - 2026-05-06

### Added
- Optional Umami analytics integration with a daily server heartbeat
- Umami tracker placeholder injected into user-facing templates
- Umami environment variables wired into the dev launch config

### Changed
- Documented Umami env vars in compose, env files, README, and changelog

## [1.3.0] - 2026-05-06

### Added
- Admin user management with `/admin/users` UI, backing store, and handlers
- htpasswd auth wired into the dev launch config with a live web-path mount

### Changed
- Switch htpasswd mount to read-write to support in-app user edits
- Replace logo and favicon with new branding
- Slim down the README and clean up remaining branding leftovers

### Fixed
- Correct logo aspect ratio and pad the admin meta line

### Removed
- Drop ClamAV: prescan, scan endpoint, sidecar from the deployment stack, and doc mentions

## [1.2.1] - 2026-05-04

### Changed
- Rename project from transfer.sh to transfer, including user-facing branding
- Rename environment variables from `TRANSFERSH_*` to `TRANSFER_*` and parametrise the data path
- Default Auto-delete form field to empty so the server-side default is applied
- Update default tagline to an English WeTransfer comparison
- Reframe README as a standalone repository and drop fork-related sections

## [1.2.0] - 2026-05-03

### Added
- Admin settings page at `/admin/settings` for runtime tagline and contact email
- Custom logo and favicon upload via admin settings
- Light/dark/system theme switch with persistent admin default
- Toast notifier and clickable changelog modal in the footer

### Changed
- Settings save and branding upload now use POST/Redirect/GET with toast feedback
- Adopted Lucide as the project-wide icon set
- Replaced terminal mono look with the system sans stack
- Design pass unifying 6px corners, fixed footer, dropzone, and icons

### Removed
- Client-side PGP encryption, along with the related tagline

### Fixed
- Deduplicated the 1.1.1 changelog block from the auto-generated entry

## [1.1.1] - 2026-05-03

### Fixed
- Large uploads (>25 MB) failing with HTTP 500 because clamd's default
  `StreamMaxLength` aborted the prescan stream. Ship a bundled `clamd.conf`
  that raises the stream / file / scan limits to 6 GiB.

### Added
- `CLAMAV_SCAN_TIMEOUT` env / `--clamav-scan-timeout` flag to lift the
  hard-coded 60 s scan timeout. Defaults to 60 s in code, 600 s in the
  shipped compose stack.

### Changed
- Rewrite ROADMAP to reflect v1.1.0 production state.

## [1.1.0] - 2026-05-02

### Added
- Admin dashboard at `/admin/files` with manual delete button and persisted deletion log
- Per-upload `Max-Days` and `Max-Downloads` inputs on the homepage
- Webhook events for downloads and deletions, authenticated with a bearer token
- Track `LastDownloadedAt` and always count downloads, even for one-shot links

### Changed
- Bump Go toolchain to 1.25 across Dockerfile and CI

### Removed
- Redundant admin footer, since the hostname is already shown in the header

### Fixed
- Incorrect `SA4000` staticcheck flag in the ratelimit isolation test

## [1.0.4] - 2026-05-02

### Added
- Upload webhook to notify external services on new uploads
- Token-bucket `ipLimiter` replacing the third-party `VojtechVitek/ratelimit` middleware

### Changed
- Replaced third-party middleware dependencies with in-tree implementations
- Bumped `cloudflare/circl` and `golang.org/x/net` to patch govulncheck CVEs
- Bumped govulncheck CI job to Go 1.25

### Removed
- `flake.nix` and `flake.lock` Nix flake files

## [1.0.3] - 2026-05-01

### Added
- Table of contents in README for easier navigation
- `SECURITY.md` with vulnerability disclosure policy and `llms.txt` for LLM crawlers
- govulncheck job in CI to scan dependencies for known vulnerabilities
- Security headers (CSP, X-Frame-Options, Referrer-Policy) and cache-control headers on responses
- `noindex` meta tag to prevent search engine indexing of the web UI

### Changed
- Improved accessibility with `focus-visible` outlines and `prefers-reduced-motion` support

### Removed
- `extras/` directory dropped as part of repository cleanup

### Fixed
- Critical findings from the project audit addressed

## [1.0.2] - 2026-05-01

### Added
- Deploy script and `/deploy` command for releasing new versions
- CHANGELOG file to track project history

### Changed
- Embedded CSS and JS assets are now cache-busted via content hash

## [1.0.1] - 2026-05-01

### Added
- Embedded vanilla web frontend (HTML/CSS/JS) replacing the upstream
  Bootstrap/jQuery/Grunt stack; dark theme matching the project logo
- Project logo and favicon shipped under `assets/` and `web/public/`
- `scripts/deploy.sh` and `.claude/commands/deploy.md` for one-command
  releases (auto patch-bump, tests, changelog, tag, GitHub release)

### Changed
- Web assets are now embedded via Go 1.16 `embed.FS` (drops the
  `dutchcoders/transfer.sh-web` and `elazarl/go-bindata-assetfs`
  dependencies)
- Compose stack splits into an `internal` network and an external
  `proxy` network so it slots into an existing reverse-proxy stack
- Default container image is `ghcr.io/xenofex7/transfer:latest`
- ClamAV connection prepends `tcp://` when the host has no scheme,
  and uploads are streamed via `INSTREAM` so clamd does not need
  filesystem access to the transfer container
- Auto-create the temp folder on startup so any `TEMP_PATH` value
  works without pre-creating directories
- CI moved to Node.js 24 toolchain (`actions/checkout@v6`,
  `actions/setup-go@v6`, `golangci/golangci-lint-action@v9` with
  golangci-lint v2 config)
- README rewritten for the slim fork (633 -> 313 lines); examples.md
  trimmed and hostnames made generic
- Tightened `docker-compose.yml`: pinned ClamAV image, dropped fixed
  container names, switched to `mem_limit`, fail-fast bind mount for
  the htpasswd file, `no-new-privileges` on both services

### Fixed
- `errcheck` lint warning on the deferred `f.Close` in `performScan`
- Various `staticcheck` quickfixes (`fmt.Fprintf` instead of
  `Write([]byte(fmt.Sprintf...))`, `strings.ReplaceAll` instead of
  `strings.Replace(..., -1)`, redundant embedded-field selectors)

### Removed
- Upstream Code of Conduct (irrelevant for this fork)

## [1.0.0] - 2026-04-30

Initial release of the slim, self-hosted fork.

### Added
- Local filesystem storage backend (only)
- ClamAV pre-scan integration
- htpasswd basic auth
- IP whitelist / blacklist filtering
- Auto-purge with a default of 360 days and a 24 h sweep interval
- Multi-arch container image published to GHCR via GitHub Actions
  (linux/amd64 and linux/arm64) with semver, `latest`, `edge` and
  short-sha tags
- Project roadmap, deployment compose stack and `.env.example`

### Removed
- S3, Google Drive and Storj storage backends
- VirusTotal integration
- Built-in TLS / Let's Encrypt support (delegated to a reverse proxy)
- pprof profiler endpoint
- Google Analytics and UserVoice frontend keys
- Vagrantfile, Bower configuration, manifest.json
- Multi-OS binary release workflow (we ship containers only)

[Unreleased]: https://github.com/xenofex7/transfer/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/xenofex7/transfer/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/xenofex7/transfer/releases/tag/v1.0.0
