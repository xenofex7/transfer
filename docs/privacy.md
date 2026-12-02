---
layout: page
title: Privacy
description: What the self-hosted transfer software stores and sends, and what this website collects. Uploads stay on the operator's server, the only outbound request is an optional version heartbeat.
---

# Privacy

Last updated: 02.12.2026
{: .updated}

transfer is software that operators run on their own servers. This page explains what the software stores and sends, and what this website collects. It does not cover a specific transfer instance: whoever runs an instance is responsible for it and can link their own privacy policy in the footer via the admin settings.

## Uploads and secrets

Uploaded files are stored only in the data directory of the server that runs transfer. They are not copied to any external storage. Each upload is deleted from disk when it expires or when someone deletes it with the delete link or in the admin UI. Once a download limit is reached, the file can no longer be downloaded.

One-time secrets are encrypted in the sender's browser with AES-256-GCM. The key is part of the URL fragment, which browsers never send to the server, so the server only stores ciphertext. A secret is deleted after it is revealed once or when it expires.

## Accounts

User accounts live in an htpasswd file on the operator's server, with bcrypt password hashes. TOTP secrets, hashed recovery codes and API token records are stored next to it. Nothing of this leaves the server.

## Anonymous instance heartbeat

By default each instance sends one request per day to a privately hosted [Umami](https://umami.is) instance run by the transfer maintainer. It contains only the running version number: no files, no file names, no user names, no instance ID. The request necessarily reveals the server's IP address at the network level; IP logging is disabled on the receiving side.

Operators can turn it off in `/admin/settings`, or with `UMAMI_HEARTBEAT=off`, and inspect the exact payload at `/admin/settings/heartbeat/payload`.

## Optional integrations

These are off unless the operator configures them:

- **Visitor analytics**: with `UMAMI_SCRIPT_URL` and `UMAMI_WEBSITE_ID` set, public pages load the operator's Umami script. Admin pages never do.
- **Webhooks**: with `UPLOAD_WEBHOOK_URL` set, the server posts upload, download and delete events to the operator's endpoint.

## This website

This site is hosted on GitHub Pages. It sets no cookies and loads no analytics or third-party scripts. GitHub processes the usual connection data, such as your IP address, as described in the [GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).

## Changes

Changes to this page are published here and in the [project history](https://github.com/xenofex7/transfer/commits/main/docs/privacy.md).

## Contact

Questions about privacy go to [GitHub Issues](https://github.com/xenofex7/transfer/issues). Security issues go to a [private security advisory](https://github.com/xenofex7/transfer/security/advisories/new).
