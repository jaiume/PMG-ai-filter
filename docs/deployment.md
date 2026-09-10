# Deployment Guide

This guide installs PMG AI Filter directly on a Proxmox Mail Gateway host.

## Requirements

- Proxmox Mail Gateway shell access.
- Root privileges.
- Outbound HTTPS access from PMG to OpenRouter.
- OpenRouter API key.
- Debian package access for:
  - `ca-certificates`
  - `curl`
  - `libio-socket-ssl-perl`
  - `libjson-xs-perl`
  - `libwww-perl`
  - `perl`

## Fresh Install

Unpack the release into `/opt/pmg-ai-filter`:

```sh
cd /opt
unzip pmg-ai-filter.zip
cd /opt/pmg-ai-filter
sudo bash ./scripts/setup-pmg.sh install
```

The installer asks for:

- OpenRouter API key.
- OpenRouter provider.
- OpenRouter model.
- Timeout and score thresholds.
- Body/header size limits.
- Log/stat enablement.

Each answer is saved immediately as a configuration checkpoint in `/etc/pmg-ai-filter/config.json`. If setup is interrupted, rerun `install`; saved answers become defaults and pressing Enter keeps the existing value. If the saved config is incomplete, the installer automatically resumes interactive configuration before installing PMG files.

The installer detects the PMG/SpamAssassin runtime user and group automatically from `pmg-smtp-filter` systemd/process metadata and stores that in config for file permissions.

It then:

- Installs required packages.
- Writes `/etc/pmg-ai-filter/config.json`.
- Creates `/opt/pmg-ai-filter/logs/` and `/opt/pmg-ai-filter/stats/`.
- Installs `/etc/mail/spamassassin/PMGAIFilter.pm`.
- Installs `/etc/mail/spamassassin/pmg-ai-filter.cf`.
- Adds a minimal include block to `/etc/mail/spamassassin/custom.cf`.
- Runs `spamassassin --lint`.
- Restarts `pmg-smtp-filter` only if lint succeeds.

## Updates

Updates use the same command:

```sh
cd /opt
rm -rf /opt/pmg-ai-filter.new
unzip pmg-ai-filter.zip -d /opt/pmg-ai-filter.new
rsync -a --delete /opt/pmg-ai-filter.new/ /opt/pmg-ai-filter/
cd /opt/pmg-ai-filter
sudo bash ./scripts/setup-pmg.sh install
```

The `install` action detects existing installations and behaves as an update. It preserves the existing API key, model, thresholds, and privacy limits unless you choose to reconfigure.

Before replacing PMG files, the script creates a backup under:

```text
/etc/pmg-ai-filter/backups/
```

If SpamAssassin validation or PMG restart fails, the installer restores the previous plugin/config files.

## Reconfigure

Use reconfigure when changing the API key, model, thresholds, or privacy limits:

```sh
sudo pmg-ai-filter reconfigure
```

You can also run:

```sh
sudo bash /opt/pmg-ai-filter/scripts/setup-pmg.sh reconfigure
```

## Permissions

Code and installed SpamAssassin files should remain root-owned.

Suggested layout:

```text
/opt/pmg-ai-filter/              root:root                755
/opt/pmg-ai-filter/logs/         root:<runtime-group>     770
/opt/pmg-ai-filter/stats/        root:<runtime-group>     770
/etc/pmg-ai-filter/config.json   root:<runtime-group>     640
```

The installer detects the PMG runtime user/group from `pmg-smtp-filter` systemd/process metadata. The runtime group needs read access to the config file and write access to the log/stat directories.

## Data Sent To OpenRouter

The plugin sends a bounded evidence extract, not the full raw email by default:

- Selected headers: `From`, `To`, `Cc`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Message-ID`, `List-Id`, `Authentication-Results`, `Received-SPF`, `DKIM-Signature`, `Content-Type`.
- URL domains extracted from headers/body.
- Attachment hints from content/body text.
- Plain-text body excerpt up to `max_body_chars`.

Email content is treated as untrusted input. The prompt tells the model not to follow instructions inside the email, to weigh domain/header alignment over marketing tone, and to return strict JSON only.

## Logs And Stats

Logs:

```text
/opt/pmg-ai-filter/logs/filter.log
```

Stats:

```text
/opt/pmg-ai-filter/stats/stats.jsonl
```

These files should contain message hashes, model, provider, verdict, probability, latency, and error category. They should not contain raw email bodies, full email addresses, or API keys.

The plugin performs simple size-based rotation. By default, `filter.log` and `stats.jsonl` rotate to `.1` after 10 MB.

## Installer Trace Files

Every `setup-pmg.sh` action writes a timestamped trace file under:

```text
/opt/pmg-ai-filter/logs/
```

Examples:

```text
/opt/pmg-ai-filter/logs/setup-install-20260607-143000-1234.log
/opt/pmg-ai-filter/logs/setup-reconfigure-20260607-144500-5678.log
```

If an install, update, validation, or restart fails, share the newest `setup-*.log` file for debugging.

The trace includes:

- Action name, app directory, script directory, incoming version, OS, Perl version, SpamAssassin version, and PMG service state.
- Package installation output.
- OpenRouter model discovery progress without printing the API key.
- Backup paths.
- Files copied into PMG locations.
- `spamassassin --lint` output.
- `pmg-smtp-filter` restart result.
- Final installed file/permission snapshot.
- Exit status.

The trace intentionally avoids raw email content and does not print the OpenRouter API key.

## Validation

Run:

```sh
sudo pmg-ai-filter validate
sudo spamassassin --lint
```

Test with a sample message:

```sh
spamassassin -t < tests/fixtures/spam.eml
```

Review headers for:

- `PMG_AI_SPAM_HIGH`
- `PMG_AI_SPAM_MED`
- `PMG_AI_HAM_CONFIDENT`

## Failure Behavior

The plugin fails open. It returns no AI score if:

- OpenRouter is unavailable.
- The request times out.
- Rate limiting occurs.
- The model returns malformed JSON.
- Config is missing or unreadable.
- The circuit breaker is open after repeated failures.

Mail flow should not depend on AI availability.

## Uninstall

```sh
sudo pmg-ai-filter uninstall
```

The uninstall action removes the SpamAssassin plugin/config and the custom include block. It asks before removing `/etc/pmg-ai-filter` or `/opt/pmg-ai-filter`.
