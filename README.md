# PMG AI Filter

PMG AI Filter adds an OpenRouter-backed AI classification step to Proxmox Mail Gateway through a custom SpamAssassin plugin.

The project is PMG-only:

- No LXC container.
- No Python service.
- A Perl SpamAssassin plugin calls OpenRouter directly from the PMG host.
- The result becomes normal SpamAssassin symbols and scores.

## Quick Install

On the PMG host:

```sh
cd /opt
unzip pmg-ai-filter.zip
cd /opt/pmg-ai-filter
sudo bash ./scripts/setup-pmg.sh install
```

The installer:

- Installs required Debian Perl packages.
- Asks for your OpenRouter API key.
- Queries OpenRouter for available models.
- Lets you choose provider, then model.
- Installs the SpamAssassin plugin and config.
- Adds a minimal include to `/etc/mail/spamassassin/custom.cf`.
- Runs `spamassassin --lint`.
- Restarts `pmg-smtp-filter` only after validation passes.

The `/opt/pmg-ai-filter` folder is intentionally kept as the visible management location.

During interactive setup, each answer is saved as a configuration checkpoint. If the installer is interrupted or crashes, rerun `install`; it will reuse saved values as defaults, and pressing Enter keeps the existing value.

## Management

After installation, use either path:

```sh
sudo bash /opt/pmg-ai-filter/scripts/setup-pmg.sh show-config
sudo /usr/local/sbin/pmg-ai-filter show-config
```

Useful actions:

```sh
sudo pmg-ai-filter reconfigure
sudo pmg-ai-filter list-models
sudo pmg-ai-filter test-openrouter
sudo pmg-ai-filter validate
sudo pmg-ai-filter uninstall
```

## Installed Files

Runtime files:

- `/etc/mail/spamassassin/PMGAIFilter.pm`
- `/etc/mail/spamassassin/pmg-ai-filter.cf`
- `/etc/mail/spamassassin/custom.cf`

Configuration:

- `/etc/pmg-ai-filter/config.json`
- `/etc/pmg-ai-filter/version`
- `/etc/pmg-ai-filter/backups/`

Management, logs, and stats:

- `/opt/pmg-ai-filter/`
- `/opt/pmg-ai-filter/logs/`
- `/opt/pmg-ai-filter/stats/`

Installer traces are also written under `/opt/pmg-ai-filter/logs/` with names like:

```text
setup-install-YYYYMMDD-HHMMSS-PID.log
setup-reconfigure-YYYYMMDD-HHMMSS-PID.log
```

If installation fails, share the latest `setup-*.log` file for debugging. The trace records commands, package output, PMG validation output, file permissions, and exit status, but it intentionally does not print the OpenRouter API key or raw email content.

## Privacy Defaults

The plugin does not send the full raw email by default. It sends a bounded evidence extract:

- Selected routing/authentication headers.
- Subject and sender/recipient metadata.
- URL domains found in the message.
- Attachment filename/type hints when available.
- A configurable plain-text body excerpt.

Logs and stats use message hashes and classification metadata. They must not contain raw message bodies or the OpenRouter API key.
By default, log and stats files rotate to `.1` after 10 MB.

## SpamAssassin Symbols

The default rules are conservative:

- `PMG_AI_SPAM_HIGH`: `4.0`
- `PMG_AI_SPAM_MED`: `2.0`
- `PMG_AI_HAM_CONFIDENT`: `0.0`, disabled by default

Tune scores only after reviewing real PMG traffic.
