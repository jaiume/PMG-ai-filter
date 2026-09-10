# Tests

Run local smoke checks from the project root:

```sh
bash tests/run-tests.sh
```

On a PMG host after installation, run:

```sh
sudo pmg-ai-filter validate
sudo spamassassin --lint
```

Then test sample messages:

```sh
spamassassin -t < tests/fixtures/ham.eml
spamassassin -t < tests/fixtures/spam.eml
spamassassin -t < tests/fixtures/oversized.eml
spamassassin -t < tests/fixtures/malformed.eml
```

Review SpamAssassin output for:

- `PMG_AI_SPAM_HIGH`
- `PMG_AI_SPAM_MED`
- `PMG_AI_SPAM_LOW`
- `PMG_AI_HAM` (score 0, visible when AI classifies below the low spam band)

The plugin should fail open with no AI score if OpenRouter is unavailable or the configuration is incomplete.
