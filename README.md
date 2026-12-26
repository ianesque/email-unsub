# email-unsub

A [Claude Code](https://claude.com/claude-code) skill that unsubscribes you from marketing email in bulk. It reads the mail that Mail.app has already downloaded on your Mac, so it covers every account you use there, with no mail passwords or API keys. If you don't use Mail.app, it can read one Gmail account directly (beta).

You approve the list before anything is contacted.

## What it does

1. **Scans** recent mail headers and groups them by sender.
2. **Sorts** senders into unsubscribe, keep and spam. Banks, health, government, utilities and anything with receipts are kept. People and charities need your OK by name. So does anyone you've written to, or who has sent you an order, receipt or login code: the scan finds those in your own mail and marks them "probably keep".
3. **Asks you** to approve the list.
4. **Unsubscribes**, trying the cheapest way first: the standard one-click request (RFC 8058), then an unsubscribe email, then the link in a headless browser. If a page needs unusual steps, a Claude subagent plans the clicks and the script performs them, up to 5 rounds.
5. **Remembers** every decision, and reports senders that keep mailing you anyway.
6. **Optionally** sends unsubscribed senders to Junk (Mail.app) or Spam (Gmail). Off by default.

Spam is never contacted, because unsubscribing from spam confirms that your address works.

## Requirements

- macOS, with your accounts set up in **Mail.app**, or a Gmail account
- [Claude Code](https://claude.com/claude-code)
- [uv](https://docs.astral.sh/uv/) (`brew install uv`), which fetches Python 3.12 and Playwright by itself
- Google Chrome, or a running [Lightpanda](https://github.com/lightpanda-io/browser) server, for links that need a page
- For Mail.app: **Full Disk Access** for the app you run Claude Code in (System Settings → Privacy & Security → Full Disk Access). Restart the app afterwards.

With Mail.app, macOS asks once for permission to control Mail. It is used to send unsubscribe emails and, if you turn them on, to manage the Junk rules.

## Install

In Claude Code:

```
/plugin install email-unsub --marketplace ianesque/email-unsub
```

On versions before 2.1.275, run `/plugin marketplace add ianesque/email-unsub`, then `/plugin install email-unsub@email-unsub`.

Then start a new session and say **"unsubscribe from emails"**. The first run checks access to your mail and asks about your preferences.

<details>
<summary>Install as a plain skill instead</summary>

```bash
git clone https://github.com/ianesque/email-unsub.git ~/.claude/skills/email-unsub
```

Use one method or the other, not both.
</details>

## Using Gmail without Mail.app (beta)

This mode is tested against a simulated Gmail server, not yet widely on real accounts. Please report problems.

1. Turn on 2-Step Verification for your Google account, then create an [app password](https://myaccount.google.com/apppasswords). Some work and school accounts don't allow these.
2. From the skill's folder, in your own terminal:

   ```bash
   ./unsub.py setup --gmail you@gmail.com
   ```

   ```bash
   ./unsub.py gmail-login
   ```

   The second command asks for the app password and stores it in your macOS Keychain. Never paste it into a chat.

If you also turn on `--junk-rules`, each run moves new inbox mail from senders you unsubscribed from to Spam. That also reports it to Gmail as spam. Gmail filters can't send mail to Spam, so for mail that arrives between runs the skill writes `~/.local/share/email-unsub/gmail_filters.xml`. Import it in Gmail under Settings → Filters and Blocked Addresses to label that mail "Unsubscribed" and skip the inbox.

To stop, run `./unsub.py setup --mail-app` and delete the app password in your Google account.

## Privacy and safety

- With Mail.app, your mail is read locally. In Gmail mode, message headers are fetched from Google straight to your Mac. Sender names, domains and a few subject lines are shown to Claude so it can sort them. Message bodies are not read during a scan, and unsubscribe links normally stay out of the conversation.
- Unsubscribing contacts the senders you approved, as clicking their link would.
- Web pages are treated as untrusted. The script only clicks, ticks boxes, or types your own address into an unsubscribe field. It stays on the sender's site or a known mailing provider, refuses downloads, and stops at logins, CAPTCHAs, and text aimed at an AI.
- The browser never uses your own profile or logins.
- Everything it stores is in `~/.local/share/email-unsub/`, readable only by you. Set `EMAIL_UNSUB_HOME` to move it. The log contains unsubscribe links, so don't share it.

## Preferences

Ask Claude to change any of these, or run `unsub.py` from the skill's folder yourself.

| Command | Effect |
|---|---|
| `unsub.py setup --own-domain example.com` | Never unsubscribe your own domain |
| `unsub.py setup --junk-rules on` | Also send unsubscribed senders to Junk, or Gmail's Spam |
| `unsub.py setup --protect example.com` | Never let the Junk rules block this domain |
| `unsub.py mark kept example.com` | Never unsubscribe this sender |
| `unsub.py block --dry-run` | List what the Junk rules would block, without changing Mail |

Junk rules skip senders that also send you orders, codes or statements, and anyone you have written to. A shop you order from later could still land in Junk, so mark it as kept first. To remove the rules, run `setup --junk-rules off` and delete the ones named `email-unsub: Junk N` in Mail → Settings → Rules.

## Limits

- An accepted request is not proof that a sender will stop. Rescan after about 10 days to see who ignored it.
- The sorting rules are written for English-language mail and lean towards US companies.
- Mail.app's local database is not a documented interface, so a macOS update could break the scan.

## Tests

The tests use fake pages and contact no real site.

```bash
uv run --with playwright --python 3.12 python -I test_browser.py
```

```bash
uv run --with playwright --python 3.12 python -I test_gmail.py
```

Set `UNSUB_CDP=chrome` to test Chrome when Lightpanda is running.

## License

[MIT](LICENSE)
