# Leakin

<img src="leakin.svg" alt="Leakin Security Scan Chrome Extension" width="128" height="128">

> Nothing kills a startup faster than leaking your keys, except probably your pitch deck.

## What is Leakin?

Leakin is a **Chrome extension** for the vibe coding era. It scans your web pages for leaked API keys, credentials, tokens, and other secrets you *probably* didn't mean to expose.

Perfect for AI-powered devs building entire apps without reading their own code, or for the old guard who just want to watch the world burn a little slower.

If you ever copied code from ChatGPT and shipped it without reading, Leakin was made for you.

**Leakin doesn't fix your mistakes.** A match is something to investigate, not proof that a credential works. What happens next is between you, your cloud provider, and whatever forked version of VSCode your favorite LLM likes.

## Installation

1. Clone this repository or download it as a ZIP file.
2. Open `chrome://extensions` in Chrome.
3. Enable **Developer mode**.
4. Select **Load unpacked** and choose the repository directory.

Leakin **snitches on leaks, not on you.** The scan runs in your browser and doesn't send findings to a Leakin service. When enabled, it can read linked scripts on matching pages to look for accidentally exposed values.

## Usage

1. Open the page you want to inspect.
2. Select the Leakin extension and run a scan.
3. Review each finding in context before taking action.
4. If the credential belongs to you, restrict or revoke it and move privileged operations behind a server-side boundary.
5. If it belongs to someone else, follow the owner's responsible-disclosure process.

<img width="430" alt="Leakin scan result" src="https://github.com/user-attachments/assets/3f62dcca-aae6-48ba-a0f4-42deb71fe744" />

<img width="430" alt="Leakin finding explanation" src="https://github.com/user-attachments/assets/db21e571-940d-46b8-94be-ccf98071a81a" />

## Why Would Anyone Need Leakin?

You're in the arena. Vibe coding things. Not reading or attempting to understand your own code.

LLMs don't give af about security (or billing quotas) and the free market loves an unsecured endpoint.

### Finds the usual suspects

- Google, AWS, Stripe, GitHub, Slack, SendGrid, and other recognizable key formats
- Bearer tokens and JWTs
- MongoDB, PostgreSQL, and MySQL connection strings
- Private keys, client secrets, and hardcoded passwords
- Potentially sensitive values exposed through page scripts or browser objects

## False Positives (And Honeytokens)

- **False-positive filtering:** Not everything called “password” is your actual password. Leakin filters common examples, placeholders, and framework errors.
- **Deduplication:** One finding for the same value in multiple places. You don't need to panic four times.
- **JWT inspection:** Decodes the readable parts of a token. Reading the label doesn't tell you whether the token works.
- **Contextual risk labels:** Explains what might happen if the match is real.
- **Export and copy findings:** For when you need to explain to your cofounder why it's over before it ever began. Treat exports like secrets, too.

**Honeytokens (what are those?)** They're decoys made to alert someone when touched. If you run into one, congrats: someone's watching. Maybe it's you.

## Limitations

- Pattern matching can produce false positives and false negatives.
- Leakin does not establish whether a detected credential is active.
- A client-visible key is not always a secret; some publishable keys are designed for browser use but may still require domain or API restrictions.
- JWT decoding does not verify a signature.
- Browser access controls, cross-origin restrictions, and dynamically generated content can limit coverage.

## Best Practices (If You Care About That Sort of Thing)

Use Leakin only on systems you own or are authorized to assess. Do not attempt to use detected credentials. Report third-party exposures through an appropriate security contact or disclosure program.

For applications you control:

- Keep privileged credentials out of client-side code.
- Restrict public keys by domain, IP address, API, or service where supported.
- Rotate exposed credentials and inspect their usage history.
- Use a secrets manager for server-side credentials.
- Add secret scanning to development and deployment workflows.

Be respectful when reporting. Their startup is already on fire.

## License

See [LICENSE](LICENSE). The repository's license includes a non-commercial-use limitation.
