# Security

ownmail is young. Nobody outside the project has reviewed it, so do not use it for real mail yet.

## Report a weakness

Please do not open a public issue. Use **Security > Report a vulnerability** on GitHub. Say what an attacker can do and how to repeat it. Only the latest release gets fixes.

## What it protects

- Stored mail is locked on the disk. A thief with the disk sees mailbox names, sizes, times and folders, but no text.
- Each device has its own password, which opens one mailbox only.
- An AI app can read and draft. It has no way to send; a person approves outside the app.
- The design of a mail is written anew without code and shown in a sealed frame.

## What it does not protect

- Whoever breaks into the mail server while the vault is open can read all mail.
- Whoever runs the server can read all mailboxes.
- A sending service can read the mail that goes through it.
- If the passphrase and the recovery key are both lost, the mail is gone.
