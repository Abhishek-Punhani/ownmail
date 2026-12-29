# ownmail: next steps

Plan of 24 December 2026, updated on 29 December. The README says what is built.

Since 29 December one server runs at Google Cloud. It received real mail from Gmail, sent an answer through a sending service, and has a real certificate. The rest was built and tested on one computer only: phases 5 to 9 and 11, the gate in front of the mailbox page, and parts of 10 and 12 to 15. Open in them:

- **With real accounts:** SPF, DKIM and DMARC passing at Gmail and Outlook, and direct sending (5), an AI app (6), Datadog, SigNoz, Slack, Teams and PagerDuty (8), a phone (9), Cloudflare, `ownmail launch` at Hetzner, AWS and Azure, Vercel DNS, cert-manager and a cloud cluster (12), Okta and the others (13), Splunk, Elastic, S3 and Google Cloud Storage (14), a real Google Takeout file (15).
- **Not built:** HubSpot and Stripe (7), fast search index, summaries and questions (10), a direct cloud key service (12; a Kubernetes secret can open the vault instead), SCIM (13), Microsoft Sentinel (14), Microsoft 365 and live import (15).

| Phase | What | Done when |
|---|---|---|
| 5 | Sending: queue, DKIM signing, retries, relay, API keys, protobuf SDKs with a localhost test mode | A mail from the test domain arrives at Gmail and Outlook with SPF, DKIM and DMARC passing |
| 6 | MCP gateway with strict limits | A hostile email cannot make an AI app send or leak mail |
| 7 | Agent dashboard: replies, leads, results | The numbers match the mail |
| 8 | Monitoring (OpenTelemetry: Datadog, SigNoz, Grafana) and webhooks (Slack, Teams, PagerDuty) | Counts arrive in a real collector; no mail content does |
| 9 | Devices: one key for each mailbox, IMAP, app passwords, device list | A phone and a laptop read the same mailbox, and one can be signed out remotely |
| 10 | Web page and smart inbox: search with a locked index, overview, questions | Daily use without the command line |
| 11 | Admin: users, groups, aliases; roles; audit log; controlled access to a mailbox | Every admin action is logged |
| 12 | Kubernetes: container, Helm chart, health checks, cloud key service | A killed pod loses no confirmed mail |
| 13 | Company sign-in: Okta, Entra, Google, Keycloak (OpenID Connect), then SCIM | A user removed in Okta loses access on all devices |
| 14 | Security logs (Splunk, Elastic, Sentinel) and cloud backup (S3, Google Cloud Storage) | A full restore was tried and compared |
| 15 | Import from Google Workspace and Microsoft 365 | A real mailbox was moved and compared |
| 16 | An own inbox for each AI agent: it writes from an address at the main domain, and answers, bounces and automatic replies land in its inbox | 100 answers to agent mail: all in the right agent's inbox, none in a person's |
| 17 | Many domains and subdomains, and one app to manage them: connect a domain, its DNS entries, mailboxes, firewall and results | Two domains on one server; an admin of one cannot see the other |
| 18 | Kubernetes monitoring: a Prometheus `/metrics` page, a ServiceMonitor, a ready Grafana dashboard with alerts, OpenTelemetry traces and logs | Prometheus, Grafana, SigNoz and Datadog show the same counts in a test cluster; no mail content in any of them |

An outside security review comes before anybody else's real mail.

## Decisions that shape the code
- **One key for each mailbox.** Built in phase 9. The master key can still open all of them while the vault is open, so whoever runs the server can read all mail.
- **Restarts.** Kubernetes restarts programs by itself, but our vault needs a passphrase after each restart. Option: a cloud key service unlocks it. Then whoever controls that cloud account can unlock it, too. The passphrase stays the default.
- **One writer.** Mail is stored in local files, so the first Kubernetes version runs one copy with a permanent disk. Several copies need a shared store, which is a project of its own.
- **Sender address.** The cluster must pass on the real IP address of the sender. Otherwise the SPF check judges the cluster's own address.
- **Monitoring never gets mail content**, addresses or subjects: only counts, times and error types.

Next wall: a container of its own for receiving mail and for phones, so that a mistake there does not reach the vault.

## Future plan of 27 December (phases 10 and 16 to 18, nothing of it started)
- **Agent inboxes (16).** The server already counts answers for each agent; the inbox is new. If ownmail runs the main domain, the agent's address is simply its own mailbox. If the main domain's mail stays elsewhere, such as at Google, answers need a Reply-To address at a subdomain that ownmail runs. Some automatic replies ignore Reply-To, so those can still reach the main domain.
- **Reputation.** Mail that agents send from the main domain counts for or against that domain. Each agent needs a daily limit, a pause button and an automatic stop when complaints rise. Writing to strangers should use a subdomain. Agents still only draft; a person approves.
- **Many domains (17).** Today one server takes mail for one domain. Each domain needs its own signing key, DNS entries, mailboxes, admins and firewall rules.
- **Root sees everything (17).** The root admin manages all domains and can open any mailbox. Safeguards to keep: the password again, an audit entry, and a message to the mailbox's owner. One login that opens everything is also the best target for a thief.
- **Monitoring (18).** Counts already go out by OpenTelemetry, tested only against a stand-in. `/metrics`, the ServiceMonitor, dashboards, traces and logs are missing. Traces and logs must not carry addresses or subjects.
- **Order:** the first real launch is done. Next:
  1. Attack the live server from outside, and try a real phone and a real AI app.
  2. A container of its own for receiving mail, away from the vault.
  3. Agent inboxes (16).
  4. Kubernetes monitoring (18), many domains (17), then the smart inbox (10).
