# ownmail

A mail server written from scratch in Go, one stage at a time.

**Do not use it for real mail yet.** It receives, checks and stores mail locked, sends mail for you and your programs, lets AI apps read it within strict limits, shows what they achieved, and reports to monitoring systems. Nobody outside has reviewed the security.

| On the real internet since 29 December 2026 | Not tried for real yet |
|---|---|
| `ownmail launch` at Google Cloud, with DNS entries added by hand | Hetzner, AWS, Azure; DNS entries through Cloudflare and Vercel |
| A certificate from Let's Encrypt | Mail apps on phones |
| Mail from Gmail arrived | AI apps with real mail |
| A reply sent through a sending service (Mailjet) | Sending directly on port 25 |
| The mailbox page behind its gate | Okta, Slack, Datadog, S3 and the other connectors |

Homepage: https://abhishek-punhani.github.io/ownmail/ · How it is built, chapter by chapter: [notebook](notebook/notebook.pdf)

## Try it

    go build -o bin/ownmail ./cmd/ownmail
    ./bin/ownmail vault create        # once: choose a passphrase
    ./bin/ownmail serve               # add -trace to see every conversation; Ctrl+C stops it
    ./bin/ownmail open                # in a second terminal: open the vault
    ./bin/ownmail inbox               # list mail
    ./bin/ownmail inbox 1             # read one
    ./bin/ownmail inbox -suspicious   # mail that seems to be forged
    ./bin/ownmail inbox -spam         # unwanted mail
    ./bin/ownmail learn good 1 -spam  # never put this sender into spam (others: as before)
    ./bin/ownmail allow               # show the exceptions
    ./bin/ownmail allow remove a@b.c  # end one (add works the same way)
    ./bin/ownmail learn spam 2        # message 2 of the inbox is spam; teaches the filter
    ./bin/ownmail check mail.eml      # check a saved email

If large companies get "try again later", your router cannot pass on large DNS answers. Add `-dns 1.1.1.1:53` (that server then sees which domains write to you).

## Install

    curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/ownmail/main/install.sh | sh

From this folder, `OWNMAIL_SOURCE=main OWNMAIL_DIR=$PWD sh install.sh` does the same. It installs for your user only; `sh install.sh uninstall` removes the program and keeps mail and keys.

## Stage 1: the front door

| Idea | Rule in the code | Where |
|---|---|---|
| A conversation has an order | Anything out of order gets a "no", never a guess | `internal/smtp/session.go` |
| Two servers must agree where a mail ends | Only CR LF counts; anything else ends the call | `internal/smtp/wire.go` |
| Nobody may use up the server | Limits on size, silence, total time, errors, callers | `internal/smtp/server.go` |
| We are not a courier for strangers | Only mail for our own domain is taken | `mailbox` in `server.go` |
| "250" is a promise | It is said only after the mail is on disk | `internal/spool/spool.go` |

## Stage 2: is the sender real?

| Idea | Rule in the code | Where |
|---|---|---|
| Owners list their computers | SPF, with limits on the work | `internal/auth/spf.go` |
| Owners seal their mail | DKIM; a partial seal does not count | `internal/auth/dkim.go` |
| The proof must match the visible name | DMARC, by the 2026 rules (RFC 9989) | `internal/auth/dmarc.go` |
| One email, one reading | Two From lines are refused | `internal/auth/message.go` |
| "No answer" is not "no" | Try again later (451) | `internal/auth/judge.go` |

## Stage 3: is the content honest?

| Idea | Rule in the code | Where |
|---|---|---|
| A link has two faces | Compare what it says with where it goes | `internal/content/links.go` |
| Look-alike letters | Compare the look, not the letters | `internal/content/letters.go` |
| Words have weights | Own logistic regression, readable word list | `internal/learn` |
| Harmless text must not hide a scam | The worst piece of the text counts | `internal/learn/model.go` |
| The model can be wrong | It needs a second sign to move mail | `internal/sift/sift.go` |

Train again with `go run ./cmd/train -o internal/learn/model.txt` (needs the collections in `training/data`, see the notebook). It also prints all exams. The collections must not be published. The model was trained in part on the Nazario corpus and E-PhishLLM (both CC BY 4.0).

## Stage 4: the locked vault

    ./bin/ownmail vault create        # once: choose a passphrase, write down the recovery key
    ./bin/ownmail serve               # mail arrives, the vault is closed
    ./bin/ownmail open                # after every start: type the passphrase
    ./bin/ownmail close               # forget the key
    ./bin/ownmail export FOLDER       # readable copies of everything

| Idea | Rule in the code | Where |
|---|---|---|
| Anyone may lock, only you unlock | HPKE with ML-KEM-768 and X25519 | `internal/vault/vault.go` |
| A stolen disk tells nothing | Mail, drafts and your lists are locked | `internal/spool/spool.go` |
| A guess must be expensive | Argon2id, 64 MB for each try | `internal/vault/vault.go` |
| The key stays in the server | Commands go through a local socket | `cmd/ownmail/control.go` |
| Closed must not mean lost | Mail is judged again after opening | `internal/sift/sift.go` |

A disk thief can still see the number, size, time and folder of messages. Whoever controls the server while the vault is open can read the mail. `serve -plain` stores mail readable and is only for tests.

## Stage 5: sending

    ./bin/ownmail serve -send                     # really sends mail, directly
    ./bin/ownmail serve -relay smtp.x.com:587     # really sends mail, through a service
    ./bin/ownmail send ann@example.com Hello "How are you?"
    ./bin/ownmail sent                            # what became of it
    ./bin/ownmail dns -check                      # the DNS records your domain needs
    ./bin/ownmail key create shop                 # a key for a program (-test: never sends)

Without `-send` or `-relay`, no mail leaves this computer.

**For your programs.** The contract is `proto/ownmail/v1/mail.proto` (gRPC, or Connect with JSON). The libraries in `sdk/node` and `sdk/python` need no other packages. They are not published yet.

    import { Ownmail } from "ownmail";
    await new Ownmail().send({ from: "shop@example.com", to: "ann@example.com", subject: "Hi", text: "Hello" });

**Testing without sending.** `./bin/ownmail dev` catches all mail on this computer, needs no key or vault, and shows it at http://127.0.0.1:2580. The libraries use it when nothing else is set. In automated tests:

    import { Ownmail, Sandbox } from "ownmail";
    const mail = await new Sandbox().waitFor({ to: "ann@example.com" });

Mail to `fail@simulate.test` fails, and mail to `wait@simulate.test` keeps waiting. After a change to the contract, run `buf lint && buf generate`.

## Stage 6: AI apps (MCP)

    ./bin/ownmail app create helper -draft   # makes a key file and prints the settings for the AI app
    ./bin/ownmail drafts                     # replies that wait for you
    ./bin/ownmail drafts approve CODE
    ./bin/ownmail app log                    # everything the apps did

An app reads one inbox only. It never sees spam, or mail that seems to hold login codes or reset links. It cannot send, choose a recipient or see full web addresses. The rule for codes also hides some ordinary mail, and can miss a code in a language it does not know. What an app reads goes to the company behind its AI.

## Stage 7: results of the apps

`./bin/ownmail dashboard` gives a link that works once. The page shows drafts, deliveries, answers and leads, and lets you pause an app. You type in the worth of sales and the cost, so the profit is an estimate. Who asks for no more mail is blocked automatically.

## Stage 8: monitoring and webhooks

Numbers go out by OpenTelemetry (OTLP, `http/protobuf`), with its usual variables. No mail content, addresses or subjects are sent.

    # SigNoz Cloud
    OTEL_EXPORTER_OTLP_ENDPOINT=https://ingest.REGION.signoz.cloud:443
    OTEL_EXPORTER_OTLP_HEADERS=signoz-ingestion-key=KEY
    # Datadog
    OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=https://otlp.datadoghq.com/v1/metrics
    OTEL_EXPORTER_OTLP_HEADERS=dd-api-key=KEY

Use the address of your own Datadog site. `serve -log json` writes a log that these systems read easily.

    ./bin/ownmail hook add crm https://example.com/hook
    ./bin/ownmail hook add -slack -events reply.lead,draft.waiting chat https://hooks.slack.com/...
    ./bin/ownmail hook test crm

Calls are signed by the Standard Webhooks rules. Events: `mail.sent`, `mail.failed`, `draft.waiting`, `reply.lead`, `reply.other`.

## Stage 9: phones and laptops

Start the server, open the vault, then add a device:

```bash
./bin/ownmail device add phone
```

It prints a password, shown once, and the settings for the mail app. `ownmail device` lists the devices, and `ownmail device remove phone` signs one out at once.

| Idea | Rule in the code | Where |
|---|---|---|
| One key must not open all mailboxes | A key for each mailbox; a device gets only that one | `internal/vault/box.go` |
| No password is stored | It unlocks a copy of the key; signing out deletes the copy | `internal/device/device.go` |
| Mail apps speak IMAP | Own server, only with encryption | `internal/imap` |
| A stolen phone is not a spam machine | Own address only, 500 recipients a day | `cmd/ownmail/devices.go` |

## Stage 10: the mailbox in a browser

Make a password with `./bin/ownmail device add browser`, then open http://127.0.0.1:2582 and sign in as `me@example.test`. With `-cert` and `-key`, or on an outside address, it speaks https. Mails that belong together stand as one conversation, with your answers. A designed mail is written anew without code and shown in a sealed frame; pictures from outside load only when you ask. Mail that raised doubts comes as text first, without links to click.

Keys: `c` write, `/` search, `j` and `k` next and previous, `r` reply, `e` archive.

Everybody can add a photo in Settings. The server draws it anew, which also drops the place that a camera writes into the file, and stores it locked. People on the same server see it. A mail shows the photo only if the sender is proven, so a forger does not get it.

The homepage is in `docs/`: plain files that load nothing from others.

## Stage 11: people, groups and the firewall

In the mailbox, owners and admins see **People**, **Groups**, **Firewall** and **Activity**. Changes ask for the device password again. The same on the command line:

    ./bin/ownmail user add ann                       # then: ./bin/ownmail device add phone -user ann
    ./bin/ownmail user also ann sales,first.last     # more names for one mailbox
    ./bin/ownmail user off ann                       # out at once; the mail stays
    ./bin/ownmail group set team me,ann -from members
    ./bin/ownmail firewall block evil.example        # an address, a domain or a network
    ./bin/ownmail firewall allow bank.example
    ./bin/ownmail firewall mode listed               # only allowed senders, and our own people
    ./bin/ownmail audit

| Idea | Rule in the code | Where |
|---|---|---|
| One living list | Every door asks it for each mail and sign-in | `internal/office/office.go` |
| A forged name must not open the door | Allowing needs a proven sender; blocking does not; blocking wins | `internal/office/wall.go` |
| The spam filter stays as it is | The firewall can only turn a yes into a no | `cmd/ownmail/office.go` |
| A stolen cookie is not an administrator | The password again, for ten minutes | `internal/webmail/admin.go` |
| Admins leave traces | Recorded before the change; the person gets a mail about a new password | `internal/office/people.go` |

`-users` and the settings of the setup or the Helm chart only name the first mailboxes. After that, the list counts. Behind a forwarder on the same computer the server cannot see real networks, so rules for networks do not work there.

## The gate: a login in its own container

The mailbox page can stand behind a gate: a program of its own, with its own user or container, that holds no mail, no vault and no passwords. Strangers reach only the gate. `ownmail launch` and the Helm chart set it up. By hand:

    ./bin/ownmail gate pair core gate                # a key for each side
    ./bin/ownmail serve -host localhost -web-gate core
    ./bin/ownmail gate -link gate                    # then: https://localhost:2583
    ./bin/ownmail pass add ann                       # and: pass remove ann

| Idea | Rule in the code | Where |
|---|---|---|
| Strangers never reach the mailbox page | No pass, no forwarding; every path gets the same answer | `internal/gatehouse/gate.go` |
| Nobody goes around the gate | Both sides show a certificate, and only that very one counts | `internal/gatehouse/link.go` |
| The mailbox does not trust the gate | It looks up the pass at every request and asks for its own password | `internal/gatehouse/inside.go` |
| A burglar in the gate finds nothing | No disk; one key; network rules lead to the mailbox page only | `chart/ownmail/templates/gate.yaml` |

While somebody controls the gate, they can see what passes through it. Phones and other mail servers do not use the gate. Receiving, phones and vault are still one program.

## Connectors

    ./bin/ownmail hook add -for teams chat https://...            # also: slack
    ./bin/ownmail hook add -for pagerduty oncall                  # asks for the key; only mail.failed, unless you give -events
    ./bin/ownmail hook add -for splunk logs https://HOST:8088/services/collector/event
    ./bin/ownmail hook add -for elastic logs https://HOST/logs-ownmail-default/_doc
    ./bin/ownmail sso set https://ISSUER CLIENT-ID                # Okta, Entra, Google, Keycloak
    ./bin/ownmail sso link me NUMBER                              # who signs in without a link is shown their number
    ./bin/ownmail backup set https://s3.REGION.amazonaws.com BUCKET KEY-ID -region REGION
    ./bin/ownmail backup set https://storage.googleapis.com BUCKET HMAC-KEY-ID     # region "auto"
    ./bin/ownmail backup now
    ./bin/ownmail restore -dir new https://... BUCKET KEY-ID
    ./bin/ownmail import -user me "All mail.mbox"                 # Google Takeout, or .eml files

More events: `vault.opened`, `vault.closed`, `device.added`, `device.removed`, `device.refused`, `sso.refused`, `app.added`, `app.removed`. An add-on for a private address needs `-local`. Events that happen while the vault is closed are only in the log, not sent.

Company sign-in needs an open vault and lasts 8 hours. A backup runs every 6 hours while the vault is open; it never deletes anything in the bucket. All of this was tested against stand-ins, not with real accounts.

## One command for a real server

You need [Terraform](https://developer.hashicorp.com/terraform/install), a domain and an account at Hetzner, AWS, Google Cloud or Azure. Run this in the folder with the source:

```bash
./bin/ownmail launch box.example.com
```

It asks for the logins, shows what it will make, and waits for your "yes". Then it rents the server, sets the DNS entries, installs ownmail, gets a certificate and gives you a password for the mailbox. Use a subdomain if the domain has mail already. Only your own address may reach the server's door for repairs (port 22). If your provider changes it from one connection to the next, the launch stops there; run it again with a small network that holds all of yours, such as `-ssh-from 203.0.113.0/28`. It is remembered. It costs money at your cloud until you run it with `-remove`, which deletes the server and all mail on it.

To switch sending on later, while the server runs (the password is asked for, tried, and stored locked in the vault):

    ./bin/ownmail remote box.example.com sending set smtp.example.net:587 LOGIN
    ./bin/ownmail remote box.example.com sending          # what is set; also: direct, off

Running `launch` again also updates the program on the server. The vault is closed after that; open it with `./bin/ownmail remote box.example.com open`.

Afterwards, from your computer:

```bash
./bin/ownmail remote box.example.com status
```

- **DNS:** it looks up who manages your domain. At Cloudflare or Vercel it sets the entries with a token. Anywhere else choose `manual`: it shows a list to copy, also in `~/.ownmail/DOMAIN/dns.txt`, and checks your entries. Type `later` to finish without them and run the command again when they are there.
- **Logins on this computer** are offered: `HCLOUD_TOKEN`, `CLOUDFLARE_API_TOKEN`, `VERCEL_TOKEN`, and the logins of `aws`, `gcloud` and `az`.
- **Vercel cannot run the mail server**, because it only passes on web requests. It can hold the DNS entries and the landing page: run `vercel` in the folder `site`. Its free plan is for non-commercial use only.
- Run `launch` again to update the server or to finish a launch that broke. It asks for new tokens each time and stores none.
- **Copy `~/.ownmail` to a safe place.** It holds Terraform's memory and the key to the server.
- All four clouds block direct sending at first (some Azure contracts do not). Give a sending service in the questions, or start with receiving only.
- By hand: the Terraform files are in `deploy/`; `variables.tf` in each folder explains the values. `terraform test` there checks them without an account.

One real launch worked: Google Cloud with DNS entries added by hand. Hetzner, AWS, Azure, Cloudflare and Vercel were only tested with stand-ins.

## Setup and Kubernetes

```bash
./bin/ownmail setup
```

It asks for the domain, the mailboxes and how to send, makes the vault, and can set the DNS entries at Cloudflare. It shows the plan first, and it stops if another service already takes the mail of this domain.

In a cluster (build the image from the `Dockerfile` and push it to your registry first):

```bash
helm install ownmail ./chart/ownmail --set image.repository=REGISTRY/ownmail
```

```bash
kubectl exec -it ownmail-0 -- ownmail setup
```

After each restart of the pod, run `ownmail open` the same way. Until then mail arrives and phones can read it, but sending waits.

| Setting of the chart | What it does |
|---|---|
| `certManager.issuer`, `certManager.host` | cert-manager makes and renews the certificate |
| `unlock.secret` | The vault opens by itself with a passphrase from this secret. **Whoever can read the secret can open the mail** |
| `web.enabled` | The mailbox for browsers, on port 443 (on) |
| `networkPolicy.enabled` | Only the mail and web ports in; only DNS, mail and https out (on). Name others in `networkPolicy.extraEgressPorts`, such as 8088 for Splunk or 4318 for a collector |

One copy runs at a time, because two writers would damage the files.

## Outside libraries

`golang.org/x/crypto` (Argon2id), `google.golang.org/protobuf`, `connectrpc.com/connect` (the API) and `go.opentelemetry.io/proto/otlp` (message definitions for monitoring).

## Not there yet

- "Verified" does not mean honest: `tes1a.com` can pass. Stage 3 catches some of these.
- No DMARC reports are sent, and DNS answers are trusted.
- No real phone or mail app has connected yet, and folders are fixed.
- If the server is killed while a mail moves to another folder, the mail can be in both. It is never lost.
- No limit on how much of the disk mail can fill.
- The setup has not met the real Cloudflare; the chart ran only on a small local cluster.
- Not tried with a real relay, Datadog, SigNoz, Slack or AI app.
- The parts that receive mail and serve phones are not separated from the vault yet.
- One domain only; no quoted or non-English addresses.

## Tests

    go test -race ./...
    OWNMAIL_MEASURE=1 go test ./internal/gate -run Ordinary -v   # needs the collections
    ./bin/ownmail dev &  (cd sdk/node && node --test); (cd sdk/python && python3 -m unittest)
    go test ./internal/smtp -run xxx -fuzz FuzzHostile -fuzztime 30s

## Notebook

`notebook/notebook.pdf` explains each phase: concepts, code, edge cases and tests. Build it with `tectonic notebook.tex` inside `notebook/`.

## Demo and plan

`python3 demo/run.py out.json` runs the whole journey and checks every step. `demo/ownmail-demo.mp4` shows one such run. `ROADMAP.md` holds the next steps.

## Licence

MIT, see `LICENSE`. Parts by others:

- `vendor/` holds Go libraries under their own licences, which lie next to them.
- `internal/auth/testdata/rfc7208-tests.yml` is the openspf.org test suite for SPF, from the pyspf project. The `.eml` files next to it are examples from RFC 6376 and RFC 8463.
- `internal/learn/model.txt` holds only words and weights. It was trained on the SpamAssassin public corpus, the Nazario phishing corpus and E-PhishLLM (the last two CC BY 4.0). The mails themselves are not in this repository.

Report weaknesses as `SECURITY.md` says.
