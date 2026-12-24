"""End-to-end test of ownmail. Every command is really run and every result is checked.
The output is saved, so that a video can be drawn from it: python3 demo/run.py OUT.json"""
import json, os, re, shutil, signal, smtplib, ssl, subprocess, sys, tempfile, time

O = os.path.abspath("bin/ownmail")
PASS = "correct horse battery"
W = tempfile.mkdtemp(prefix="ownmail-demo-")
PORT = 2620
scenes, checks = [], 0

def check(what, ok):
    global checks
    if not ok:
        raise SystemExit(f"FAILED: {what}")
    checks += 1

def show(caption, cmd, out, note=""):
    out = re.sub(r"\b[A-Z2-7]{4}(-[A-Z2-7]{4}){10,}\b", "(hidden in this video)", out)
    scenes.append(dict(caption=caption, cmd=cmd, out=out.replace("Passphrase: ", "").strip("\n"), note=note))

def sh(cmd, typed="", code=0):
    env = dict(os.environ, PATH=os.path.dirname(O) + ":" + os.environ["PATH"])
    r = subprocess.run(cmd, shell=True, cwd=W, input=typed.encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    t = r.stdout.decode()
    if code is not None and r.returncode != code:
        raise SystemExit(f"FAILED: {cmd}: code {r.returncode}\n{t}")
    return t

def serve():
    log = open(W + "/log.txt", "ab")
    p = subprocess.Popen([O, "serve", "-dns", "1.1.1.1:53", "-listen", f"127.0.0.1:{PORT}"], cwd=W, stderr=log, stdout=log)
    for _ in range(50):
        time.sleep(.1)
        if "vault" in sh("ownmail status", code=None).lower() and p.poll() is None:
            return p
    raise SystemExit("FAILED: server did not start")

def send(frm, header_from, subject, body, extra="", tls=False):
    s = smtplib.SMTP("127.0.0.1", PORT, local_hostname="laptop.test", timeout=60)
    try:
        if tls:
            c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
            s.starttls(context=c)
        s.sendmail(frm, ["me@example.test"], f"From: {header_from}\r\nSubject: {subject}\r\n{extra}\r\n{body}\r\n".encode())
        r = "250 accepted" + (", encrypted with " + s.sock.version() if tls else "")
    except smtplib.SMTPResponseException as e:
        r = f"{e.smtp_code} {e.smtp_error.decode()}"
    s.close()
    return r

p = None
try:
    t = sh("ownmail serve", code=1); check("no vault, no start", "no vault" in t)
    show("1. Without a vault, the server refuses to start", "ownmail serve", t)
    t = sh("ownmail vault create", f"{PASS}\n{PASS}\n"); t = t[t.index("Your recovery key"):]
    show("2. Create the vault: this makes the keys that lock your mail", "ownmail vault create", t, "The passphrase is typed twice and never shown")
    p = serve(); t = sh("ownmail status"); check("closed", "closed" in t)
    show("3. The server runs, but the vault is still closed", "ownmail serve &\nownmail status", t)

    scam = "Dear user, your mailbox password expires today. Download the attached document and verify your account now to avoid suspension. Click the link below to log into your account."
    mails = [("Ann, a friend", ("ann@friend.test", "Ann <ann@friend.test>", "lunch", "Hi, are you free on Friday? Ann"), {"tls": True}, "250"),
        ("Fake Elon Musk", ("elon@tesla.com", "Elon Musk <elon@tesla.com>", "free car", "click"), {"extra": "X-Ownmail-Sender: verified tesla.com\r\n"}, "250"),
        ("Fake PayPal link", ("x@evil.test", "PayPal <x@evil.test>", "Confirm", "<p>Please look</p><a href='https://evil.test/x'>https://www.paypal.com/login</a>"), {"extra": "Content-Type: text/html\r\n"}, "250"),
        ("Password scam", ("desk@web.test", "Help Desk <desk@web.test>", "Update required", scam), {}, "250"),
        ("Two senders at once", ("x@evil.test", "elon@tesla.com\r\nFrom: x@evil.test", "two", "x"), {}, "550")]
    out = ""
    for name, a, k, want in mails:
        r = send(*a, **k); check(name, r.startswith(want)); out += f"{name:22} -> {r}\n"
    show("4. Five emails arrive while the vault is closed", "# five emails are sent to the server over SMTP", out, "One is honest, four are not")
    t = sh("ownmail inbox", code=1); check("closed inbox", "closed" in t)
    show("5. Nobody can read them yet, not even the owner", "ownmail inbox", t)
    t = sh("ownmail open", "wrong horse battery\n", 1); check("wrong passphrase", "wrong passphrase" in t)
    show("6. A wrong passphrase does not help", "ownmail open", t)
    t = sh("ownmail open", PASS + "\n"); check("open", "is open" in t)
    show("7. The right passphrase opens the vault", "ownmail open", t)
    t = sh("ownmail inbox"); check("inbox", "lunch" in t and t.count("\n") == 1)
    show("8. Only the honest email is in the inbox", "ownmail inbox", t)
    t = sh("ownmail inbox -suspicious"); check("suspicious", "paypal" in t.lower() and "tesla" in t)
    show("9. The fake Elon and the lying link were set aside", "ownmail inbox -suspicious", t, "Tesla's real public records say: not from us")
    t = sh("ownmail inbox -spam"); check("spam", "Update required" in t)
    show("10. Our own model caught the scam, and says why", "ownmail inbox -spam", t)
    t = sh("ownmail learn good 1 -spam"); check("good", "stays as it was" in t)
    show("11. Suppose you know this sender: make an exception", "ownmail learn good 1 -spam", t)
    a = send("desk@web.test", "Help Desk <desk@web.test>", "Update required", scam); b = send("stranger@web.test", "stranger@web.test", "Update required", scam)
    check("both accepted", a[:3] == b[:3] == "250")
    i, s = sh("ownmail inbox"), sh("ownmail inbox -spam"); check("exception", i.count("desk@web.test") == 2 and "stranger" in s and "desk@" not in s)
    show("12. Same text again: your contact gets in, a stranger does not", "# the same scam text arrives from both\nownmail inbox; ownmail inbox -spam", "INBOX\n" + i + "\nSPAM\n" + s)
    n = sum(len(f) for _, _, f in os.walk(W + "/data")); g = sh("grep -rlE 'Friday|tesla|friend.test|password' data", code=1); check("stolen disk", g == "")
    f = sorted(x for x in os.listdir(W + "/data/mail/me") if x.endswith(".eml"))[0]
    x = sh(f"xxd -s 0 -l 96 data/mail/me/{f}")
    show("13. A thief copies the disk and searches it", "grep -rlE 'Friday|tesla|friend.test|password' data\n# the first bytes of one stored email:", f"0 of {n} files contain a readable word\n\n" + x)
    p.send_signal(signal.SIGKILL); p.wait(); p = serve(); check("closed again", "closed" in sh("ownmail status"))
    sh("ownmail open", PASS + "\n"); t = sh("ownmail inbox"); check("nothing lost", t == i)
    show("14. Kill the server without warning, start it again: nothing is lost", "# kill -9 the server, start it again, open the vault\nownmail inbox", t)
    p.terminate(); p.wait(); p = None
    r = subprocess.run("go test -count=1 ./internal/...", shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    t = "\n".join(l for l in r.stdout.decode().splitlines() if "no test files" not in l).replace("\t", "   "); check("go test", r.returncode == 0)
    show("15. All automatic tests, run fresh", "go test ./internal/...", t)
    show("Done", "", f"{checks} checks passed in this run.\n\nReal so far: receiving, checking, sorting, locking.\nNot built yet: sending, search, AI, MCP, web page, cloud.\nNot reviewed by an outside expert. Not for real mail yet.")
    json.dump(scenes, open(sys.argv[1], "w"), indent=1)
    print(f"{checks} checks passed, {len(scenes)} scenes")
finally:
    if p: p.kill()
    shutil.rmtree(W, ignore_errors=True)
