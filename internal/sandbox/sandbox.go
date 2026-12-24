// Package sandbox is the local test server. It speaks the real API and checks mail with the
// real code, but keeps it in memory and never connects to anyone.
package sandbox

import (
	"context"
	"embed"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect"

	"ownmail/internal/api"
	pb "ownmail/internal/gen/ownmail/v1"
	"ownmail/internal/gen/ownmail/v1/ownmailv1connect"
	"ownmail/internal/outbox"
)

const keep = 500

type Server struct {
	mu    sync.Mutex
	mails []*pb.Caught // oldest first
	idem  map[string]*saved
}

type saved struct {
	mail *pb.Mail
	sum  string
}

//go:embed page.html
var page embed.FS

// Handler answers only requests that were meant for this computer. Otherwise a website
// open in the browser could read the caught mail by giving its own name our address.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(ownmailv1connect.NewMailServiceHandler(s, api.Options()...))
	mux.Handle(ownmailv1connect.NewSandboxServiceHandler(s, api.Options()...))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeFileFS(w, r, page, "page.html")
	})
	mux.HandleFunc("GET /page.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		w.Write([]byte(script))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		origin := r.Header.Get("Origin")
		if host != "localhost" && host != "127.0.0.1" && host != "[::1]" && host != "::1" || origin != "" && origin != "http://"+r.Host {
			http.Error(w, "only for this computer", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Send catches a mail. Recipients at simulate.test show what an application must cope with:
// fail@ is refused for good, and wait@ stays waiting.
func (s *Server) Send(_ context.Context, r *connect.Request[pb.SendRequest]) (*connect.Response[pb.SendResponse], error) {
	i, sum, err := outbox.Try(api.FromProto(r.Msg))
	if err != nil {
		return nil, api.Explain(err)
	}
	for n := range i.Rcpts {
		p := &i.Rcpts[n]
		switch strings.ToLower(p.To) {
		case "fail@simulate.test":
			p.State, p.Why, p.Tries = outbox.Failed, "550 5.1.1 simulated: no such person", 1
		case "wait@simulate.test":
			p.State, p.Why, p.Tries, p.Next = outbox.Waiting, "451 4.2.0 simulated: try later", 1, i.Created.Add(60e9)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := r.Msg.IdempotencyKey; k != "" {
		if old := s.idem[k]; old != nil {
			if old.sum != sum {
				return nil, api.Explain(outbox.ErrReused)
			}
			return connect.NewResponse(&pb.SendResponse{Mail: old.mail}), nil
		}
	}
	m := api.ToProto(i)
	if k := r.Msg.IdempotencyKey; k != "" {
		if s.idem == nil || len(s.idem) > 10*keep {
			s.idem = map[string]*saved{}
		}
		s.idem[k] = &saved{m, sum}
	}
	s.mails = append(s.mails, &pb.Caught{Mail: m, From: r.Msg.From, Subject: r.Msg.Subject, Text: r.Msg.Text, Html: r.Msg.Html, Attachments: r.Msg.Attachments})
	if len(s.mails) > keep {
		s.mails = slices.Clone(s.mails[len(s.mails)-keep:])
	}
	return connect.NewResponse(&pb.SendResponse{Mail: m}), nil
}

func (s *Server) Get(_ context.Context, r *connect.Request[pb.GetRequest]) (*connect.Response[pb.GetResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.mails {
		if c.Mail.Id == r.Msg.Id {
			return connect.NewResponse(&pb.GetResponse{Mail: c.Mail}), nil
		}
	}
	return nil, api.Explain(outbox.ErrUnknown)
}

func (s *Server) List(_ context.Context, r *connect.Request[pb.ListRequest]) (*connect.Response[pb.ListResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &pb.ListResponse{}
	for _, c := range slices.Backward(s.mails) {
		if r.Msg.To == "" || slices.ContainsFunc(c.Mail.Recipients, func(p *pb.Recipient) bool { return strings.EqualFold(p.Address, r.Msg.To) }) {
			out.Mails = append(out.Mails, c)
		}
	}
	return connect.NewResponse(out), nil
}

func (s *Server) Clear(context.Context, *connect.Request[pb.ClearRequest]) (*connect.Response[pb.ClearResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mails, s.idem = nil, nil
	return connect.NewResponse(&pb.ClearResponse{}), nil
}

const script = `"use strict";
const $ = (id) => document.getElementById(id);
const call = (m) => fetch("/ownmail.v1.SandboxService/" + m, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }).then((r) => r.json());
let mails = [], shown = "";
const el = (tag, text, cls) => { const e = document.createElement(tag); e.textContent = text ?? ""; if (cls) e.className = cls; return e; };
const state = (s) => s.replace("STATE_", "").toLowerCase();
function show(m) {
  shown = m.mail.id;
  const d = $("mail"); d.replaceChildren(el("h2", m.subject || "(no subject)"), el("p", "From " + m.from, "dim"));
  for (const r of m.mail.recipients) d.append(el("p", "To " + r.address + ": " + state(r.state) + (r.reason ? " (" + r.reason + ")" : ""), "dim"));
  for (const a of m.attachments ?? []) d.append(el("p", "Attachment: " + a.name, "dim"));
  if (m.text) d.append(el("pre", m.text));
  if (m.html) { const f = document.createElement("iframe"); f.setAttribute("sandbox", ""); f.title = "HTML version"; f.srcdoc = m.html; d.append(f); }
  draw();
}
function draw() {
  $("count").textContent = mails.length + (mails.length === 1 ? " mail caught" : " mails caught") + ". Nothing leaves this computer.";
  $("list").replaceChildren(...mails.map((m) => {
    const b = el("button", "", m.mail.id === shown ? "on" : "");
    b.append(el("strong", m.subject || "(no subject)"), el("span", m.mail.recipients.map((r) => r.address).join(", ")));
    b.onclick = () => show(m); return b;
  }));
}
async function load() { try { mails = (await call("List")).mails ?? []; draw(); } catch { $("count").textContent = "The test server is not running."; } }
$("clear").onclick = async () => { await call("Clear"); shown = ""; $("mail").replaceChildren(el("p", "Choose a mail.", "dim")); load(); };
load(); setInterval(load, 1500);
`
