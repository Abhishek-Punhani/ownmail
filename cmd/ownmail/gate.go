package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ownmail/internal/gatehouse"
)

// guardhouse runs the gate: the login in front of the mailbox page, as a program of its own.
func guardhouse(args []string) error {
	if first(args) == "pair" {
		if len(args) != 3 {
			return errors.New("usage: ownmail gate pair FOLDER-FOR-THE-MAIL-SERVER FOLDER-FOR-THE-GATE")
		}
		if err := gatehouse.Pair(args[1], args[2]); err != nil {
			return err
		}
		fmt.Printf("Each side has its own key now. Start them with:\n\n  ownmail serve -web-gate %s\n  ownmail gate -link %s\n", args[1], args[2])
		return nil
	}
	fs := flag.NewFlagSet("gate", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:2583", "address and port for visitors")
	to := fs.String("to", "127.0.0.1:2582", "address and port of the mailbox page (-web of the mail server)")
	link := fs.String("link", "gate", "folder with the gate's half of the link; see: ownmail gate pair")
	stay := fs.Duration("stay", 7*24*time.Hour, "how long a browser may come back without the password")
	logs := fs.String("log", "text", "form of the log: text or json")
	fs.Parse(args)
	if *logs == "json" {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	} else if *logs != "text" {
		return errors.New("-log is text or json")
	}
	g, err := gatehouse.New(*link, *to, *stay)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	slog.Info("the gate stands", "on", "https://"+l.Addr().String(), "in front of", *to)
	return g.Serve(ctx, l)
}

// passes manages who may pass the gate. A pass opens no mailbox.
func passes(args []string, e *env) error {
	do, name := first(args), ""
	if do == "add" || do == "remove" {
		args = args[1:]
		if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
			name, args = args[0], args[1:]
		}
		if name == "" {
			return errors.New("usage: ownmail pass " + do + " NAME")
		}
	}
	if err := e.flags("pass").Parse(args); err != nil {
		return err
	}
	switch do {
	case "add":
		if err := e.office.Note(console, "makes the gate pass "+clean(name)); err != nil {
			return err
		}
		p, err := e.passes.Add(name)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "For the gate in front of the mailbox page, shown only this once. It opens no mail.\n\n  Name          %s\n  Gate password %s\n", clean(name), p)
		return nil
	case "remove":
		if err := e.office.Note(console, "removes the gate pass "+clean(name)); err != nil {
			return err
		}
		if err := e.passes.Remove(name); err != nil {
			return errors.New("there is no pass " + clean(name))
		}
		fmt.Fprintf(e.out, "%s cannot pass the gate any more. Browsers with this pass are out, too.\n", clean(name))
		return nil
	}
	l, err := e.passes.List()
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(e.out, "No passes yet, so nobody can pass the gate. Make one with: ownmail pass add NAME")
	}
	for _, p := range l {
		fmt.Fprintf(e.out, "%-20s made %s\n", clean(p.Name), p.Made.Local().Format("2 Jan 2006"))
	}
	return nil
}
