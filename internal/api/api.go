// Package api lets programs send mail. The contract is proto/ownmail/v1/mail.proto; the
// server speaks gRPC, and Connect, which is the same contract over plain HTTP and JSON.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"ownmail/internal/access"
	pb "ownmail/internal/gen/ownmail/v1"
	"ownmail/internal/gen/ownmail/v1/ownmailv1connect"
	"ownmail/internal/outbox"
	"ownmail/internal/vault"
)

type Server struct {
	Book  *access.Book
	Queue *outbox.Queue
}

const maxBody = 26 << 20

type keyOf struct{}

// Handler puts the key check in front: strangers cannot make us read their message.
func (s *Server) Handler(mux *http.ServeMux) {
	path, h := ownmailv1connect.NewMailServiceHandler(s, Options()...)
	slots := make(chan struct{}, 8) // each request may hold 26 MB
	refuse := connect.NewErrorWriter()
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k, err := s.Book.ByKey(r)
		if err != nil {
			refuse.Write(w, r, Explain(err))
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyOf{}, k)))
		case <-r.Context().Done():
		}
	}))
}

// Options are the same for the real and the test server.
func Options() []connect.HandlerOption {
	return []connect.HandlerOption{connect.WithReadMaxBytes(maxBody), connect.WithCodec(strict{"json"}), connect.WithCodec(strict{"json; charset=utf-8"}),
		connect.WithRecover(func(_ context.Context, _ connect.Spec, _ http.Header, p any) error {
			slog.Error("request crashed", "why", p)
			return connect.NewError(connect.CodeInternal, errors.New("something went wrong on the server"))
		})}
}

// strict refuses unknown JSON fields: a typing mistake such as "subjct" must not go unnoticed.
type strict struct{ name string }

func (s strict) Name() string { return s.name }

func (strict) Marshal(m any) ([]byte, error) { return protojson.Marshal(m.(proto.Message)) }

func (strict) Unmarshal(b []byte, m any) error {
	if len(b) == 0 {
		return errors.New("the request is empty")
	}
	return protojson.Unmarshal(b, m.(proto.Message))
}

func (s *Server) Send(ctx context.Context, r *connect.Request[pb.SendRequest]) (*connect.Response[pb.SendResponse], error) {
	k := ctx.Value(keyOf{}).(access.Key)
	if !Allowed(k.From, r.Msg.From) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this key may not send from this address"))
	}
	if len(r.Msg.IdempotencyKey) > 100 {
		return nil, Explain(outbox.ErrInput("the idempotency key is too long"))
	}
	i, err := s.Queue.Add(FromProto(r.Msg), outbox.Who{Name: k.Name, Test: k.Test, Daily: k.Daily}, r.Msg.IdempotencyKey)
	if err != nil {
		return nil, Explain(err)
	}
	return connect.NewResponse(&pb.SendResponse{Mail: ToProto(i)}), nil
}

func (s *Server) Get(ctx context.Context, r *connect.Request[pb.GetRequest]) (*connect.Response[pb.GetResponse], error) {
	i, err := s.Queue.Get(r.Msg.Id)
	if err == nil && i.By != ctx.Value(keyOf{}).(access.Key).Name { // the same answer as for "does not exist"
		err = outbox.ErrUnknown
	}
	if err != nil {
		return nil, Explain(err)
	}
	return connect.NewResponse(&pb.GetResponse{Mail: ToProto(i)}), nil
}

func FromProto(r *pb.SendRequest) *outbox.Mail {
	m := &outbox.Mail{From: r.From, To: r.To, Cc: r.Cc, Bcc: r.Bcc, ReplyTo: r.ReplyTo, Subject: r.Subject, Text: r.Text, HTML: r.Html}
	for _, a := range r.Attachments {
		m.Attachments = append(m.Attachments, outbox.File{Name: a.Name, Type: a.Type, Content: a.Content})
	}
	return m
}

var states = map[string]pb.State{outbox.Waiting: pb.State_STATE_WAITING, outbox.Sent: pb.State_STATE_SENT, outbox.Failed: pb.State_STATE_FAILED, outbox.Test: pb.State_STATE_TEST}

func ToProto(i *outbox.Item) *pb.Mail {
	m := &pb.Mail{Id: i.ID, MessageId: i.MessageID, Created: timestamppb.New(i.Created)}
	for _, r := range i.Rcpts {
		p := &pb.Recipient{Address: r.To, State: states[r.State], Reason: r.Why, Tries: int32(r.Tries)}
		if r.State == outbox.Waiting {
			p.NextTry = timestamppb.New(r.Next)
		}
		m.Recipients = append(m.Recipients, p)
	}
	return m
}

// Allowed compares the address in "Name <a@b.c>" with a list such as "a@b.c" or "*@b.c".
func Allowed(list []string, from string) bool {
	a := outbox.Address(from)
	if a == "" {
		return false
	}
	return slices.ContainsFunc(list, func(l string) bool {
		d, all := strings.CutPrefix(l, "*")
		return strings.EqualFold(l, a) || all && strings.EqualFold(d, a[strings.LastIndexByte(a, '@'):])
	})
}

// Explain tells the caller about their mistakes, and keeps ours to the log.
func Explain(err error) *connect.Error {
	var in outbox.ErrInput
	is := func(c connect.Code) *connect.Error { return connect.NewError(c, err) }
	switch {
	case errors.As(err, &in):
		return is(connect.CodeInvalidArgument)
	case strings.HasPrefix(err.Error(), access.ErrDenied.Error()):
		return is(connect.CodeUnauthenticated)
	case errors.Is(err, outbox.ErrUnknown):
		return is(connect.CodeNotFound)
	case errors.Is(err, outbox.ErrLimit), strings.Contains(err.Error(), "daily limit"):
		return is(connect.CodeResourceExhausted)
	case errors.Is(err, outbox.ErrReused):
		return is(connect.CodeAlreadyExists)
	case errors.Is(err, outbox.ErrOff):
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("sending is switched off on this server"))
	case errors.Is(err, vault.ErrClosed):
		return connect.NewError(connect.CodeUnavailable, errors.New("the vault is closed"))
	}
	slog.Error("request failed", "why", err)
	return connect.NewError(connect.CodeInternal, errors.New("something went wrong on the server"))
}
