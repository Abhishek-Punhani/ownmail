package webmail

import (
	"errors"
	"net"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"ownmail/internal/device"
	"ownmail/internal/office"
)

// A browser stays signed in for weeks, so its cookie alone must not be enough to add
// people or passwords. Such changes ask for the device password again, and that counts for
// ten minutes in this browser.
const fresh = 10 * time.Minute

func ip(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// near refuses networks that the firewall does not let sign in.
func (s *Server) near(w http.ResponseWriter, r *http.Request) bool {
	if s.Office == nil || s.Office.MaySignIn(ip(r)) {
		return true
	}
	fail(w, http.StatusForbidden, "Signing in from this network is not allowed.")
	return false
}

func (s *Server) unlock(w http.ResponseWriter, r *http.Request, x *session) {
	var q struct{ Password string }
	if !read(w, r, 2048, &q) || !s.door(w, r) {
		return
	}
	defer s.leave(r)
	d, err := s.Book.Login(x.dev.User, q.Password, func() {})
	if errors.Is(err, device.ErrDenied) {
		s.wait(r)
		fail(w, http.StatusForbidden, "This is not a device password of "+x.dev.User+".")
		return
	} else if err != nil {
		answer(w, nil, err)
		return
	}
	d.End()
	s.mu.Lock()
	x.proved = time.Now()
	s.mu.Unlock()
	answer(w, true, nil)
}

// sure passes only requests of a person who has just typed their password.
func (s *Server) sure(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return s.only(func(w http.ResponseWriter, r *http.Request, x *session) {
		s.mu.Lock()
		ok := time.Since(x.proved) < fresh
		s.mu.Unlock()
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"Type your device password first.","prove":true}`))
			return
		}
		next(w, r, x)
	})
}

func (s *Server) isAdmin(x *session) bool {
	if s.Office == nil {
		return false
	}
	r := s.Office.Role(x.dev.User) // asked every time: a role can end while a browser is open
	return r == office.Owner || r == office.Admin
}

func (s *Server) boss(w http.ResponseWriter, x *session) bool {
	if s.isAdmin(x) {
		return true
	}
	fail(w, http.StatusForbidden, "Only an administrator can do this.")
	return false
}

func (s *Server) admin(w http.ResponseWriter, r *http.Request, x *session) {
	if !s.boss(w, x) {
		return
	}
	type person struct {
		office.Person
		Devices int `json:"devices"`
	}
	ps := []person{}
	for _, p := range s.Office.People() {
		l, _, err := s.Book.List(p.Name)
		if err != nil {
			answer(w, nil, err)
			return
		}
		ps = append(ps, person{p, len(l)})
	}
	answer(w, map[string]any{"people": ps, "groups": s.Office.Groups(), "firewall": s.Office.Wall(), "role": s.Office.Role(x.dev.User), "ip": ip(r)}, nil)
}

func (s *Server) record(w http.ResponseWriter, r *http.Request, x *session) {
	if !s.boss(w, x) {
		return
	}
	l, err := s.Office.Record(200)
	answer(w, l, err)
}

// manage is every change that an administrator can make. The office checks the rights again,
// for each one.
func (s *Server) manage(w http.ResponseWriter, r *http.Request, x *session) {
	if !s.boss(w, x) {
		return
	}
	var q struct {
		Do, Name, Role, Device, ID string
		List                       []string
		On                         bool
		Group                      office.Group
		Rule                       office.Rule
		Wall                       office.Wall
	}
	if !read(w, r, 256<<10, &q) {
		return
	}
	by, o := office.Actor{Name: x.dev.User}, s.Office
	var v any = true
	var err error
	switch q.Do {
	case "create":
		if err = o.Create(by, q.Name, q.Role); err == nil {
			// The mailbox exists now; if this fails, a password can be made later.
			var pw string
			if pw, err = o.NewPassword(by, q.Name, "first sign-in"); err == nil {
				v = map[string]string{"password": pw}
			}
		}
	case "password":
		var pw string
		pw, err = o.NewPassword(by, q.Name, q.Device)
		v = map[string]string{"password": pw}
	case "role":
		err = o.SetRole(by, q.Name, q.Role)
	case "aliases":
		err = o.SetAliases(by, q.Name, q.List)
	case "off":
		err = o.SetOff(by, q.Name, q.On)
	case "inside":
		err = o.SetInside(by, q.Name, q.On)
	case "delete":
		err = o.Delete(by, q.Name)
	case "group-new", "group":
		err = o.SetGroup(by, q.Group, q.Do == "group-new")
	case "group-delete":
		err = o.DeleteGroup(by, q.Name)
	case "rule":
		err = o.AddRule(by, q.Rule)
	case "rule-delete":
		err = o.DropRule(by, q.ID)
	case "wall":
		err = o.SetWall(by, q.Wall, ip(r))
	default:
		err = office.Problem("There is no such action.")
	}
	answer(w, v, err)
}

// addDevice makes a password for another device of the same person.
func (s *Server) addDevice(w http.ResponseWriter, r *http.Request, x *session) {
	var q struct{ Name string }
	if !read(w, r, 1024, &q) {
		return
	}
	pw, err := s.Book.Add(x.dev.User, q.Name)
	answer(w, map[string]string{"password": pw}, err)
}

func (s *Server) allowed(w http.ResponseWriter, r *http.Request, x *session) {
	l, err := s.Mail.Sift.Exceptions(x.dev.User)
	if l == nil {
		l = []string{}
	}
	answer(w, l, err)
}

func (s *Server) allow(w http.ResponseWriter, r *http.Request, x *session) {
	var q struct {
		Address string
		Remove  bool
	}
	if !read(w, r, 1024, &q) {
		return
	}
	var err error
	if a, e := mail.ParseAddress(strings.TrimSpace(q.Address)); e != nil {
		err = office.Problem("This is not an email address.")
	} else if q.Remove {
		_, err = s.Mail.Sift.Remove(x.dev.User, a.Address)
	} else {
		err = s.Mail.Sift.Allow(x.dev.User, a.Address)
	}
	answer(w, true, err)
}

// from checks the address that a person wants to write as.
func (s *Server) from(x *session, want string) (string, bool) {
	own := x.dev.User + "@" + s.Book.Domain
	if want == "" || strings.EqualFold(want, own) {
		return own, true
	}
	return want, s.Office != nil && slices.Contains(s.Office.Addresses(x.dev.User), strings.ToLower(want))
}
