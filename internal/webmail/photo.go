package webmail

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"ownmail/internal/office"
	"ownmail/internal/vault"
)

// A photo is a file from outside, so its bytes never reach another person's browser. We
// read the picture and draw a new one. That also drops what cameras write into the file,
// such as the place where it was taken.

const (
	photoSide = 256     // the photo that we keep, in pixels
	photoMost = 2048    // the largest side that we read; the page sends 512
	photoSize = 2 << 20 // bytes
)

func (s *Server) photoFile(name string) string {
	return filepath.Join(s.Book.Dir, "photos", name)
}

// redraw makes a square photo of a fixed size.
func redraw(b []byte) ([]byte, error) {
	bad := office.Problem("This is not a photo that we can read. Use a JPEG or PNG picture.")
	// The size stands at the beginning. A tiny file can claim to be gigantic.
	c, _, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil || c.Width < 1 || c.Height < 1 {
		return nil, bad
	}
	if c.Width > photoMost || c.Height > photoMost {
		return nil, office.Problem("This photo has too many pixels.")
	}
	m, _, err := image.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, bad
	}
	r := m.Bounds()
	side := min(r.Dx(), r.Dy())
	flat := image.NewRGBA(image.Rect(0, 0, side, side))
	draw.Draw(flat, flat.Rect, image.White, image.Point{}, draw.Src)
	draw.Draw(flat, flat.Rect, m, r.Min.Add(image.Pt((r.Dx()-side)/2, (r.Dy()-side)/2)), draw.Over)
	out := image.NewRGBA(image.Rect(0, 0, photoSide, photoSide))
	for y := range photoSide {
		y0 := y * side / photoSide
		y1 := max(y0+1, (y+1)*side/photoSide)
		for x := range photoSide {
			x0 := x * side / photoSide
			x1 := max(x0+1, (x+1)*side/photoSide)
			var sum [3]int
			for v := y0; v < y1; v++ {
				for u := x0; u < x1; u++ {
					i := flat.PixOffset(u, v)
					for k := range sum {
						sum[k] += int(flat.Pix[i+k])
					}
				}
			}
			n := (y1 - y0) * (x1 - x0)
			out.SetRGBA(x, y, color.RGBA{uint8(sum[0] / n), uint8(sum[1] / n), uint8(sum[2] / n), 255})
		}
	}
	var w bytes.Buffer
	err = jpeg.Encode(&w, out, &jpeg.Options{Quality: 88})
	return w.Bytes(), err
}

// setPhoto changes only the photo of the person who asks. No photo removes it.
func (s *Server) setPhoto(w http.ResponseWriter, r *http.Request, x *session) {
	x.big.Lock()
	defer x.big.Unlock()
	var q struct{ Photo []byte }
	if !read(w, r, photoSize*4/3+100, &q) {
		return
	}
	p := s.photoFile(x.dev.User)
	if len(q.Photo) == 0 {
		err := os.Remove(p)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		answer(w, true, err)
		return
	}
	b, err := redraw(q.Photo)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(p), 0o700)
	}
	if err == nil {
		err = s.Book.Vault.WriteSmall(p, "photo "+x.dev.User, func(w io.Writer) error { _, err := w.Write(b); return err })
	}
	answer(w, true, err)
}

// photo shows the photo that belongs to an address of this server. Unknown addresses and
// people without a photo get the same answer.
func (s *Server) photo(w http.ResponseWriter, r *http.Request, x *session) {
	if n := s.whose(r.URL.Query().Get("of")); n != "" {
		b, err := s.Book.Vault.ReadSmall(s.photoFile(n), "photo "+n)
		if err != nil && !errors.Is(err, vault.ErrClosed) {
			answer(w, nil, err)
			return
		}
		if len(b) > 0 {
			w.Header().Set("Content-Type", "image/jpeg")
			w.Write(b)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) whose(addr string) string {
	if s.Office == nil {
		for _, n := range s.Book.Users {
			if addr == n+"@"+s.Book.Domain {
				return n
			}
		}
		return ""
	}
	for _, p := range s.Office.People() {
		if addr == p.Name+"@"+s.Office.Domain {
			return p.Name
		}
	}
	for _, p := range s.Office.People() {
		for _, a := range p.Aliases {
			if addr == a+"@"+s.Office.Domain {
				return p.Name
			}
		}
	}
	return ""
}
