package webmail

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shot(w, h int, c color.Color) []byte {
	m := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			m.Set(x, y, c)
		}
	}
	var b bytes.Buffer
	png.Encode(&b, m)
	return b.Bytes()
}

func TestPhoto(t *testing.T) {
	w := start(t)
	me, ann := w.login("me"), w.login("ann")
	put := func(ck string, b []byte) reply {
		return w.call("POST", "/api/photo", ck, `{"Photo":"`+base64.StdEncoding.EncodeToString(b)+`"}`)
	}
	get := func(ck, of string) reply { return w.call("GET", "/api/photo?of="+of, ck, "") }

	// A camera photo with a place in it, and a script behind the picture.
	var j bytes.Buffer
	m, _ := png.Decode(bytes.NewReader(shot(300, 200, color.RGBA{200, 10, 10, 255})))
	jpeg.Encode(&j, m, nil)
	exif := append([]byte{0xff, 0xe1, 0, 30}, []byte("Exif\x00\x00GPS 52.5200 13.4050    ")...)
	photo := append(append(append([]byte{0xff, 0xd8}, exif...), j.Bytes()[2:]...), "<script>alert(1)</script>"...)
	if a := put(me, photo); a.code != 200 {
		t.Fatal(a.code, a.text)
	}
	a := get(ann, "me@example.test") // a colleague sees it
	c, kind, err := image.DecodeConfig(strings.NewReader(a.text))
	if a.code != 200 || err != nil || kind != "jpeg" || c.Width != photoSide || c.Height != photoSide || a.head.Get("Content-Type") != "image/jpeg" || a.head.Get("X-Content-Type-Options") != "nosniff" {
		t.Error(a.code, kind, c, err)
	}
	if strings.Contains(a.text, "GPS") || strings.Contains(a.text, "script") {
		t.Error("the old bytes came through")
	}
	disk, err := os.ReadFile(filepath.Join(w.dir, "photos", "me"))
	if err != nil || bytes.Contains(disk, []byte("JFIF")) || bytes.Contains(disk, []byte{0xff, 0xd8, 0xff}) {
		t.Error("not locked on the disk", err)
	}

	// A small file that claims to be gigantic.
	bomb := shot(1, 1, color.White)
	binary.BigEndian.PutUint32(bomb[16:], 60000)
	binary.BigEndian.PutUint32(bomb[20:], 60000)
	binary.BigEndian.PutUint32(bomb[29:], crc32.ChecksumIEEE(bomb[12:29]))
	for name, b := range map[string][]byte{"svg": []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`), "html": []byte("<html><script>"), "gif": []byte("GIF89a\x01\x00\x01\x00"), "bomb": bomb,
		"half": photo[:200], "large": shot(photoMost+1, 1, color.White)} {
		if a := put(me, b); a.code != 400 {
			t.Error(name, a.code, a.text)
		}
	}
	if a := put(me, make([]byte, photoSize+1000)); a.code != 413 {
		t.Error(a.code)
	}
	if b := get(me, "me@example.test"); b.text != a.text {
		t.Error("a refused photo changed the old one")
	}

	for _, of := range []string{"ann@example.test", "nobody@example.test", "me@other.test", "../me@example.test", "../../keys/me", "me", ""} {
		if a := get(me, of); a.code != 204 || a.text != "" {
			t.Error(of, a.code)
		}
	}
	if a := get("", "me@example.test"); a.code != 401 {
		t.Error("a stranger sees it", a.code)
	}
	if a := put("", photo); a.code != 401 {
		t.Error("a stranger sets it", a.code)
	}
	// One file cannot take the place of another.
	os.WriteFile(filepath.Join(w.dir, "photos", "ann"), disk, 0o600)
	if a := get(me, "ann@example.test"); a.code == 200 {
		t.Error("the photo of me stands for ann")
	}
	if a := w.call("POST", "/api/photo", me, `{}`); a.code != 200 || get(me, "me@example.test").code != 204 {
		t.Error("not removed", a.code)
	}
}

func FuzzRedraw(f *testing.F) {
	f.Add(shot(3, 5, color.Black))
	f.Add(shot(40, 1, color.Transparent))
	f.Fuzz(func(t *testing.T, b []byte) {
		if o, err := redraw(b); err == nil {
			if c, k, err := image.DecodeConfig(bytes.NewReader(o)); err != nil || k != "jpeg" || c.Width != photoSide {
				t.Error(k, c, err)
			}
		}
	})
}
