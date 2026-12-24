package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Bucket is a place in Amazon S3, or anything that speaks its language, such as Google Cloud
// Storage (with HMAC keys and the region "auto").
type Bucket struct {
	URL    string `json:"url"` // of the service, such as https://s3.eu-central-1.amazonaws.com
	Name   string `json:"name"`
	Region string `json:"region"`
	Key    string `json:"key"`
	Secret string `json:"secret"`
}

var errMissing = errors.New("this is not in the bucket")

func (b *Bucket) check() error {
	u, err := url.Parse(b.URL)
	if err != nil || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
		return errors.New("the address of the storage must look like https://s3.eu-central-1.amazonaws.com")
	}
	if b.Name == "" || strings.Trim(b.Name, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "" || b.Region == "" || b.Key == "" || b.Secret == "" {
		return errors.New("the bucket, region, key id and secret are needed")
	}
	return nil
}

func mac(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

// sign follows AWS Signature Version 4. Everything that is in the request gets signed.
func (b *Bucket) sign(r *http.Request, sum string, now time.Time) {
	at := now.UTC().Format("20060102T150405Z")
	r.Header.Set("X-Amz-Date", at)
	r.Header.Set("X-Amz-Content-Sha256", sum)
	names := []string{"host"}
	for k := range r.Header {
		names = append(names, strings.ToLower(k))
	}
	slices.Sort(names)
	head := ""
	for _, n := range names {
		v := r.Header.Get(n)
		if n == "host" {
			v = r.URL.Host
		}
		head += n + ":" + strings.TrimSpace(v) + "\n"
	}
	signed := strings.Join(names, ";")
	query := strings.ReplaceAll(r.URL.Query().Encode(), "+", "%20")
	whole := sha256.Sum256([]byte(strings.Join([]string{r.Method, r.URL.EscapedPath(), query, head, signed, sum}, "\n")))
	scope := at[:8] + "/" + b.Region + "/s3/aws4_request"
	k := mac([]byte("AWS4"+b.Secret), at[:8])
	for _, s := range []string{b.Region, "s3", "aws4_request"} {
		k = mac(k, s)
	}
	sig := hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+at+"\n"+scope+"\n"+hex.EncodeToString(whole[:])))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+b.Key+"/"+scope+",SignedHeaders="+signed+",Signature="+sig)
}

var web = &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const maxObject = 200 << 20

func (b *Bucket) do(ctx context.Context, method, name string, q url.Values, body []byte) ([]byte, error) {
	for try := 0; ; try++ {
		r, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(b.URL, "/")+"/"+b.Name+"/"+name, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r.URL.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
		sum := sha256.Sum256(body)
		b.sign(r, hex.EncodeToString(sum[:]), time.Now())
		var out []byte
		code := 0
		a, err := web.Do(r)
		if err == nil {
			code = a.StatusCode
			out, err = io.ReadAll(io.LimitReader(a.Body, maxObject))
			a.Body.Close()
		}
		switch {
		case err == nil && code/100 == 2:
			return out, nil
		case err == nil && code == 404:
			return nil, errMissing
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case try < 3 && (err != nil || code == 429 || code >= 500):
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second << try):
			}
		case err != nil:
			return nil, errors.New("the storage does not answer")
		default:
			var e struct{ Code string }
			xml.Unmarshal(out, &e)
			return nil, fmt.Errorf("the storage answered %d %.60q", code, e.Code)
		}
	}
}

// list gives all names that start with prefix, sorted.
func (b *Bucket) list(ctx context.Context, prefix string) (names []string, err error) {
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
	for {
		x, err := b.do(ctx, "GET", "", q, nil)
		if err != nil {
			return nil, err
		}
		var l struct {
			IsTruncated           bool
			NextContinuationToken string
			Contents              []struct{ Key string }
		}
		if err := xml.Unmarshal(x, &l); err != nil {
			return nil, errors.New("the storage sent an unreadable list")
		}
		for _, c := range l.Contents {
			names = append(names, c.Key)
		}
		if !l.IsTruncated || l.NextContinuationToken == "" {
			slices.Sort(names)
			return names, nil
		}
		q.Set("continuation-token", l.NextContinuationToken)
	}
}
