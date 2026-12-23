package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dertown/network-control-centre/internal/netutil"
)

// Version is NCC's version, sent in the User-Agent; main sets it.
var Version = "dev"

// Option keys for the certificate setting (catalog.TLSField).
const (
	OptTLS         = "tls"
	OptFingerprint = "tls_fingerprint"
)

// HTTP is a client for one HTTPS endpoint with its certificate checks.
type HTTP struct {
	C      *http.Client
	mode   string
	pin    string
	pinner *netutil.Pinner
}

// NewHTTP builds a client. mode is "verify" for cloud services with public certificates; an
// empty mode follows the connection's certificate setting (pin on first use by default).
func NewHTTP(t Target, mode string, timeout time.Duration) *HTTP {
	if mode == "" {
		mode = t.Options[OptTLS]
	}
	if mode == "" {
		mode = "pin"
	}
	pin := t.Options[OptFingerprint]
	c, p := netutil.NewClient(mode, pin, timeout)
	return &HTTP{C: c, mode: mode, pin: pin, pinner: p}
}

// Pin adds the certificate seen on first use to res, to be saved with the connection.
func (h *HTTP) Pin(res *Result) {
	if h.mode != "pin" || h.pin != "" || h.pinner == nil || res == nil {
		return
	}
	if seen := h.pinner.Seen(); seen != "" {
		if res.OptionUpdates == nil {
			res.OptionUpdates = map[string]string{}
		}
		res.OptionUpdates[OptFingerprint] = seen
	}
}

// Do sends a request and returns the status, headers and body (at most 8 MiB).
func (h *HTTP) Do(ctx context.Context, method, u string, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "ncc/"+Version)
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.C.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, resp.Header, b, nil
}

// GetJSON does a GET with extra headers and decodes a 200 answer into out; any other status is
// an error naming the product. It returns the response headers (Okta paginates through Link).
func (h *HTTP) GetJSON(ctx context.Context, product, u string, headers map[string]string, out any) (http.Header, error) {
	code, hdr, b, err := h.Do(ctx, "GET", u, nil, headers)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", product, err)
	}
	if code != 200 {
		return nil, StatusErr(product, code, b)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return nil, fmt.Errorf("%s: unreadable answer: %w", product, err)
	}
	return hdr, nil
}

// PostForm posts an urlencoded form (OAuth token requests) and decodes a 200 answer.
func (h *HTTP) PostForm(ctx context.Context, product, u string, form url.Values, out any) error {
	code, _, b, err := h.Do(ctx, "POST", u, []byte(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err != nil {
		return fmt.Errorf("%s: %w", product, err)
	}
	if code != 200 {
		return StatusErr(product, code, b)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: unreadable sign-in answer: %w", product, err)
	}
	return nil
}

// StatusErr turns an unexpected HTTP status into an error naming the product.
func StatusErr(product string, code int, body []byte) error {
	msg := Snippet(body)
	switch code {
	case 400:
		return fmt.Errorf("%s refused the request (400); check the tenant, client id and secret: %s", product, msg)
	case 401:
		return fmt.Errorf("%s refused the credentials (401): %s", product, msg)
	case 403:
		return fmt.Errorf("%s says this login may not read the directory (403): %s", product, msg)
	case 404:
		return fmt.Errorf("%s: not found (404); check the address and names: %s", product, msg)
	}
	return fmt.Errorf("%s answered %d: %s", product, code, msg)
}

// Snippet shortens a response body for an error message.
func Snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// BaseURL trims a configured URL and checks it is http(s) with a host.
func BaseURL(product, raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("%s: the address must be a URL such as https://host", product)
	}
	return raw, nil
}

// AddUser appends a user to d unless the limit is reached, and reports whether it was added.
func (d *Directory) AddUser(u User) bool {
	if len(d.Users) >= MaxUsers {
		d.Truncated = true
		return false
	}
	d.Users = append(d.Users, u)
	return true
}

// AddGroup appends a group to d unless the limit is reached.
func (d *Directory) AddGroup(g Group) bool {
	if len(d.Groups) >= MaxGroups {
		d.Truncated = true
		return false
	}
	d.Groups = append(d.Groups, g)
	return true
}
