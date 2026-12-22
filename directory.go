package webbotauth

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Key directories are fetched from URLs supplied by the *request under
// verification*, so the client treats every fetch as an SSRF vector: https
// only, an optional host allowlist, a guarded dialer that refuses non-global
// addresses, capped response size, and no redirects.

const (
	defaultCacheTTL     = 1 * time.Hour
	defaultStaleTTL     = 24 * time.Hour
	defaultFetchTimeout = 10 * time.Second
	maxDirectoryBytes   = 1 << 20 // 1 MiB

	// The URL is chosen by whoever sends the request, so what one Verifier
	// remembers is bounded in both directions: directories held, and keys
	// per directory.
	maxVerifiedDirectories   = 256 // each for allowlisted and open hosts
	maxVerifiedPerOpenHost   = 8
	maxUnverifiedDirectories = 64
	maxDirectoryKeys         = 128
)

type directoryClient struct {
	hc        *http.Client
	ttl       time.Duration
	staleTTL  time.Duration
	allowlist []string // empty + open=false → all directory fetches refused
	open      bool
	now       func() time.Time

	mu    sync.Mutex
	cache map[string]*directoryEntry
}

type directoryEntry struct {
	keys    []resolvedKey
	fetched time.Time
	// verified is when a signature last verified against keys; zero if never.
	verified    time.Time
	host        string
	allowlisted bool
}

func newDirectoryClient(hc *http.Client, ttl, staleTTL time.Duration, allowlist []string, open bool, now func() time.Time) *directoryClient {
	if hc == nil {
		hc = guardedHTTPClient(open)
	}
	return &directoryClient{
		hc:        hc,
		ttl:       ttl,
		staleTTL:  staleTTL,
		allowlist: allowlist,
		open:      open,
		now:       now,
		cache:     make(map[string]*directoryEntry),
	}
}

// guardedHTTPClient builds the default fetch client. In open mode the dialer
// refuses loopback, private, link-local, and unspecified addresses so a
// hostile Signature-Agent URI cannot point the verifier at internal
// infrastructure.
func guardedHTTPClient(open bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if open {
		dialer.Control = func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("webbotauth: cannot parse dial address %q", host)
			}
			if !isGlobalAddress(ip) {
				return fmt.Errorf("webbotauth: refusing to dial non-global address %s", ip)
			}
			return nil
		}
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: defaultFetchTimeout}
}

// nonGlobalPrefixes are special-purpose ranges the netip predicates do not
// cover. The IPv6 entries can carry an embedded IPv4 address, so they would
// otherwise be a way around the IPv4 checks.
var nonGlobalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT, some cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func isGlobalAddress(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range nonGlobalPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func (d *directoryClient) permitted(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("webbotauth: invalid directory URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("webbotauth: directory URL %q is not https", rawURL)
	}
	host := strings.ToLower(u.Hostname())
	if d.open || d.allowlisted(host) {
		return nil
	}
	return fmt.Errorf("webbotauth: directory host %q is not on the allowlist", host)
}

func (d *directoryClient) allowlisted(host string) bool {
	for _, allowed := range d.allowlist {
		allowed = strings.ToLower(allowed)
		if host == allowed || (strings.HasPrefix(allowed, ".") && strings.HasSuffix(host, allowed)) {
			return true
		}
	}
	return false
}

func (d *directoryClient) keys(ctx context.Context, rawURL string) ([]resolvedKey, error) {
	if err := d.permitted(rawURL); err != nil {
		return nil, err
	}
	now := d.now()

	d.mu.Lock()
	entry := d.cache[rawURL]
	if entry != nil && now.Sub(entry.fetched) < d.ttl {
		keys := entry.keys
		d.mu.Unlock()
		return keys, nil
	}
	d.mu.Unlock()

	keys, err := d.fetch(ctx, rawURL)
	if err != nil {
		// Serve stale on fetch failure, bounded by staleTTL.
		d.mu.Lock()
		defer d.mu.Unlock()
		if entry != nil && now.Sub(entry.fetched) < d.staleTTL {
			return entry.keys, nil
		}
		return nil, err
	}

	d.mu.Lock()
	d.storeLocked(rawURL, &directoryEntry{keys: keys, fetched: now})
	d.mu.Unlock()
	return keys, nil
}

// storeLocked caches a fetched directory. A directory no signature has verified
// against only competes with others like it, so requests that prove nothing
// cannot displace the keys of agents that have. Caller holds d.mu.
func (d *directoryClient) storeLocked(rawURL string, entry *directoryEntry) {
	if u, err := url.Parse(rawURL); err == nil {
		entry.host = strings.ToLower(u.Hostname())
		entry.allowlisted = d.allowlisted(entry.host)
	}
	if held := d.cache[rawURL]; held != nil {
		entry.verified = held.verified
	} else {
		d.makeRoomLocked(maxUnverifiedDirectories, func(e *directoryEntry) bool { return e.verified.IsZero() })
	}
	d.cache[rawURL] = entry
}

// markVerified records that a request passed every check against rawURL's keys.
//
// Hosts on the operator's allowlist and hosts anyone may name (open mode) are
// held separately, and one open-mode host holds only a few entries. Otherwise a
// single signer could fill the cache with spellings of its own URL.
func (d *directoryClient) markVerified(rawURL string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	entry := d.cache[rawURL]
	if entry == nil {
		return
	}
	if entry.verified.IsZero() {
		if !entry.allowlisted {
			d.makeRoomLocked(maxVerifiedPerOpenHost, func(e *directoryEntry) bool {
				return !e.verified.IsZero() && !e.allowlisted && e.host == entry.host
			})
		}
		d.makeRoomLocked(maxVerifiedDirectories, func(e *directoryEntry) bool {
			return !e.verified.IsZero() && e.allowlisted == entry.allowlisted
		})
	}
	entry.verified = d.now()
}

// makeRoomLocked drops the longest-unused entry of a group that is full.
// Caller holds d.mu.
func (d *directoryClient) makeRoomLocked(limit int, inGroup func(*directoryEntry) bool) {
	count, oldest := 0, ""
	var oldestAt time.Time
	for u, e := range d.cache {
		if !inGroup(e) {
			continue
		}
		at := e.verified
		if at.IsZero() {
			at = e.fetched
		}
		if count++; count == 1 || at.Before(oldestAt) {
			oldest, oldestAt = u, at
		}
	}
	if count >= limit {
		delete(d.cache, oldest)
	}
}

func (d *directoryClient) fetch(ctx context.Context, rawURL string) ([]resolvedKey, error) {
	current := rawURL
	{
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			return nil, fmt.Errorf("webbotauth: directory request: %w", err)
		}
		req.Header.Set("Accept", "application/http-message-signatures-directory+json, application/jwk-set+json, application/json")

		// Draft 01 §5.5: anything but 200 is a discovery failure, and a
		// verifier MUST NOT follow redirects. The fetched URL is the agent's
		// identifier, so following one would attribute keys to a URL the
		// agent never named.
		hc := *d.hc
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

		resp, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("webbotauth: directory fetch %q: %w", current, err)
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			resp.Body.Close()
			return nil, fmt.Errorf("webbotauth: directory %q redirected (%d); redirects are not followed", current, resp.StatusCode)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("webbotauth: directory %q returned %d", current, resp.StatusCode)
		}
		if err := checkDirectoryContentType(resp.Header.Get("Content-Type")); err != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("webbotauth: directory %q: %w", current, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectoryBytes+1))
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("webbotauth: reading directory %q: %w", current, err)
		}
		if int64(len(body)) > maxDirectoryBytes {
			return nil, fmt.Errorf("webbotauth: directory %q exceeds %d bytes", current, maxDirectoryBytes)
		}
		set, err := ParseKeySet(body)
		if err != nil {
			return nil, err
		}
		if len(set.Keys) > maxDirectoryKeys {
			return nil, fmt.Errorf("webbotauth: directory %q has more than %d keys", current, maxDirectoryKeys)
		}
		return set.resolve(), nil
	}
}

// directoryContentTypes are the media types a key directory may arrive as.
//
// draft-meunier-webbotauth-httpsig-protocol-02 §5.5.1 requires the well-known
// directory to be served as application/http-message-signatures-directory+json.
// The other two are accepted because they are what this client asks for in its
// Accept header and what deployments predating the registration actually send;
// refusing them would fail against live directories to enforce a MUST that
// binds the server, not us.
var directoryContentTypes = map[string]bool{
	"application/http-message-signatures-directory+json": true,
	"application/jwk-set+json":                           true,
	"application/json":                                   true,
}

// checkDirectoryContentType rejects a response that is plainly not a directory.
//
// Without this the client parsed whatever came back and only failed if the
// bytes were not JSON. A captive portal, an SSO interstitial or an error page
// that happens to be JSON would be read as a key set, and the verifier would
// then report "no key matching keyid" — a statement about the operator's
// directory, when the truth was that we never reached one.
//
// An absent Content-Type is allowed. It is a server omission rather than a
// wrong answer, and the JWKS parse still has to succeed.
func checkDirectoryContentType(header string) error {
	if strings.TrimSpace(header) == "" {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(header)
	if err != nil {
		return fmt.Errorf("unparseable Content-Type %q", header)
	}
	if !directoryContentTypes[strings.ToLower(mediaType)] {
		return fmt.Errorf("Content-Type %q is not a key directory", mediaType)
	}
	return nil
}
