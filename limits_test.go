package webbotauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/WebDecoy/web-bot-auth/httpsig"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const testKeyJSON = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`

func directoryServing(body string, now func() time.Time) *directoryClient {
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	return newDirectoryClient(hc, time.Hour, 24*time.Hour, []string{"trusted.example"}, false, now)
}

func TestDirectoryCacheIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := directoryServing(`{"keys":[`+testKeyJSON+`]}`, func() time.Time { return now })
	fetch := func(u string) {
		t.Helper()
		now = now.Add(time.Second)
		if _, err := d.keys(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	const agent = "https://trusted.example/agent"
	fetch(agent)
	d.markVerified(agent)
	for i := 0; i < maxUnverifiedDirectories*3; i++ {
		fetch(fmt.Sprintf("https://trusted.example/junk?n=%d", i))
	}
	if d.cache[agent] == nil {
		t.Fatal("unverified directories displaced a verified one")
	}
	if got, want := len(d.cache), maxUnverifiedDirectories+1; got != want {
		t.Fatalf("cache holds %d directories, want %d", got, want)
	}

	// A refresh keeps the verified standing.
	now = now.Add(2 * time.Hour)
	fetch(agent)
	if d.cache[agent].verified.IsZero() {
		t.Fatal("a refresh forgot that the directory was verified")
	}

	// Verified directories are bounded too, and one in use survives.
	for i := 0; i < maxVerifiedDirectories*2; i++ {
		u := fmt.Sprintf("https://trusted.example/signed?n=%d", i)
		fetch(u)
		d.markVerified(u)
		d.markVerified(agent)
	}
	if d.cache[agent] == nil {
		t.Fatal("a directory in use was evicted")
	}
	if got, limit := len(d.cache), maxVerifiedDirectories+maxUnverifiedDirectories; got > limit {
		t.Fatalf("cache holds %d directories, limit %d", got, limit)
	}
}

func TestOpenHostsCannotCrowdOutOthers(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := directoryServing(`{"keys":[`+testKeyJSON+`]}`, func() time.Time { return now })
	d.open = true
	verify := func(u string) {
		t.Helper()
		now = now.Add(time.Second)
		if _, err := d.keys(context.Background(), u); err != nil {
			t.Fatal(err)
		}
		d.markVerified(u)
	}
	const allowed, open = "https://trusted.example/agent", "https://open.example/agent"
	verify(allowed)
	verify(open)

	// One signer naming many spellings of its own URL.
	for i := 0; i < maxVerifiedDirectories*2; i++ {
		verify(fmt.Sprintf("https://greedy.example/k?n=%d", i))
	}
	if d.cache[open] == nil || d.cache[allowed] == nil {
		t.Fatal("one host's variants displaced another host")
	}
	if got, want := len(d.cache), maxVerifiedPerOpenHost+2; got != want {
		t.Fatalf("cache holds %d directories, want %d", got, want)
	}

	// Many hosts can use up the open group, never the allowlisted one.
	for i := 0; i < maxVerifiedDirectories*2; i++ {
		verify(fmt.Sprintf("https://h%d.example/k", i))
	}
	if d.cache[allowed] == nil {
		t.Fatal("open-mode hosts displaced an allowlisted one")
	}
	if got, want := len(d.cache), maxVerifiedDirectories+1; got != want {
		t.Fatalf("cache holds %d directories, want %d", got, want)
	}
}

func TestRejectedNonceDoesNotMarkVerified(t *testing.T) {
	v, req := signedAgainstDirectory(t)
	v.nonceCheck = func(context.Context, string, *Result) error { return errors.New("replayed") }
	if res := v.Verify(context.Background(), RequestFromHTTP(req, WithScheme("https"))); res.Status != StatusInvalid {
		t.Fatalf("status %v", res.Status)
	}
	if e := v.directories.cache[signedDirectory]; e == nil || !e.verified.IsZero() {
		t.Fatal("a rejected request marked its directory verified")
	}
}

// Verify itself must mark the directory; the cache test calls markVerified.
func TestVerifyMarksDirectoryVerified(t *testing.T) {
	v, req := signedAgainstDirectory(t)
	if res := v.Verify(context.Background(), RequestFromHTTP(req, WithScheme("https"))); res.Status != StatusVerified {
		t.Fatalf("status %v: %v", res.Status, res.Errors)
	}
	if e := v.directories.cache[signedDirectory]; e == nil || e.verified.IsZero() {
		t.Fatal("a verified signature did not mark its directory")
	}
}

const signedDirectory = "https://trusted.example/keys"

func signedAgainstDirectory(t *testing.T) (*Verifier, *http.Request) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(priv, WithSignatureAgent(signedDirectory))
	if err != nil {
		t.Fatal(err)
	}
	set, err := json.Marshal(KeySet{Keys: []JWK{signer.PublicJWK()}})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://site.example/", nil)
	if err := signer.SignRequest(req); err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(WithDirectoryAllowlist("trusted.example"))
	v.directories = directoryServing(string(set), time.Now)
	return v, req
}

func TestDirectoryKeyCountIsBounded(t *testing.T) {
	keys := func(n int) string {
		return `{"keys":[` + strings.TrimSuffix(strings.Repeat(testKeyJSON+",", n), ",") + `]}`
	}
	if _, err := directoryServing(keys(maxDirectoryKeys), time.Now).keys(context.Background(), "https://trusted.example/k"); err != nil {
		t.Fatalf("a directory at the limit was refused: %v", err)
	}
	if _, err := directoryServing(keys(maxDirectoryKeys+1), time.Now).keys(context.Background(), "https://trusted.example/k"); err == nil {
		t.Fatal("a directory over the limit was accepted")
	}
}

func TestRSAKeySizeIsBounded(t *testing.T) {
	modulus := func(bits int) []byte {
		n := make([]byte, bits/8)
		n[0], n[len(n)-1] = 0x80, 1
		return n
	}
	jwk := func(n, e []byte) *JWK {
		return &JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(n), E: base64.RawURLEncoding.EncodeToString(e)}
	}
	e := []byte{1, 0, 1}
	if _, err := jwk(modulus(httpsig.MaxRSAKeyBits), e).PublicKey(); err != nil {
		t.Fatalf("a key at the limit was refused: %v", err)
	}
	if _, err := jwk(modulus(httpsig.MaxRSAKeyBits+8), e).PublicKey(); err == nil {
		t.Fatal("an oversized RSA key was accepted")
	}
	if _, err := jwk(modulus(2048), []byte{1, 0, 0, 0, 1}).PublicKey(); err == nil {
		t.Fatal("an oversized RSA exponent was accepted")
	}
	big := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus(httpsig.MaxRSAKeyBits + 8)), E: 65537}
	err := httpsig.VerifySignature(big, httpsig.AlgRSAPSSSHA512, []byte("x"), make([]byte, big.Size()))
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("VerifySignature ran an oversized key: %v", err)
	}
}

func TestIsGlobalAddress(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "::ffff:8.8.8.8": true,
		"127.0.0.1": false, "10.0.0.1": false, "169.254.169.254": false, "0.0.0.0": false,
		"100.100.100.200": false, "0.1.2.3": false, "198.18.0.1": false, "255.255.255.255": false,
		"224.0.0.1": false, "::1": false, "fd00:ec2::254": false, "fe80::1%en0": false,
		"::ffff:10.0.0.1": false, "::10.0.0.1": false, "64:ff9b::a9fe:a9fe": false, "2002:a00:1::": false,
	} {
		if got := isGlobalAddress(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isGlobalAddress(%s) = %v, want %v", ip, got, want)
		}
	}
}
