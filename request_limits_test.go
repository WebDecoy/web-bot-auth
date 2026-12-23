package webbotauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// unsignedClaim is a request whose signatures are garbage, one per directory.
func unsignedClaim(now time.Time, extra string, directories ...string) *http.Request {
	var agent, input, sig []string
	for i, u := range directories {
		agent = append(agent, fmt.Sprintf(`s%d="%s"`, i, u))
		input = append(input, fmt.Sprintf(`s%d=("@authority" "signature-agent";key="s%d"%s);created=%d;expires=%d;keyid="k";tag="web-bot-auth"`,
			i, i, extra, now.Unix(), now.Unix()+60))
		sig = append(sig, fmt.Sprintf(`s%d=:AAAA:`, i))
	}
	r, _ := http.NewRequest("GET", "https://site.example/", nil)
	r.Header.Set("Signature-Agent", strings.Join(agent, ", "))
	r.Header.Set("Signature-Input", strings.Join(input, ", "))
	r.Header.Set("Signature", strings.Join(sig, ", "))
	return r
}

func countingClient(fetches *atomic.Int64, serve func(*http.Request) (*http.Response, error)) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		fetches.Add(1)
		return serve(r)
	})}
}

func respond(r *http.Request, status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestSignaturesPerRequestAreBounded(t *testing.T) {
	for _, tc := range []struct{ signatures, fetches int }{{maxSignatures, maxSignatures}, {maxSignatures + 1, 0}} {
		var fetches atomic.Int64
		v := NewVerifier(WithOpenDirectories(), WithHTTPClient(countingClient(&fetches, func(r *http.Request) (*http.Response, error) {
			return respond(r, 500, "")
		})))
		var urls []string
		for i := 0; i < tc.signatures; i++ {
			urls = append(urls, fmt.Sprintf("https://victim.example/%d", i))
		}
		res := v.Verify(context.Background(), RequestFromHTTP(unsignedClaim(time.Now(), "", urls...)))
		if res.Status != StatusInvalid || int(fetches.Load()) != tc.fetches {
			t.Errorf("%d signatures: status %v, %d fetches, want invalid and %d", tc.signatures, res.Status, fetches.Load(), tc.fetches)
		}
	}
}

func TestRepeatedComponentsDoNotAmplify(t *testing.T) {
	r := unsignedClaim(time.Now(), strings.Repeat(` "x"`, 2000), "https://agent.example")
	r.Header.Set("X", strings.Repeat("a", 20<<10))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res := NewVerifier().Verify(context.Background(), RequestFromHTTP(r))
	runtime.ReadMemStats(&after)
	if res.Status != StatusInvalid {
		t.Fatalf("status %v", res.Status)
	}
	if got := (after.TotalAlloc - before.TotalAlloc) >> 20; got > 5 {
		t.Fatalf("a 28 KB request allocated %d MB", got)
	}
}

func TestDirectoryURLLengthIsBounded(t *testing.T) {
	d := directoryServing(`{"keys":[]}`, time.Now)
	const base = "https://trusted.example/"
	if _, err := d.keys(context.Background(), base+strings.Repeat("a", maxDirectoryURLBytes-len(base))); err != nil {
		t.Fatalf("a URL at the limit was refused: %v", err)
	}
	if _, err := d.keys(context.Background(), base+strings.Repeat("a", maxDirectoryURLBytes)); err == nil {
		t.Fatal("an overlong URL was fetched")
	}
}

func TestFailedFetchIsRememberedBriefly(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var fetches atomic.Int64
	status := 500
	d := newDirectoryClient(countingClient(&fetches, func(r *http.Request) (*http.Response, error) {
		return respond(r, status, `{"keys":[`+testKeyJSON+`]}`)
	}), time.Hour, 24*time.Hour, nil, true, func() time.Time { return now })
	const u = "https://agent.example/k"
	get := func(wantErr bool, wantFetches int64) {
		t.Helper()
		if _, err := d.keys(context.Background(), u); (err != nil) != wantErr {
			t.Fatalf("err = %v", err)
		}
		if fetches.Load() != wantFetches {
			t.Fatalf("%d fetches, want %d", fetches.Load(), wantFetches)
		}
	}
	get(true, 1)
	get(true, 1)
	status = 200
	now = now.Add(failureTTL)
	get(false, 2)

	// A failed refresh serves the stale keys, without retrying every request.
	status = 500
	now = now.Add(2 * time.Hour)
	get(false, 3)
	get(false, 3)

	for i := 0; i < maxRememberedFailures*2; i++ {
		now = now.Add(time.Millisecond)
		d.keys(context.Background(), fmt.Sprintf("https://agent.example/%d", i))
	}
	if got := len(d.failures); got != maxRememberedFailures {
		t.Fatalf("%d failures remembered, want %d", got, maxRememberedFailures)
	}
}

// WithCacheTTL(0, 0) means the client does its own caching.
func TestZeroTTLDoesNotRememberFailures(t *testing.T) {
	var fetches atomic.Int64
	d := newDirectoryClient(countingClient(&fetches, func(r *http.Request) (*http.Response, error) {
		return respond(r, 500, "")
	}), 0, 0, nil, true, time.Now)
	d.keys(context.Background(), "https://agent.example/k")
	d.keys(context.Background(), "https://agent.example/k")
	if fetches.Load() != 2 {
		t.Fatalf("%d fetches, want 2", fetches.Load())
	}
}

func waitForWaiters(t *testing.T, d *directoryClient, u string, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		d.mu.Lock()
		f := d.inflight[u]
		ok := (f == nil && n == 0) || (f != nil && f.waiters == n)
		d.mu.Unlock()
		if ok {
			return
		}
	}
	t.Fatalf("never saw %d waiters", n)
}

func TestConcurrentRequestsShareAFetch(t *testing.T) {
	var fetches atomic.Int64
	release := make(chan struct{})
	d := newDirectoryClient(countingClient(&fetches, func(r *http.Request) (*http.Response, error) {
		select {
		case <-release:
			return respond(r, 200, `{"keys":[`+testKeyJSON+`]}`)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}), time.Hour, time.Hour, nil, true, time.Now)
	const u = "https://agent.example/k"

	first, cancelFirst := context.WithCancel(context.Background())
	firstErr := make(chan error, 1)
	go func() { _, err := d.keys(first, u); firstErr <- err }()
	waitForWaiters(t, d, u, 1)
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keys, err := d.keys(context.Background(), u)
			if err == nil && len(keys) != 1 {
				err = fmt.Errorf("%d keys", len(keys))
			}
			errs <- err
		}()
	}
	waitForWaiters(t, d, u, 21)

	// The request that started the fetch leaving must not fail the others.
	cancelFirst()
	if err := <-firstErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request got %v", err)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if fetches.Load() != 1 {
		t.Fatalf("%d fetches, want 1", fetches.Load())
	}
}

// A client that hangs up must neither leave a fetch running nor make the
// directory look broken to the next request.
func TestAbandonedFetchIsCanceledAndNotRemembered(t *testing.T) {
	var fetches atomic.Int64
	stopped := make(chan struct{})
	d := newDirectoryClient(countingClient(&fetches, func(r *http.Request) (*http.Response, error) {
		if fetches.Load() == 1 {
			<-r.Context().Done()
			close(stopped)
			return nil, r.Context().Err()
		}
		return respond(r, 200, `{"keys":[]}`)
	}), time.Hour, time.Hour, nil, true, time.Now)
	const u = "https://agent.example/k"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.keys(ctx, u); close(done) }()
	waitForWaiters(t, d, u, 1)
	cancel()
	<-done
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the abandoned fetch kept running")
	}
	if _, err := d.keys(context.Background(), u); err != nil {
		t.Fatalf("the next request inherited the cancellation: %v", err)
	}
}

func TestPanickingTransportIsAnError(t *testing.T) {
	var fetches atomic.Int64
	d := newDirectoryClient(countingClient(&fetches, func(*http.Request) (*http.Response, error) { panic("boom") }),
		time.Hour, time.Hour, nil, true, time.Now)
	if _, err := d.keys(context.Background(), "https://agent.example/k"); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("err = %v", err)
	}
}

func TestDefaultClientBoundsConnections(t *testing.T) {
	tr := guardedHTTPClient(true).Transport.(*http.Transport)
	if tr.MaxIdleConns == 0 || tr.IdleConnTimeout == 0 {
		t.Fatalf("idle connections are unbounded: MaxIdleConns=%d IdleConnTimeout=%v", tr.MaxIdleConns, tr.IdleConnTimeout)
	}
}
