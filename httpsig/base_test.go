package httpsig

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestSignatureBaseRefusesRepetition(t *testing.T) {
	req := &Request{Method: "GET", Scheme: "https", Authority: "site.example", Path: "/",
		Header: http.Header{"X-A": {"1"}, "X-D": {`a=1, b=2`}}}
	distinct := func(n int) string {
		var ids []string
		for i := 0; i < n; i++ {
			req.Header.Set(fmt.Sprintf("H%d", i), "v")
			ids = append(ids, fmt.Sprintf(`"h%d"`, i))
		}
		return strings.Join(ids, " ")
	}
	for components, ok := range map[string]bool{
		`"@authority" "x-a"`:          true,
		`"x-d";key="a" "x-d";key="b"`: true,
		distinct(maxComponents):       true,
		distinct(maxComponents + 1):   false,
		`"x-a" "x-a"`:                 false,
		`"x-a" "X-A"`:                 false,
		`"x-d";key="a" "x-d";key="a"`: false,
		`"x-d";key="b";key="a"`:       false,
		`"@authority" "@authority"`:   false,
	} {
		m, err := ParseSignatureInput([]string{"s=(" + components + ");created=1"})
		if err == nil {
			_, err = SignatureBase(req, &m[0])
		}
		if (err == nil) != ok {
			t.Errorf("%.60s: err = %v, want ok = %v", components, err, ok)
		}
	}
}
