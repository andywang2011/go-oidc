package oidc

import (
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/andywang2011/go-httplib"
)

const (
	// DefaultHTTPTimeout is the timeout of the HTTP client used when Config.HTTPClient is nil.
	DefaultHTTPTimeout = 10 * time.Second

	// maxResponseBytes caps discovery and JWKS response bodies (4 MiB).
	maxResponseBytes = 4 << 20
)

// HTTPDoer performs HTTP requests; *http.Client satisfies this interface.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// defaultHTTPClient is shared by clients that do not configure HTTPClient.
// It is never mutated after init.
//
// Discovery documents and JWKS URIs come from the remote issuer, so the default
// client is SSRF-safe: it refuses loopback, private, link-local and cloud
// metadata addresses (checked again at dial time against DNS rebinding), caps
// redirects, and ignores proxy environment variables. A client supplied through
// Config.HTTPClient is used as is and gets none of these protections.
var defaultHTTPClient HTTPDoer = httplib.NewSafeClient(httplib.SafeConfig{}, httplib.WithTimeout(DefaultHTTPTimeout))

func resolveHTTPClient(c HTTPDoer) HTTPDoer {
	if c != nil {
		return c
	}
	return defaultHTTPClient
}

// readLimited reads at most limit bytes and fails when the body is larger.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response body exceeds %d bytes", limit)
	}
	return data, nil
}
