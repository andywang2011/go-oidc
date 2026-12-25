package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxBodyBytes caps provider response bodies to guard against hostile payloads.
const maxBodyBytes = 1 << 20

// httpJSON executes req through doer and decodes a successful JSON body into out
// (when non-nil) and into a generic map returned as raw. A non-2xx status is an error.
func httpJSON(doer Doer, req *http.Request, out any) (map[string]any, error) {
	resp, err := resolveDoer(doer).Do(req)
	if err != nil {
		return nil, redactTransportError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return nil, redactTransportError(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &httpStatusError{status: resp.StatusCode, host: req.URL.Host}
	}
	raw := map[string]any{}
	_ = json.Unmarshal(body, &raw)
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return nil, fmt.Errorf("provider: decode response: %w", err)
		}
	}
	return raw, nil
}

// getJSON performs a GET request with an optional bearer token and decodes JSON.
func getJSON(ctx context.Context, doer Doer, rawURL, bearer string, out any) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return httpJSON(doer, req, out)
}

// postFormJSON performs a POST with a form body and decodes a JSON response.
func postFormJSON(ctx context.Context, doer Doer, rawURL string, form url.Values, header http.Header, out any) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	return httpJSON(doer, req, out)
}

// httpStatusError reports a response outside the 2xx range.
type httpStatusError struct {
	status int
	host   string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("provider: http status %d host %s", e.status, e.host)
}

// redactTransportError drops url.Error.URL so an app secret in the query cannot
// leave the process through logs. The host and the underlying error remain.
func redactTransportError(err error) error {
	var uerr *url.Error
	if !errors.As(err, &uerr) {
		return err
	}
	host := ""
	if u, perr := url.Parse(uerr.URL); perr == nil {
		host = u.Host
	}
	return fmt.Errorf("provider: %s %s: %w", uerr.Op, host, uerr.Err)
}
