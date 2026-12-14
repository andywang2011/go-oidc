package oidc

import (
	"fmt"
	"net"
	"net/url"
)

// requireSecureURL checks that raw is an absolute https URL without user info.
// http is accepted for loopback hosts only, so tests with httptest keep working
// while a discovery document can never point the client secret, an
// authorization code or a key fetch at a cleartext endpoint.
func requireSecureURL(raw, what string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("oidc: %s %q is not an absolute URL", what, raw)
	}
	ip := net.ParseIP(u.Hostname())
	loopback := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback) {
		return nil, fmt.Errorf("oidc: %s %q must use https", what, raw)
	}
	return u, nil
}
