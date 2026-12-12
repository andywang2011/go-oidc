package oidc

import "fmt"

// String formats the config for logs with ClientSecret masked.
func (c Config) String() string {
	secret := ""
	if c.ClientSecret != "" {
		secret = "***"
	}
	return fmt.Sprintf("oidc.Config{ClientID:%q ClientSecret:%q Issuer:%q RedirectURI:%q Scopes:%v TenantID:%q}",
		c.ClientID, secret, c.Issuer, c.RedirectURI, c.Scopes, c.TenantID)
}

// GoString keeps %#v from leaking the secret.
func (c Config) GoString() string { return c.String() }
