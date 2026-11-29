package provider

// OAuthConfig is the common credential block for OAuth/OIDC providers.
type OAuthConfig struct {
	Enabled      bool
	ClientID     string
	ClientSecret string
	Callback     string
}

// Valid reports whether the config is enabled with minimum credentials.
func (c OAuthConfig) Valid() bool {
	return c.Enabled && c.ClientID != "" && c.ClientSecret != "" && c.Callback != ""
}

// GoogleConfig configures Google OIDC sign-in.
type GoogleConfig = OAuthConfig

// GitHubConfig configures GitHub OAuth2 sign-in.
type GitHubConfig = OAuthConfig

// WeiboConfig configures Sina Weibo OAuth2 sign-in.
type WeiboConfig = OAuthConfig

// FacebookConfig configures Facebook Login.
type FacebookConfig struct {
	Enabled     bool
	AppID       string
	AppSecret   string
	Callback    string
	GraphAPIVer string
}

// Valid reports whether Facebook is enabled with minimum credentials.
func (c FacebookConfig) Valid() bool {
	return c.Enabled && c.AppID != "" && c.AppSecret != "" && c.Callback != ""
}

// MicrosoftConfig configures Microsoft Entra ID / Azure AD OIDC.
type MicrosoftConfig struct {
	Enabled      bool
	ClientID     string
	ClientSecret string
	Tenant       string
	Callback     string
}

// Valid reports whether Microsoft is enabled with minimum credentials.
func (c MicrosoftConfig) Valid() bool {
	return c.Enabled && c.ClientID != "" && c.ClientSecret != "" && c.Callback != ""
}

// AppleConfig configures Sign in with Apple.
type AppleConfig struct {
	Enabled    bool
	ClientID   string
	BundleIDs  []string
	TeamID     string
	KeyID      string
	PrivateKey string
	Callback   string
}

// AudienceIDs returns unique client ids accepted for id_token aud validation.
func (c AppleConfig) AudienceIDs() []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, 1+len(c.BundleIDs))
	for _, id := range append([]string{c.ClientID}, c.BundleIDs...) {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// Valid reports whether Apple is enabled with minimum credentials.
func (c AppleConfig) Valid() bool {
	return c.Enabled && c.ClientID != "" && c.TeamID != "" && c.KeyID != "" && c.PrivateKey != "" && c.Callback != ""
}

// WeChatConfig configures WeChat open-platform website sign-in.
type WeChatConfig struct {
	Enabled   bool
	AppID     string
	AppSecret string
	Callback  string
}

// Valid reports whether WeChat is enabled with minimum credentials.
func (c WeChatConfig) Valid() bool {
	return c.Enabled && c.AppID != "" && c.AppSecret != "" && c.Callback != ""
}

// WeComConfig configures WeCom CorpApp QR login.
type WeComConfig struct {
	Enabled  bool
	CorpID   string
	AgentID  string
	Secret   string
	Callback string
}

// Valid reports whether WeCom is enabled with minimum credentials.
func (c WeComConfig) Valid() bool {
	return c.Enabled && c.CorpID != "" && c.AgentID != "" && c.Secret != "" && c.Callback != ""
}

// XConfig configures X (Twitter) OAuth2 PKCE sign-in.
type XConfig struct {
	Enabled      bool
	ClientID     string
	ClientSecret string
	Callback     string
}

// Valid reports whether X is enabled with minimum credentials.
func (c XConfig) Valid() bool {
	return c.Enabled && c.ClientID != "" && c.Callback != ""
}

// OIDCConfig is a generic OIDC provider row (issuer-based), used by oidcgeneric
// and runtime ConfigSource fingerprints.
type OIDCConfig struct {
	Enabled      bool
	ClientID     string
	ClientSecret string
	Issuer       string
	Tenant       string
	Callback     string
	Callbacks    map[string]string
}
