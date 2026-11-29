package provider

// Provider family keys. Identities sharing (family, link_key) merge onto one
// account, so WeChat website + mini program logins (same open-platform unionid)
// resolve to a single subject.
const (
	FamilyWeChat    = "wechat"
	FamilyWeCom     = "wecom"
	FamilyAlipay    = "alipay"
	FamilyApple     = "apple"
	FamilyFacebook  = "facebook"
	FamilyGoogle    = "google"
	FamilyMicrosoft = "microsoft"
	FamilyGitHub    = "github"
	FamilyWeibo     = "weibo"
	FamilyX         = "x"
)

// Additional provider registry keys.
const (
	NameWeChatMiniApp = "wechat_miniapp"
	NameAlipayMiniApp = "alipay_miniapp"
	NameFacebook      = "facebook"
)

// IsOIDCEmailProvider reports whether the provider requires a verified email
// (WeChat / WeCom scan login bind by subject and do not require email).
func IsOIDCEmailProvider(name string) bool {
	switch name {
	case NameWeChat, NameWeCom, NameWeChatMiniApp, NameAlipayMiniApp:
		return false
	default:
		return true
	}
}
