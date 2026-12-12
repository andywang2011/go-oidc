package provider

import (
	"fmt"
	"strings"
	"testing"
)

func TestProviderConfigsMaskSecrets(t *testing.T) {
	const s = "SUPER-SECRET-VALUE"
	cases := []any{
		OAuthConfig{ClientID: "id", ClientSecret: s},
		FacebookConfig{AppID: "id", AppSecret: s},
		MicrosoftConfig{ClientID: "id", ClientSecret: s},
		AppleConfig{ClientID: "id", PrivateKey: s},
		WeChatConfig{AppID: "id", AppSecret: s},
		WeComConfig{CorpID: "id", Secret: s},
		XConfig{ClientID: "id", ClientSecret: s},
		OIDCConfig{ClientID: "id", ClientSecret: s},
	}
	for _, c := range cases {
		for _, out := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c)} {
			if strings.Contains(out, s) {
				t.Fatalf("%T leaked a secret: %s", c, out)
			}
			if !strings.Contains(out, "id") {
				t.Fatalf("%T lost its public fields: %s", c, out)
			}
		}
	}
}
