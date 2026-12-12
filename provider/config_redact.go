package provider

import (
	"fmt"
	"reflect"
	"strings"
)

// redactConfig renders a config struct with every secret field masked. A field
// is secret when its name contains "Secret" or "PrivateKey".
func redactConfig(v any) string {
	rv := reflect.ValueOf(v)
	rt := rv.Type()
	var b strings.Builder
	b.WriteString(rt.Name())
	b.WriteByte('{')
	for i := 0; i < rt.NumField(); i++ {
		if i > 0 {
			b.WriteByte(' ')
		}
		name := rt.Field(i).Name
		val := rv.Field(i).Interface()
		if s, ok := val.(string); ok && s != "" && (strings.Contains(name, "Secret") || strings.Contains(name, "PrivateKey")) {
			val = "***"
		}
		fmt.Fprintf(&b, "%s:%v", name, val)
	}
	b.WriteByte('}')
	return b.String()
}

// String formats the config for logs with secrets masked.
func (c OAuthConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c OAuthConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c FacebookConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c FacebookConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c MicrosoftConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c MicrosoftConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c AppleConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c AppleConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c WeChatConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c WeChatConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c WeComConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c WeComConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c XConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c XConfig) GoString() string { return c.String() }

// String formats the config for logs with secrets masked.
func (c OIDCConfig) String() string { return redactConfig(c) }

// GoString keeps %#v from leaking secrets.
func (c OIDCConfig) GoString() string { return c.String() }
