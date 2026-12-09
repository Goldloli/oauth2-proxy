package cookies

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
)

// ownCookieNameRegex matches the cookies OAuth2 Proxy writes: the session
// cookie, its split parts (`<name>_<n>`), and the CSRF cookie
// (`<name>_csrf`, or `<name>_<state substring>_csrf` with CSRFPerRequest).
// The session cookie part matches the expression the cookie session store uses
// to clear split cookies.
func ownCookieNameRegex(name string) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`^%s(_\d+)?$|^%s(_[^=]+)?_csrf$`,
		regexp.QuoteMeta(name), regexp.QuoteMeta(name)))
}

// UpstreamCookieHeader builds the Cookie header that a front proxy can forward
// to the backend after a successful auth check. It keeps the application's own
// cookies and empties the values of the cookies OAuth2 Proxy itself sets, so
// the backend cannot read or replay the session or CSRF cookies.
//
// The second return value is false when the request carried no cookies; in
// that case the header should be omitted rather than sent empty.
func UpstreamCookieHeader(req *http.Request, opts *options.Cookie) (string, bool) {
	requestCookies := req.Cookies()
	if len(requestCookies) == 0 {
		return "", false
	}

	ownCookieName := ownCookieNameRegex(opts.Name)
	header := make([]string, 0, len(requestCookies))
	for _, cookie := range requestCookies {
		if ownCookieName.MatchString(cookie.Name) {
			// Keep the name with an empty value: RFC 6265 requires at least one
			// name=value pair, and dropping the pair entirely would let a stale
			// cookie of the same name reach the backend from the browser.
			header = append(header, cookie.Name+"=")
			continue
		}
		header = append(header, cookie.String())
	}

	return strings.Join(header, "; "), true
}
