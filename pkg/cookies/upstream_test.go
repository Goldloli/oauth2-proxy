package cookies

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
)

func requestWithCookies(t *testing.T, cookies []*http.Cookie) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/oauth2/auth", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	return req
}

func TestUpstreamCookieHeaderEmptiesOwnCookies(t *testing.T) {
	opts := &options.Cookie{Name: "_oauth2_proxy"}
	req := requestWithCookies(t, []*http.Cookie{
		{Name: "_oauth2_proxy", Value: "session"},
		{Name: "_oauth2_proxy_csrf", Value: "csrf"},
		{Name: "app_session", Value: "abc"},
	})

	header, ok := UpstreamCookieHeader(req, opts)
	if !ok {
		t.Fatal("expected a header for a request that carries cookies")
	}
	want := "_oauth2_proxy=; _oauth2_proxy_csrf=; app_session=abc"
	if header != want {
		t.Fatalf("header = %q, want %q", header, want)
	}
}

func TestUpstreamCookieHeaderEmptiesSplitSessionCookies(t *testing.T) {
	opts := &options.Cookie{Name: "_oauth2_proxy"}
	req := requestWithCookies(t, []*http.Cookie{
		{Name: "_oauth2_proxy_0", Value: "part0"},
		{Name: "_oauth2_proxy_1", Value: "part1"},
		{Name: "app_session", Value: "abc"},
	})

	header, ok := UpstreamCookieHeader(req, opts)
	if !ok {
		t.Fatal("expected a header for a request that carries cookies")
	}
	want := "_oauth2_proxy_0=; _oauth2_proxy_1=; app_session=abc"
	if header != want {
		t.Fatalf("header = %q, want %q", header, want)
	}
}

func TestUpstreamCookieHeaderEmptiesPerRequestCSRFCookies(t *testing.T) {
	opts := &options.Cookie{Name: "_oauth2_proxy", CSRFPerRequest: true}
	req := requestWithCookies(t, []*http.Cookie{
		{Name: "_oauth2_proxy_abcdefgh_csrf", Value: "csrf"},
		{Name: "app_session", Value: "abc"},
	})

	header, ok := UpstreamCookieHeader(req, opts)
	if !ok {
		t.Fatal("expected a header for a request that carries cookies")
	}
	want := "_oauth2_proxy_abcdefgh_csrf=; app_session=abc"
	if header != want {
		t.Fatalf("header = %q, want %q", header, want)
	}
}

func TestUpstreamCookieHeaderKeepsUnrelatedCookiesWithSimilarNames(t *testing.T) {
	opts := &options.Cookie{Name: "_oauth2_proxy"}
	req := requestWithCookies(t, []*http.Cookie{
		{Name: "_oauth2_proxy_backup", Value: "keep"},
		{Name: "_oauth2_proxy_csrf_backup", Value: "keep"},
	})

	header, ok := UpstreamCookieHeader(req, opts)
	if !ok {
		t.Fatal("expected a header for a request that carries cookies")
	}
	want := "_oauth2_proxy_backup=keep; _oauth2_proxy_csrf_backup=keep"
	if header != want {
		t.Fatalf("header = %q, want %q", header, want)
	}
}

func TestUpstreamCookieHeaderOmitsHeaderWithoutCookies(t *testing.T) {
	opts := &options.Cookie{Name: "_oauth2_proxy"}

	header, ok := UpstreamCookieHeader(requestWithCookies(t, nil), opts)
	if ok {
		t.Fatal("expected no header for a request without cookies")
	}
	if header != "" {
		t.Fatalf("header = %q, want empty", header)
	}
}
