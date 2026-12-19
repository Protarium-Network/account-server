package tokenservice

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	common_globals "github.com/PretendoNetwork/nex-protocols-common-go/v2/globals"
)

var testAESKey = []byte("0123456789abcdef0123456789abcdef")

func TestIssueTokenRoundTrip(t *testing.T) {
	const pid = uint32(1768140980)
	const titleID = uint64(0x0005000010144e00)

	encoded, err := issueToken(testAESKey, pid, titleID, 15*time.Minute)
	if err != nil {
		t.Fatalf("issueToken returned an error: %v", err)
	}

	encrypted, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("token is not valid base64: %v", err)
	}

	decoded, nexError := common_globals.DecryptToken(encrypted, testAESKey)
	if nexError != nil {
		t.Fatalf("DecryptToken rejected issued token: %v", nexError)
	}
	if decoded.TokenType != 3 || decoded.UserPID != pid || decoded.TitleID != titleID {
		t.Fatalf("unexpected token: %+v", decoded)
	}
	if decoded.ExpireTime <= uint64(time.Now().UnixMilli()) {
		t.Fatalf("issued token is already expired")
	}
}

func TestIssueServiceTokenFormat(t *testing.T) {
	issued := time.UnixMilli(1700000000000)
	expires := issued.Add(24 * time.Hour)
	token, err := issueServiceToken(testAESKey, 1768140980, 0x0005000010144e00, issued, expires)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 60 {
		t.Fatalf("expected 60-byte service token, got %d", len(raw))
	}
	if got := binary.BigEndian.Uint32(raw[:4]); got != 1768140980 {
		t.Fatalf("unexpected PID: %d", got)
	}
	if got := binary.BigEndian.Uint64(raw[4:12]); got != 0x0005000010144e00 {
		t.Fatalf("unexpected title ID: %x", got)
	}
}

func TestPasswordFromPIDIsStableAndKeyed(t *testing.T) {
	secret := []byte("this-is-a-32-byte-long-secret!!!!")
	a, ok := passwordFromPID(secret, 1768140980)
	if !ok || a == "" {
		t.Fatalf("passwordFromPID failed: ok=%v pw=%q", ok, a)
	}
	if b, _ := passwordFromPID(secret, 1768140980); a != b {
		t.Fatalf("passwordFromPID is not stable: %q != %q", a, b)
	}
	if c, _ := passwordFromPID(secret, 1); a == c {
		t.Fatalf("passwordFromPID collides across PIDs")
	}
	if _, ok := passwordFromPID([]byte("too short"), 1); ok {
		t.Fatalf("passwordFromPID accepted a short secret")
	}
}

func baseTestConfig() Config {
	upstream, _ := url.Parse("https://account.pretendo.cc")
	return Config{
		Upstream:       upstream,
		GameServers:    map[string]GameServerConfig{"1012f100": {Host: "nex.example.test", AuthPort: 25000}},
		AESKey:         testAESKey,
		PasswordSecret: []byte("this-is-a-32-byte-long-secret!!!!"),
	}
}

func TestNewRequiresClientCertificatePair(t *testing.T) {
	config := baseTestConfig()
	config.ClientCertFile = "client-cert.pem"
	if _, err := New(config); err == nil || !strings.Contains(err.Error(), "configured together") {
		t.Fatalf("expected a client certificate pair error, got %v", err)
	}
}

func TestNewRejectsBadKeyLengths(t *testing.T) {
	config := baseTestConfig()
	config.AESKey = []byte("short")
	if _, err := New(config); err == nil {
		t.Fatal("expected an AES key length error")
	}
	config = baseTestConfig()
	config.PasswordSecret = []byte("short")
	if _, err := New(config); err == nil {
		t.Fatal("expected a password secret length error")
	}
}

func TestParsePNIDProfile(t *testing.T) {
	pid, err := parsePNIDProfile([]byte(`<?xml version="1.0"?><person><user_id>tester</user_id><pid>1768140980</pid></person>`))
	if err != nil {
		t.Fatalf("parsePNIDProfile returned an error: %v", err)
	}
	if pid != 1768140980 {
		t.Fatalf("unexpected PID: %d", pid)
	}

	if _, err := parsePNIDProfile([]byte(`<?xml version="1.0"?><errors><error><code>1021</code></error></errors>`)); err == nil {
		t.Fatal("expected an error for a Pretendo error response")
	}
}

func newTestServiceWithUpstream(t *testing.T, upstreamURL string) *Service {
	t.Helper()

	parsed, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}

	cfg := baseTestConfig()
	cfg.Upstream = parsed
	cfg.GameServers = map[string]GameServerConfig{
		"1012f100": {
			Host:     "nex.example.test",
			AuthPort: 25000,
			AllowedTitles: map[string]struct{}{
				"0005000010144e00": {},
			},
		},
	}
	cfg.ServiceTokenClientIDs = map[string]struct{}{
		"client-ok": {},
	}
	cfg.TokenTTL = time.Minute
	cfg.RequestTimeout = 2 * time.Second

	svc, err := New(cfg)
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	return svc
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestNexToken_AcceptsGzipProfileAndStripsAcceptEncoding(t *testing.T) {
	var seenAccept string
	var seenEncoding string
	var seenPath string

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenAccept = r.Header.Get("Accept")
		seenEncoding = r.Header.Get("Accept-Encoding")

		xmlBody, _ := xml.Marshal(pnidProfileXML{PID: 1768140980})
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzipBytes(t, xmlBody))
	}))
	defer upstream.Close()

	svc := newTestServiceWithUpstream(t, upstream.URL)
	svc.client = upstream.Client()

	req := httptest.NewRequest(http.MethodGet, "/v1/api/provider/nex_token/@me?game_server_id=1012f100", nil)
	req.Header.Set("X-Nintendo-Title-ID", " 0x0005000010144e00 ")
	req.Header.Set("Accept-Encoding", "br, gzip")

	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body=%q)", rec.Code, rec.Body.String())
	}
	if seenPath != "/v1/api/people/@me/profile" {
		t.Fatalf("unexpected upstream path %q", seenPath)
	}
	if !strings.Contains(seenAccept, "application/xml") {
		t.Fatalf("expected XML Accept header, got %q", seenAccept)
	}
	if seenEncoding == "br, gzip" {
		t.Fatalf("expected client Accept-Encoding to be replaced by Go transport, got %q", seenEncoding)
	}

	var out nexTokenXML
	if err := xml.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal nex_token: %v", err)
	}
	if out.PID != 1768140980 {
		t.Fatalf("expected PID 1768140980, got %d", out.PID)
	}
}

func TestNexToken_InvalidProfileReturns502NotUpstream200(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not-xml-profile"))
	}))
	defer upstream.Close()

	svc := newTestServiceWithUpstream(t, upstream.URL)
	svc.client = upstream.Client()

	req := httptest.NewRequest(http.MethodGet, "/v1/api/provider/nex_token/@me?game_server_id=1012f100", nil)
	req.Header.Set("X-Nintendo-Title-ID", "0005000010144e00")

	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on invalid profile, got %d (body=%q)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "not-xml-profile") {
		t.Fatalf("upstream invalid body leaked to console: %q", rec.Body.String())
	}
}

func TestServiceToken_Forwards401ErrorBody(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("<error><code>001</code></error>"))
	}))
	defer upstream.Close()

	svc := newTestServiceWithUpstream(t, upstream.URL)
	svc.client = upstream.Client()

	req := httptest.NewRequest(http.MethodGet, "/v1/api/provider/service_token/@me?client_id=client-ok", nil)
	req.Header.Set("X-Nintendo-Title-ID", "0x0005000010144e00")

	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if rec.Body.String() != "<error><code>001</code></error>" {
		t.Fatalf("unexpected error body: %q", rec.Body.String())
	}
}

func TestFetchPNIDProfile_NetworkFailureReturns502(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	upstream.Close()

	svc := newTestServiceWithUpstream(t, upstream.URL)
	svc.client = upstream.Client()

	req := httptest.NewRequest(http.MethodGet, "/v1/api/provider/nex_token/@me?game_server_id=1012f100", nil)
	req.Header.Set("X-Nintendo-Title-ID", "0005000010144e00")

	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on network failure, got %d", rec.Code)
	}
}
