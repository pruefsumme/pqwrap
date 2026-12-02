package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Each case: profile on pqwrap, groups offered by the client, expected result.
var profileCases = []struct {
	name    string
	profile string
	client  []tls.CurveID
	ok      bool
	want    tls.CurveID
}{
	{"hybrid accepts X25519MLKEM768", "hybrid", []tls.CurveID{tls.X25519MLKEM768}, true, tls.X25519MLKEM768},
	{"hybrid accepts SecP256r1MLKEM768", "hybrid", []tls.CurveID{tls.SecP256r1MLKEM768}, true, tls.SecP256r1MLKEM768},
	{"hybrid rejects X25519", "hybrid", []tls.CurveID{tls.X25519}, false, 0},
	{"high accepts SecP384r1MLKEM1024", "high", []tls.CurveID{tls.SecP384r1MLKEM1024}, true, tls.SecP384r1MLKEM1024},
	{"high rejects X25519MLKEM768", "high", []tls.CurveID{tls.X25519MLKEM768}, false, 0},
	{"compat allows X25519", "compat", []tls.CurveID{tls.X25519}, true, tls.X25519},
	{"pq accepts MLKEM1024", "pq", []tls.CurveID{tls.MLKEM1024}, true, tls.MLKEM1024},
}

// Each profile negotiates only its own groups
func TestProfiles(t *testing.T) {
	pki := newTestPKI(t)
	backend := echoServer(t, pki.serverConfig("backend"))

	for _, tc := range profileCases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := startProxy(t, pki, tc.profile, Backend{Address: backend, TLS: true, Name: "backend", CA: pki.caFile})
			conn, err := tls.Dial("tcp", addr, pki.clientConfig(tc.client))
			if !tc.ok {
				if err == nil {
					conn.Close()
					t.Fatal("connection accepted, should have been rejected")
				}
				return
			}
			if err != nil {
				t.Fatalf("connection rejected: %v", err)
			}
			defer conn.Close()
			if got := conn.ConnectionState().CurveID; got != tc.want {
				t.Errorf("group %v, want %v", got, tc.want)
			}
			echo(t, conn)
		})
	}
}

// The hybrid groups only exist in TLS 1.3, so TLS 1.2 is refused in every profile
func TestTLS13Only(t *testing.T) {
	pki := newTestPKI(t)
	addr, _ := startProxy(t, pki, "compat", Backend{Address: echoServer(t, nil)})

	cfg := pki.clientConfig(nil)
	cfg.MaxVersion = tls.VersionTLS12
	if conn, err := tls.Dial("tcp", addr, cfg); err == nil {
		conn.Close()
		t.Fatal("TLS 1.2 was accepted")
	}
}

// A backend with a certificate from another CA must not be accepted
func TestBadBackendCert(t *testing.T) {
	pki := newTestPKI(t)
	other := newTestPKI(t)
	backend := echoServer(t, other.serverConfig("backend"))
	addr, _ := startProxy(t, pki, "hybrid", Backend{Address: backend, TLS: true, Name: "backend", CA: pki.caFile})

	conn, err := tls.Dial("tcp", addr, pki.clientConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	conn.Write([]byte("hello"))
	if n, _ := conn.Read(make([]byte, 5)); n > 0 {
		t.Error("data got through despite a bad backend certificate")
	}
}

// A legacy client with TLS 1.2 and X25519 talks through the tunnel. Its own TLS
// arrives at the server untouched, only the hop between the pqwraps uses ML-KEM.
func TestTunnel(t *testing.T) {
	pki := newTestPKI(t)
	legacy := echoServer(t, pki.serverConfig("legacy"))
	exit, _ := startProxy(t, pki, "hybrid", Backend{Address: legacy})
	entry, logs := startTunnel(t, Remote{Address: exit, Name: "backend", CA: pki.caFile})

	cfg := pki.clientConfig([]tls.CurveID{tls.X25519})
	cfg.ServerName = "legacy"
	cfg.MaxVersion = tls.VersionTLS12
	conn, err := tls.Dial("tcp", entry, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if v := conn.ConnectionState().Version; v != tls.VersionTLS12 {
		t.Errorf("inner TLS is %s, want TLS 1.2 from the legacy server", tls.VersionName(v))
	}
	echo(t, conn)
	conn.Close() // the log line is written when the connection ends
	if line := logs.waitFor(t, `"msg":"connection"`); !strings.Contains(line, `"group":"X25519MLKEM768"`) {
		t.Errorf("tunnel hop not hybrid: %s", line)
	}
}

// Someone on the way to the exit presents a certificate of their own: the
// entry must refuse it, even though the legacy client itself checks nothing
func TestTunnelSubstitutedCert(t *testing.T) {
	pki := newTestPKI(t)
	attacker := newTestPKI(t) // valid certificate for "backend", but from another CA
	fake, _ := startProxy(t, attacker, "hybrid", Backend{Address: echoServer(t, pki.serverConfig("legacy"))})
	entry, _ := startTunnel(t, Remote{Address: fake, Name: "backend", CA: pki.caFile})

	cfg := pki.clientConfig([]tls.CurveID{tls.X25519})
	cfg.InsecureSkipVerify = true // like an ESP32 with setInsecure()
	if conn, err := tls.Dial("tcp", entry, cfg); err == nil {
		conn.Close()
		t.Fatal("tunnel accepted a substituted certificate")
	}
}

// With client_ca the exit only lets entries through that show a certificate
// from that CA (mTLS)
func TestTunnelMutualTLS(t *testing.T) {
	pki := newTestPKI(t)
	other := newTestPKI(t)
	exit, _ := startConfig(t, Config{Profile: "hybrid", Cert: pki.certFile, Key: pki.keyFile,
		ClientCA: pki.caFile, Backend: Backend{Address: echoServer(t, pki.serverConfig("legacy"))}})
	remote := Remote{Address: exit, Name: "backend", CA: pki.caFile}

	dial := func(t *testing.T, r Remote) error {
		entry, _ := startTunnel(t, r)
		cfg := pki.clientConfig(nil)
		cfg.ServerName = "legacy"
		conn, err := tls.Dial("tcp", entry, cfg)
		if err == nil {
			defer conn.Close()
			echo(t, conn)
		}
		return err
	}

	withCert := remote
	withCert.Cert, withCert.Key = pki.clientCert(t, "entry")
	if err := dial(t, withCert); err != nil {
		t.Errorf("entry with certificate rejected: %v", err)
	}
	if err := dial(t, remote); err == nil {
		t.Error("entry without certificate got through")
	}
	foreign := remote
	foreign.Cert, foreign.Key = other.clientCert(t, "intruder")
	if err := dial(t, foreign); err == nil {
		t.Error("entry with certificate from another CA got through")
	}
}

// --- helpers ---

func startProxy(t *testing.T, pki *testPKI, profile string, b Backend) (string, *logBuffer) {
	t.Helper()
	return startConfig(t, Config{Profile: profile, Cert: pki.certFile, Key: pki.keyFile, Backend: b})
}

func startConfig(t *testing.T, cfg Config) (string, *logBuffer) {
	t.Helper()
	st, err := newState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	p := &proxy{log: slog.New(slog.NewJSONHandler(logs, nil))}
	p.state.Store(st)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go p.serve(l)
	return l.Addr().String(), logs
}

// startTunnel runs a tunnel entry with one route on a free port
func startTunnel(t *testing.T, remote Remote) (string, *logBuffer) {
	t.Helper()
	listen := "127.0.0.1:0"
	st, err := newState(Config{Mode: "client", Profile: "hybrid",
		Routes: []Route{{Name: "test", Listen: listen, Remote: remote}}})
	if err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	p := &proxy{log: slog.New(slog.NewJSONHandler(logs, nil))}
	p.state.Store(st)
	if err := p.syncListeners(st); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.listeners[listen]
	t.Cleanup(func() { l.Close() })
	return l.Addr().String(), logs
}

func echoServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil {
		l = tls.NewListener(l, cfg)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

func echo(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo broken: %q %v", buf, err)
	}
}

// logBuffer collects the log lines written by the proxy
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) waitFor(t *testing.T, text string) string {
	t.Helper()
	for range 50 {
		b.mu.Lock()
		for _, line := range strings.Split(b.buf.String(), "\n") {
			if strings.Contains(line, text) {
				b.mu.Unlock()
				return line
			}
		}
		b.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no log line containing %s:\n%s", text, b.buf.String())
	return ""
}

// testPKI is a throwaway CA plus a certificate for pqwrap
type testPKI struct {
	ca                        *x509.Certificate
	caKey                     *ecdsa.PrivateKey
	pool                      *x509.CertPool
	caFile, certFile, keyFile string
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &testPKI{ca: ca, caKey: key, pool: x509.NewCertPool()}
	p.pool.AddCert(ca)

	p.caFile = writePEM(t, dir, "ca.crt", "CERTIFICATE", der)
	cert := p.serverConfig("backend").Certificates[0]
	p.certFile = writePEM(t, dir, "pqwrap.crt", "CERTIFICATE", cert.Certificate[0])
	keyDER, _ := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	p.keyFile = writePEM(t, dir, "pqwrap.key", "PRIVATE KEY", keyDER)
	return p
}

func (p *testPKI) serverConfig(name string) *tls.Config {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		panic(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// clientCert writes a client certificate from this CA and returns the files
func (p *testPKI) clientCert(t *testing.T, name string) (certFile, keyFile string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	return writePEM(t, dir, name+".crt", "CERTIFICATE", der), writePEM(t, dir, name+".key", "PRIVATE KEY", keyDER)
}

func (p *testPKI) clientConfig(groups []tls.CurveID) *tls.Config {
	return &tls.Config{RootCAs: p.pool, ServerName: "backend", CurvePreferences: groups}
}

func writePEM(t *testing.T, dir, name, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
