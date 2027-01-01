package link

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	talosx509 "github.com/siderolabs/crypto/x509"
	securityapi "github.com/siderolabs/talos/pkg/machinery/api/security"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// echo answers each line with its name before it.
func echo(t *testing.T, address, name string) string {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				lines := bufio.NewScanner(conn)
				for lines.Scan() {
					io.WriteString(conn, name+" "+lines.Text()+"\n")
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func ask(conn net.Conn, line string) (string, error) {
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, line+"\n"); err != nil {
		return "", err
	}
	answer, err := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(answer), err
}

func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if check() {
			return
		}
	}
	t.Fatal("never: " + what)
}

type accepted struct {
	sync.Mutex
	nodes map[string]string
}

func (a *accepted) get() (map[string]string, error) {
	a.Lock()
	defer a.Unlock()
	copied := map[string]string{}
	for node, hash := range a.nodes {
		copied[node] = hash
	}
	return copied, nil
}

func (a *accepted) set(node, token string) {
	a.Lock()
	defer a.Unlock()
	if token == "" {
		delete(a.nodes, node)
		return
	}
	a.nodes[node] = Hash(token)
}

type cluster struct {
	server   *Server
	accepted *accepted
	public   *httptest.Server
	egress   *httptest.Server
}

func start(t *testing.T) *cluster {
	t.Helper()
	nodes := &accepted{nodes: map[string]string{}}
	server := &Server{
		Accepted:   nodes.get,
		Kubernetes: echo(t, "127.0.0.1:0", "kubernetes"), Trust: echo(t, "127.0.0.1:0", "trust"),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	c := &cluster{server: server, accepted: nodes, public: httptest.NewTLSServer(server), egress: httptest.NewServer(server.Egress())}
	t.Cleanup(c.public.Close)
	t.Cleanup(c.egress.Close)
	go server.Enforce(t.Context(), 20*time.Millisecond)
	return c
}

func (c *cluster) join(t *testing.T, listen, token, kubelet string) {
	t.Helper()
	client := &Client{URL: c.public.URL, Token: token, Listen: listen, Kubelet: kubelet,
		HTTP: c.public.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Retry: 50 * time.Millisecond}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); client.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (c *cluster) linked(node string) bool {
	states, _ := c.server.States()
	return states[node].Linked
}

// connect asks the egress proxy for target, as the API server does.
func (c *cluster) connect(t *testing.T, target string) (net.Conn, int) {
	t.Helper()
	conn, err := net.Dial("tcp", c.egress.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return conn, response.StatusCode
}

func TestBothWays(t *testing.T) {
	c := start(t)
	c.accepted.set("one", "token-1")
	c.accepted.set("two", "token-2")
	c.join(t, "127.0.0.2", "token-1", echo(t, "127.0.0.1:0", "kubelet-1"))
	c.join(t, "127.0.0.3", "token-2", echo(t, "127.0.0.1:0", "kubelet-2"))
	eventually(t, "both linked", func() bool { return c.linked("one") && c.linked("two") })

	for address, want := range map[string]string{
		"127.0.0.2:6443": "kubernetes hi", "127.0.0.2:50001": "trust hi", "127.0.0.3:6443": "kubernetes hi",
	} {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ask(conn, "hi"); got != want {
			t.Errorf("%s answered %q (%v), want %q", address, got, err, want)
		}
		conn.Close()
	}
	for node, want := range map[string]string{"one": "kubelet-1 hi", "two": "kubelet-2 hi"} {
		conn, code := c.connect(t, node+":10250")
		if got, err := ask(conn, "hi"); code != 200 || got != want {
			t.Errorf("%s answered %d %q (%v), want %q", node, code, got, err, want)
		}
	}
	// From the cluster, nothing in a machine but its kubelet.
	for target, want := range map[string]int{"one:22": 403, "one:50000": 403, "three:10250": 502, "10.0.0.1:10250": 502} {
		if _, code := c.connect(t, target); code != want {
			t.Errorf("CONNECT %s answered %d, want %d", target, code, want)
		}
	}
}

func TestOnlyTheAccepted(t *testing.T) {
	c := start(t)
	c.accepted.set("one", "token-1")
	for _, header := range []string{"", "Bearer ", "Bearer other", "token-1", "Bearer " + Hash("token-1")} {
		request, _ := http.NewRequest(http.MethodGet, c.public.URL, nil)
		request.Header.Set("Authorization", header)
		response, err := c.public.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%q answered %d", header, response.StatusCode)
		}
	}
}

func TestRemovingCutsWhatIsOpen(t *testing.T) {
	c := start(t)
	c.accepted.set("one", "token-1")
	c.join(t, "127.0.0.4", "token-1", echo(t, "127.0.0.1:0", "kubelet"))
	eventually(t, "linked", func() bool { return c.linked("one") })
	conn, err := net.Dial("tcp", "127.0.0.4:6443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := ask(conn, "hi"); err != nil {
		t.Fatal(err)
	}
	c.accepted.set("one", "")
	eventually(t, "put out", func() bool { states, _ := c.server.States(); return len(states) == 0 })
	if got, err := ask(conn, "still?"); err == nil {
		t.Errorf("an open connection survived the removal: %q", got)
	}
	time.Sleep(300 * time.Millisecond) // Several tries of the machine's.
	if c.linked("one") {
		t.Error("the machine came back")
	}
	// The same node with a new token is another machine.
	c.accepted.set("one", "token-new")
	time.Sleep(300 * time.Millisecond)
	if c.linked("one") {
		t.Error("the old token still links")
	}
}

func TestComesBack(t *testing.T) {
	c := start(t)
	c.accepted.set("one", "token-1")
	c.join(t, "127.0.0.5", "token-1", echo(t, "127.0.0.1:0", "kubelet"))
	eventually(t, "linked", func() bool { return c.linked("one") })
	c.server.mu.Lock()
	first := c.server.sessions["one"].yamux
	c.server.mu.Unlock()
	first.Close()
	eventually(t, "linked again", func() bool {
		c.server.mu.Lock()
		defer c.server.mu.Unlock()
		current := c.server.sessions["one"]
		return current != nil && current.yamux != first
	})
}

func TestTrust(t *testing.T) {
	ca, err := talosx509.NewSelfSignedCertificateAuthority(talosx509.Organization("talos"))
	if err != nil {
		t.Fatal(err)
	}
	trust := &Trust{CA: talosx509.NewCertificateAndKeyFromCertificateAuthority(ca), Token: "secret"}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go trust.Serve(t.Context(), listener)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Crt)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: Address})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := securityapi.NewSecurityServiceClient(conn)
	// It asks to be an administrator of Talos.
	csr, _, err := talosx509.NewEd25519CSRAndIdentity(talosx509.Organization("os:admin"), talosx509.IPAddresses([]net.IP{net.ParseIP("10.0.0.9")}))
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "other"} {
		_, err := client.Certificate(metadata.AppendToOutgoingContext(t.Context(), "token", token), &securityapi.CertificateRequest{Csr: csr.X509CertificateRequestPEM})
		if status.Code(err) != codes.Unauthenticated {
			t.Errorf("token %q: %v", token, err)
		}
	}
	answer, err := client.Certificate(metadata.AppendToOutgoingContext(t.Context(), "token", "secret"), &securityapi.CertificateRequest{Csr: csr.X509CertificateRequestPEM})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := (&talosx509.PEMEncodedCertificateAndKey{Crt: answer.Crt}).GetCert()
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Subject.Organization) != 0 || cert.IsCA {
		t.Errorf("it signed %v, CA %v", cert.Subject, cert.IsCA)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Error("the certificate serves as a client's")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Errorf("it does not serve: %v", err)
	}
}

// bulk sends size bytes to whoever comes and closes at once.
func bulk(t *testing.T, size int) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.Write(make([]byte, size))
			}()
		}
	}()
	return listener.Addr().String()
}

func TestNothingIsCutShort(t *testing.T) {
	const size = 30 << 20
	c := start(t)
	c.accepted.set("one", "token-1")
	c.join(t, "127.0.0.6", "token-1", bulk(t, size))
	c.server.Kubernetes = bulk(t, size)
	eventually(t, "linked", func() bool { return c.linked("one") })
	var wait sync.WaitGroup
	for range 4 {
		wait.Go(func() {
			conn, _ := c.connect(t, "one:10250")
			if got, err := io.Copy(io.Discard, conn); got != size {
				t.Errorf("from the kubelet: %d of %d (%v)", got, size, err)
			}
		})
		wait.Go(func() {
			conn, err := net.Dial("tcp", "127.0.0.6:6443")
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if got, err := io.Copy(io.Discard, conn); got != size {
				t.Errorf("from the cluster: %d of %d (%v)", got, size, err)
			}
		})
	}
	wait.Wait()
}

// gone is a connection whose peer sent its last and closed: what it sent is still to read,
// and nothing more can be written to it.
type gone struct {
	net.Conn
	left   int
	closed bool
	mu     sync.Mutex
}

func (g *gone) Read(p []byte) (int, error) {
	time.Sleep(10 * time.Millisecond)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, net.ErrClosed
	}
	if g.left == 0 {
		return 0, io.EOF
	}
	g.left--
	return copy(p, "x"), nil
}
func (g *gone) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (g *gone) CloseWrite() error         { return nil }
func (g *gone) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	return nil
}

func TestWhatIsLeftToReadIsRead(t *testing.T) {
	near, far := net.Pipe()
	go join(far, &gone{left: 20})
	go near.Write([]byte("a last word for who has gone"))
	near.SetReadDeadline(time.Now().Add(5 * time.Second))
	if got, _ := io.ReadAll(near); len(got) != 20 {
		t.Errorf("%d of 20", len(got))
	}
}

func TestLinkDoesNotSendTokenToRedirectTarget(t *testing.T) {
	received := make(chan string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()
	c := &Client{URL: source.URL, Token: "secret", HTTP: source.Client()}
	if err := c.link(context.Background(), make(chan *yamux.Session)); err == nil {
		t.Error("expected redirect to be rejected")
	}
	select {
	case <-received:
		t.Fatal("redirect target received a request")
	default:
	}
}
