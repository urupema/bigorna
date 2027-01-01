package link

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// Server is the cluster's end. It runs beside the API server.
type Server struct {
	// Accepted gives, by node name, the hash of the token each machine links with (Hash).
	Accepted func() (map[string]string, error)
	// Kubernetes and Trust are where the API server and the certificates' service listen.
	Kubernetes, Trust string
	Log               *slog.Logger

	mu       sync.Mutex
	sessions map[string]*session
}

type session struct {
	hash  string
	yamux *yamux.Session
}

// Hash is what is kept of a machine's token.
func Hash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

// nodeOf finds whose token it is.
func (s *Server) nodeOf(token string) (string, string, error) {
	accepted, err := s.Accepted()
	if err != nil {
		return "", "", err
	}
	hash := Hash(token)
	for node, want := range accepted {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(want)) == 1 {
			return node, hash, nil
		}
	}
	return "", "", nil
}

// ServeHTTP takes the link of a machine.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	node, hash, err := s.nodeOf(token)
	switch {
	case err != nil:
		s.Log.Error("reading the machines accepted", "error", err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	case !bearer || node == "":
		http.Error(w, "not a machine of this organization", http.StatusUnauthorized)
		return
	}
	socket, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mux, err := yamux.Server(websocket.NetConn(ctx, socket, websocket.MessageBinary), yamuxConfig())
	if err != nil {
		return
	}
	defer mux.Close()
	s.add(node, &session{hash: hash, yamux: mux})
	defer s.drop(node, mux)
	s.Log.Info("machine linked", "node", node)
	for {
		stream, err := mux.Accept()
		if err != nil {
			s.Log.Info("machine unlinked", "node", node, "error", err)
			return
		}
		go s.serve(node, stream)
	}
}

func (s *Server) serve(node string, stream net.Conn) {
	service, err := readService(stream)
	address := map[byte]string{serviceKubernetes: s.Kubernetes, serviceTrust: s.Trust}[service]
	if err != nil || address == "" {
		_ = stream.Close()
		return
	}
	target, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		s.Log.Warn("a machine asked for what is not up", "node", node, "address", address, "error", err)
		_ = stream.Close()
		return
	}
	join(stream, target)
}

func (s *Server) add(node string, added *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions == nil {
		s.sessions = map[string]*session{}
	}
	if old := s.sessions[node]; old != nil {
		_ = old.yamux.Close() // The machine came back before its old connection timed out.
	}
	s.sessions[node] = added
}

func (s *Server) drop(node string, mux *yamux.Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current := s.sessions[node]; current != nil && current.yamux == mux {
		delete(s.sessions, node)
	}
}

// Enforce puts out each machine that is no longer accepted, until ctx ends.
func (s *Server) Enforce(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		accepted, err := s.Accepted()
		if err != nil {
			s.Log.Error("reading the machines accepted", "error", err)
			continue
		}
		s.mu.Lock()
		for node, current := range s.sessions {
			if accepted[node] != current.hash {
				s.Log.Info("machine put out", "node", node)
				_ = current.yamux.Close()
				delete(s.sessions, node)
			}
		}
		s.mu.Unlock()
	}
}

// State is a machine as the link sees it.
type State struct {
	Accepted bool `json:"accepted"`
	Linked   bool `json:"linked"`
}

// States gives every machine accepted or linked: one in neither is out.
func (s *Server) States() (map[string]State, error) {
	accepted, err := s.Accepted()
	if err != nil {
		return nil, err
	}
	states := map[string]State{}
	for node := range accepted {
		states[node] = State{Accepted: true}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for node := range s.sessions {
		state := states[node]
		state.Linked = true
		states[node] = state
	}
	return states, nil
}

// Egress is the HTTP CONNECT proxy the API server reaches the nodes by (its egress
// selector). It names them by their node name, since two machines behind two NATs may have
// one address, and reaches nothing in them but the kubelet.
func (s *Server) Egress() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT", http.StatusMethodNotAllowed)
			return
		}
		node, port, err := net.SplitHostPort(r.Host)
		if err != nil || port != kubeletPort {
			http.Error(w, "only a node's kubelet", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		current := s.sessions[node]
		s.mu.Unlock()
		if current == nil {
			http.Error(w, "the machine is not linked", http.StatusBadGateway)
			return
		}
		stream, err := open(current.yamux, serviceKubelet)
		if err != nil {
			http.Error(w, "the machine does not answer", http.StatusBadGateway)
			return
		}
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = stream.Close()
			return
		}
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil || buffered.Reader.Buffered() > 0 {
			_ = stream.Close()
			_ = conn.Close()
			return
		}
		join(conn, stream)
	})
}
