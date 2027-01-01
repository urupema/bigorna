package link

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// Client is the machine's end.
type Client struct {
	// URL is the organization's link, and Token what the machine was given with its keys.
	URL, Token string
	// Listen is the address the cluster is reached at on this machine, and Kubelet the
	// kubelet's.
	Listen, Kubelet string
	HTTP            *http.Client
	Log             *slog.Logger
	// Retry is how long to wait for the next try.
	Retry time.Duration
}

// Run keeps the machine linked until ctx ends.
func (c *Client) Run(ctx context.Context) error {
	current := make(chan *yamux.Session)
	for port, service := range map[string]byte{kubernetesPort: serviceKubernetes, trustPort: serviceTrust} {
		listener, err := c.listen(ctx, net.JoinHostPort(c.Listen, port))
		if err != nil {
			return err
		}
		context.AfterFunc(ctx, func() { _ = listener.Close() })
		go c.forward(ctx, listener, service, current)
	}
	for ctx.Err() == nil {
		if err := c.link(ctx, current); err != nil && ctx.Err() == nil {
			c.Log.Warn("not linked", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(c.Retry):
		}
	}
	return ctx.Err()
}

// listen waits for the address, which Talos sets as this starts.
func (c *Client) listen(ctx context.Context, address string) (net.Listener, error) {
	for {
		listener, err := net.Listen("tcp", address)
		if err == nil {
			return listener, nil
		}
		c.Log.Warn("waiting for the address", "address", address, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.Retry):
		}
	}
}

func (c *Client) link(ctx context.Context, current chan<- *yamux.Session) error {
	dialing, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// A redirected handshake must never disclose the machine's bearer token.
	base := c.HTTP
	if base == nil {
		base = http.DefaultClient
	}
	cli := *base
	cli.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	socket, response, err := websocket.Dial(dialing, c.URL, &websocket.DialOptions{
		HTTPClient: &cli,
		HTTPHeader: http.Header{"Authorization": {"Bearer " + c.Token}},
	})
	if err != nil {
		if response != nil {
			return fmt.Errorf("the cluster answered %s", response.Status)
		}
		return err
	}
	socketCtx, end := context.WithCancel(ctx)
	defer end()
	session, err := yamux.Client(websocket.NetConn(socketCtx, socket, websocket.MessageBinary), yamuxConfig())
	if err != nil {
		return err
	}
	defer session.Close()
	c.Log.Info("linked")
	go func() {
		for {
			stream, err := session.Accept()
			if err != nil {
				return
			}
			go c.serve(stream)
		}
	}()
	for {
		select {
		case current <- session: // To a connection that waits for one.
		case <-session.CloseChan():
			return errors.New("the link ended")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *Client) serve(stream net.Conn) {
	service, err := readService(stream)
	if err != nil || service != serviceKubelet {
		_ = stream.Close()
		return
	}
	kubelet, err := net.DialTimeout("tcp", c.Kubelet, 5*time.Second)
	if err != nil {
		_ = stream.Close()
		return
	}
	join(stream, kubelet)
}

func (c *Client) forward(ctx context.Context, listener net.Listener, service byte, current <-chan *yamux.Session) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			select {
			case session := <-current:
				stream, err := open(session, service)
				if err != nil {
					_ = conn.Close()
					return
				}
				join(conn, stream)
			case <-time.After(20 * time.Second):
				_ = conn.Close()
			case <-ctx.Done():
				_ = conn.Close()
			}
		}()
	}
}
