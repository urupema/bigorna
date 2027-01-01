// Package link carries everything between a machine and its organization's cluster over one
// HTTPS connection the machine opens, so that it works from behind a laboratory's NAT, and
// so that refusing that connection is all it takes to put a machine out.
//
// Inside it, each stream keeps its own TLS from end to end: whoever terminates the HTTPS on
// the way (the Gateway) sees none of it.
package link

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// Address is what the cluster's API server answers to on every machine: node-link listens on
// it there. It is of a range nobody routes (RFC 2544), and pods reach it too, as the
// endpoint of the kubernetes service.
const Address = "198.18.77.1"

// Path is where the link is under the Gateway's host.
const Path = "/link"

// The services a stream may ask for, in its first byte.
const (
	serviceKubernetes byte = 'k' // The API server, from the machine.
	serviceTrust      byte = 't' // The certificates of Talos's API, from the machine.
	serviceKubelet    byte = 'n' // The kubelet, from the API server: logs, exec, metrics.
)

const (
	kubernetesPort = "6443"
	trustPort      = "50001"
	kubeletPort    = "10250"
)

func yamuxConfig() *yamux.Config {
	config := yamux.DefaultConfig()
	config.KeepAliveInterval = 15 * time.Second
	config.ConnectionWriteTimeout = 20 * time.Second
	config.LogOutput = io.Discard
	return config
}

// join copies both ways until each has ended. A way that ends, even because whoever it
// writes to has gone, leaves the other alone: there may be an answer still to read.
func join(a, b net.Conn) {
	var wait sync.WaitGroup
	one := func(to, from net.Conn) {
		_, _ = io.Copy(to, from)
		if half, ok := to.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
			return
		}
		_ = to.Close() // Of yamux, whose streams close one way at a time.
	}
	wait.Go(func() { one(a, b) })
	wait.Go(func() { one(b, a) })
	wait.Wait()
	_ = a.Close()
	_ = b.Close()
}

func readService(conn net.Conn) (byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	var service [1]byte
	_, err := io.ReadFull(conn, service[:])
	return service[0], err
}

func open(session *yamux.Session, service byte) (net.Conn, error) {
	stream, err := session.Open()
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write([]byte{service}); err != nil {
		return nil, errors.Join(err, stream.Close())
	}
	return stream, nil
}
