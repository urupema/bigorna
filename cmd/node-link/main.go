// Command node-link keeps a machine linked to its organization's cluster. It is a Talos
// extension service of the Urupema's installer; LINK_URL and LINK_TOKEN come in the machine's
// configuration.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/urupema/bigorna/link"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	address, err := url.Parse(os.Getenv("LINK_URL"))
	if err != nil || address.Scheme != "https" || address.Host == "" || os.Getenv("LINK_TOKEN") == "" {
		fmt.Fprintln(os.Stderr, "node-link: LINK_URL must be an https URL, and LINK_TOKEN set")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	client := &link.Client{
		URL: address.String(), Token: os.Getenv("LINK_TOKEN"),
		Listen: link.Address, Kubelet: "127.0.0.1:10250",
		HTTP: http.DefaultClient, Log: log, Retry: 3 * time.Second,
	}
	if err := client.Run(ctx); err != nil && ctx.Err() == nil {
		log.Error("node-link ended", "error", err)
		os.Exit(1)
	}
}
