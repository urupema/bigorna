package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Disk is a disk Talos can be installed on, as the person picks it. The serial number and
// the WWID name it; Path does not, since the kernel finds the disks in any order.
type Disk struct {
	Path      string `json:"path"`
	Model     string `json:"model"`
	Serial    string `json:"serial"`
	WWID      string `json:"wwid"`
	Transport string `json:"transport"`
	Size      uint64 `json:"size"`
}

// Machine is what the machine says of itself before it proves anything: enough for the
// person to recognize it, and nothing to trust.
type Machine struct {
	Manufacturer string `json:"manufacturer"`
	Product      string `json:"product"`
	Serial       string `json:"serial"`
	UUID         string `json:"uuid"`
	Disks        []Disk `json:"disks"`
}

type registration struct {
	// ID is a secret between this boot and the server; the code is what the person types.
	ID   string `json:"id"`
	Code string `json:"code"`
}

type challenge struct {
	// Nonce is empty until the person confirms the machine.
	Nonce []byte `json:"nonce"`
}

// sealedConfig is the configuration encrypted with AES-256-GCM, and its key sealed to the
// TPM of the proof.
type sealedConfig struct {
	CredentialBlob  []byte `json:"credentialBlob"`
	EncryptedSecret []byte `json:"encryptedSecret"`
	Nonce           []byte `json:"nonce"`
	Ciphertext      []byte `json:"ciphertext"`
}

// refusal is an answer of the server that ends this code: expired, or the proof refused.
type refusal struct {
	status int
	detail string
}

func (r *refusal) Error() string { return r.detail }

// enroller holds what the steps need from the machine, so that they are tested without one.
type enroller struct {
	url      string
	http     *http.Client
	interval time.Duration
	show     func(screen)
	quote    func(nonce []byte) (*QuoteResult, error)
	activate func(credentialBlob, encryptedSecret []byte) ([]byte, error)
	apply    func(ctx context.Context, config []byte) error
}

// checkURL refuses anything but HTTPS: the code and the disks cross the owner's network.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("ENROLL_URL must be an https URL")
	}
	return nil
}

func (e *enroller) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(e.url, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// Enrollment data must stay at the configured HTTPS endpoint.
	cli := *e.http
	cli.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	rsp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer rsp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(rsp.Body, 1<<20))
	if err != nil {
		return err
	}
	switch {
	case rsp.StatusCode == http.StatusOK:
		return json.Unmarshal(data, out)
	case rsp.StatusCode >= 400 && rsp.StatusCode < 500 && rsp.StatusCode != http.StatusTooManyRequests:
		var problem struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(data, &problem)
		if problem.Detail == "" {
			problem.Detail = "o Forja recusou o pedido"
		}
		return &refusal{status: rsp.StatusCode, detail: printable(problem.Detail)}
	default:
		return fmt.Errorf("the server answered %d", rsp.StatusCode)
	}
}

// retry repeats a call until the server answers it: a network that comes and goes does not
// cost the person the code.
func (e *enroller) retry(ctx context.Context, path string, in, out any) error {
	for {
		err := e.post(ctx, path, in, out)
		var refused *refusal
		if err == nil || errors.As(err, &refused) || ctx.Err() != nil {
			return err
		}
		logf("%s: %v", path, err)
		if err := wait(ctx, e.interval); err != nil {
			return err
		}
	}
}

// run takes the machine from the code to the configuration applied, once.
func (e *enroller) run(ctx context.Context, machine Machine) error {
	if len(machine.Disks) == 0 {
		return errors.New("nenhum disco foi encontrado além do pendrive")
	}
	connecting := say("Falando com o Forja", "Se esta mensagem não sumir, confira o cabo de rede e a internet.")
	connecting.record = record(machine)
	e.show(connecting)
	var reg registration
	if err := e.retry(ctx, "/codes", machine, &reg); err != nil {
		return err
	}
	e.show(codeScreen(machine, reg.Code, site(e.url)))

	var ch challenge
	for len(ch.Nonce) == 0 {
		if err := wait(ctx, e.interval); err != nil {
			return err
		}
		if err := e.retry(ctx, "/challenge", map[string]string{"id": reg.ID}, &ch); err != nil {
			return err
		}
	}

	e.show(provingScreen(machine))
	quote, err := e.quote(ch.Nonce)
	if err != nil {
		return fmt.Errorf("o TPM não respondeu: %w", err)
	}
	var sealed sealedConfig
	if err := e.retry(ctx, "/proof", map[string]any{"id": reg.ID, "quote": quote}, &sealed); err != nil {
		return err
	}
	// The first sealed answer is an activation challenge, not cluster credentials.
	key, err := e.activate(sealed.CredentialBlob, sealed.EncryptedSecret)
	if err != nil {
		return fmt.Errorf("o TPM não abriu a configuração: %w", err)
	}
	activation, err := open(key, sealed, reg.ID)
	if err != nil {
		return fmt.Errorf("a ativação não abriu: %w", err)
	}
	if len(activation) != 32 {
		return errors.New("a ativação tem tamanho inválido")
	}
	if err := e.retry(ctx, "/activation", map[string]any{"id": reg.ID, "activation": hex.EncodeToString(activation)}, &sealed); err != nil {
		return err
	}
	key, err = e.activate(sealed.CredentialBlob, sealed.EncryptedSecret)
	if err != nil {
		return fmt.Errorf("o TPM não abriu a configuração: %w", err)
	}
	config, err := open(key, sealed, reg.ID)
	if err != nil {
		return fmt.Errorf("a configuração não abriu: %w", err)
	}
	if err := e.apply(ctx, config); err != nil {
		return fmt.Errorf("o Talos recusou a configuração: %w", err)
	}
	installing := say("Máquina comprovada. Instalando no disco escolhido", "Não desligue a máquina. Quando ela reiniciar, tire o pendrive.")
	installing.record = record(machine)
	e.show(installing)
	return nil
}

// open decrypts the configuration, bound to the ID of this boot.
func open(key []byte, sealed sealedConfig, id string) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("the key is not 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed.Nonce) != gcm.NonceSize() {
		return nil, errors.New("the nonce has the wrong size")
	}
	return gcm.Open(nil, sealed.Nonce, sealed.Ciphertext, []byte(id))
}

func wait(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
