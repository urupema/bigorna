package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testMachine = Machine{Serial: "SN-1", Disks: []Disk{{Model: "Disk", Serial: "D-1", Size: 2e12}}}

func seal(t *testing.T, key []byte, id, config string) sealedConfig {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return sealedConfig{CredentialBlob: []byte("blob"), EncryptedSecret: []byte("secret"), Nonce: nonce, Ciphertext: gcm.Seal(nil, nonce, []byte(config), []byte(id))}
}

func newEnroller(t *testing.T, handler http.HandlerFunc, key []byte) (*enroller, *[]string, *string) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	var shown []string
	var applied string
	return &enroller{
		url:      server.URL,
		http:     server.Client(),
		interval: time.Millisecond,
		show:     func(lines ...string) { shown = append(shown, strings.Join(lines, "\n")) },
		quote:    func(nonce []byte) (*QuoteResult, error) { return &QuoteResult{Attest: nonce}, nil },
		activate: func(blob, secret []byte) ([]byte, error) { return key, nil },
		apply:    func(_ context.Context, config []byte) error { applied = string(config); return nil },
	}, &shown, &applied
}

func TestTheConfigurationComesOnlyAfterTheProofOfTheChallenge(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	var calls []string
	polls := 0
	e, shown, applied := newEnroller(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		var body struct {
			ID         string      `json:"id"`
			Activation string      `json:"activation"`
			Disks      []Disk      `json:"disks"`
			Quote      QuoteResult `json:"quote"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/codes":
			if len(body.Disks) != 1 || body.Disks[0].Serial != "D-1" {
				t.Errorf("the disks did not reach the server: %+v", body.Disks)
			}
			json.NewEncoder(w).Encode(registration{ID: "id-1", Code: "ABCD-EFGH"})
		case "/challenge":
			polls++
			switch polls {
			case 1:
				json.NewEncoder(w).Encode(challenge{})
			case 2:
				w.WriteHeader(http.StatusBadGateway) // the code survives it
			default:
				json.NewEncoder(w).Encode(challenge{Nonce: []byte("nonce")})
			}
		case "/activation":
			if body.ID != "id-1" || body.Activation != hex.EncodeToString([]byte(strings.Repeat("a", 32))) {
				t.Errorf("invalid activation: %+v", body)
			}
			json.NewEncoder(w).Encode(seal(t, key, "id-1", "the configuration"))
		case "/proof":
			if string(body.Quote.Attest) != "nonce" || body.ID != "id-1" {
				t.Errorf("the proof is not of the challenge: %+v", body)
			}
			json.NewEncoder(w).Encode(seal(t, key, "id-1", strings.Repeat("a", 32)))
		}
	}, key)

	if err := e.run(context.Background(), testMachine); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, " "); got != "/codes /challenge /challenge /challenge /proof /activation" {
		t.Errorf("calls: %s", got)
	}
	if *applied != "the configuration" {
		t.Errorf("applied %q", *applied)
	}
	if !strings.Contains((*shown)[1], "ABCD-EFGH") || !strings.Contains((*shown)[1], "série D-1") {
		t.Errorf("the screen of the code: %q", (*shown)[1])
	}
}

func TestARefusedProofAppliesNothing(t *testing.T) {
	e, _, applied := newEnroller(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/codes":
			json.NewEncoder(w).Encode(registration{ID: "id-1", Code: "ABCD-EFGH"})
		case "/challenge":
			json.NewEncoder(w).Encode(challenge{Nonce: []byte("nonce")})
		case "/proof":
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]string{"detail": "o Secure Boot está \x1b[2Jdesligado"})
		}
	}, nil)

	err := e.run(context.Background(), testMachine)
	var refused *refusal
	if !errors.As(err, &refused) || refused.detail != "o Secure Boot está [2Jdesligado" {
		t.Errorf("err = %v", err)
	}
	if *applied != "" {
		t.Errorf("applied %q", *applied)
	}
}

func TestAnExpiredCodeEndsTheRun(t *testing.T) {
	e, _, _ := newEnroller(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/codes" {
			json.NewEncoder(w).Encode(registration{ID: "id-1", Code: "ABCD-EFGH"})
			return
		}
		w.WriteHeader(http.StatusGone)
	}, nil)
	var refused *refusal
	if err := e.run(context.Background(), testMachine); !errors.As(err, &refused) || refused.status != http.StatusGone {
		t.Errorf("err = %v", err)
	}
}

func TestAConfigurationOfAnotherBootDoesNotOpen(t *testing.T) {
	key := make([]byte, 32)
	sealed := seal(t, key, "id-1", "the configuration")
	if _, err := open(key, sealed, "id-2"); err == nil {
		t.Error("it opened with another boot's ID")
	}
	sealed.Ciphertext[0] ^= 1
	if _, err := open(key, sealed, "id-1"); err == nil {
		t.Error("it opened after being altered")
	}
}

func TestAMachineWithoutDisksAsksForNoCode(t *testing.T) {
	e, _, _ := newEnroller(t, func(http.ResponseWriter, *http.Request) { t.Error("the server was called") }, nil)
	if err := e.run(context.Background(), Machine{}); err == nil {
		t.Error("no error")
	}
}

func TestOnlyHTTPS(t *testing.T) {
	for url, ok := range map[string]bool{"https://forja.example/enroll": true, "http://forja.example": false, "": false, "https://": false} {
		if err := checkURL(url); (err == nil) != ok {
			t.Errorf("checkURL(%q) = %v", url, err)
		}
	}
}

func TestDiskScreenIncludesWWID(t *testing.T) {
	lines := codeScreen(Machine{Disks: []Disk{{Model: "Disk", WWID: "wwid-1", Size: 1e9}}}, "code")
	if !strings.Contains(strings.Join(lines, "\n"), "WWID wwid-1") {
		t.Fatal("the disk's WWID is missing")
	}
}

func TestPostRejectsRedirects(t *testing.T) {
	received := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- struct{}{}
	}))
	defer target.Close()
	e, _, _ := newEnroller(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}, nil)
	var out registration
	if err := e.post(context.Background(), "/codes", testMachine, &out); err == nil {
		t.Error("expected redirect to be rejected")
	}
	select {
	case <-received:
		t.Fatal("redirect target received enrollment data")
	default:
	}
}
