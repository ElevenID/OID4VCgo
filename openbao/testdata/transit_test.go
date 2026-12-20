package transit_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/idfoundry/oid4vcgo/openbao"
	"github.com/idfoundry/oid4vcgo/sealing/sealingtest"
	api "github.com/openbao/openbao/api/v2"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// startBao creates an isolated TLS listener and never reads an operator token.
func startBao(t *testing.T) (*api.Client, func()) {
	t.Helper()
	dir := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	addr := listener.Addr().String()
	check(t, listener.Close())
	root := rand.Text()
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	cmd := exec.CommandContext(ctx, "bao", "server", "-dev", "-dev-tls", "-dev-no-store-token",
		"-dev-tls-cert-dir="+dir, "-dev-listen-address="+addr)
	cmd.Env = []string{"HOME=" + dir, "BAO_DEV_ROOT_TOKEN_ID=" + root}
	check(t, cmd.Start())
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	shutdown := func() { stop(); <-done }
	t.Cleanup(shutdown)

	ca := filepath.Join(dir, "vault-ca.pem")
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		select {
		case <-done:
			t.Fatal("OpenBao dev server exited during startup")
		case <-time.After(75 * time.Millisecond):
		}
		if _, err := os.Stat(ca); err != nil {
			continue
		}
		cfg := api.DefaultConfig()
		cfg.Address, cfg.MaxRetries, cfg.Timeout = "https://"+addr, 0, 3*time.Second
		check(t, cfg.ConfigureTLS(&api.TLSConfig{CACert: ca}))
		client, err := api.NewClient(cfg)
		check(t, err)
		client.SetToken(root)
		if health, err := client.Sys().Health(); err == nil && health.Initialized && !health.Sealed {
			check(t, client.Sys().Mount("transit", &api.MountInput{Type: "transit"}))
			return client, shutdown
		}
	}
	t.Fatal("OpenBao dev server did not become ready")
	return nil, nil
}

func restricted(t *testing.T, admin *api.Client, name, policy string) *api.Client {
	t.Helper()
	check(t, admin.Sys().PutPolicy(name, policy))
	token, err := admin.Auth().Token().Create(&api.TokenCreateRequest{
		Policies: []string{name}, NoDefaultPolicy: true, TTL: "2m",
	})
	check(t, err)
	client, err := admin.Clone()
	check(t, err)
	client.SetToken(token.Auth.ClientToken)
	return client
}

func writer(client *api.Client) openbao.WriteFunc {
	return func(ctx context.Context, path string, data map[string]any) (map[string]any, error) {
		secret, err := client.Logical().WriteWithContext(ctx, path, data)
		if err != nil {
			return nil, err
		}
		if secret == nil {
			return nil, errors.New("missing Transit response")
		}
		return secret.Data, nil
	}
}

func TestTransitSealer(t *testing.T) {
	admin, shutdown := startBao(t)
	_, err := admin.Logical().Write("transit/keys/records", map[string]any{"type": "aes256-gcm96"})
	check(t, err)
	const policy = `path "transit/encrypt/records" { capabilities = ["update"] }
path "transit/decrypt/records" { capabilities = ["update"] }`
	client := restricted(t, admin, "application", policy)
	s, err := openbao.NewSealer(writer(client), "transit", "records")
	check(t, err)
	sealingtest.TestSealerContract(t, s)
	ad := []byte{0, 255}
	before, err := s.Seal([]byte("record"), ad)
	check(t, err)
	if _, err := client.Logical().Write("transit/keys/records/rotate", nil); err == nil {
		t.Fatal("application should not be able to rotate keys")
	}
	_, err = admin.Logical().Write("transit/keys/records/rotate", nil)
	check(t, err)
	after, err := s.Seal(nil, ad)
	check(t, err)
	if !strings.HasPrefix(string(before), "vault:v1:") || !strings.HasPrefix(string(after), "vault:v2:") {
		t.Fatal("unexpected key versions")
	}
	for ciphertext, want := range map[string]string{string(before): "record", string(after): ""} {
		got, err := s.Open([]byte(ciphertext), ad)
		check(t, err)
		if string(got) != want {
			t.Fatal("round trip across rotation failed")
		}
	}
	refuse := func(t *testing.T) {
		if out, err := s.Seal([]byte("record"), ad); err == nil || out != nil {
			t.Error("seal should have failed")
		}
		if out, err := s.Open(before, ad); err == nil || out != nil {
			t.Error("open should have failed")
		}
	}
	token := client.Token()
	client.ClearToken()
	t.Run("Unauthenticated", refuse)
	client.SetToken(token)
	check(t, admin.Sys().PutPolicy("application", `path "transit/*" { capabilities = ["deny"] }`))
	t.Run("Denied", refuse)
	check(t, admin.Sys().PutPolicy("application", policy))
	_, err = s.Open(before, ad)
	check(t, err)
	shutdown()
	t.Run("Offline", refuse)
}
