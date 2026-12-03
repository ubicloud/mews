package main

// These tests run connectToBastion against a real OpenSSH sshd found
// on PATH, which must be OpenSSH 9.9 or later for
// mlkem768x25519-sha256. mise.toml installs one from conda-forge.
// Without a suitable sshd the tests skip, unless the CI environment
// variable is set, in which case they fail.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// findSSHD returns the absolute path of an sshd that supports ML-KEM.
// sshd must be started with an absolute path.
func findSSHD(t *testing.T) string {
	t.Helper()
	unavailable := t.Skipf
	if os.Getenv("CI") != "" {
		unavailable = t.Fatalf
	}
	path, err := exec.LookPath("sshd")
	if err != nil {
		unavailable("sshd is not on PATH (run under mise): %v", err)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	// Ask the ssh client which key exchanges the build supports. Prefer
	// the ssh next to sshd, where mise and conda put it. Otherwise use
	// ssh on PATH, since distributions put ssh in /usr/bin and sshd in
	// /usr/sbin.
	sshPath := filepath.Join(filepath.Dir(path), "ssh")
	if _, err := os.Stat(sshPath); err != nil {
		sshPath = "ssh"
	}
	out, err := exec.Command(sshPath, "-Q", "kex").Output()
	if err != nil || !strings.Contains(string(out), ssh.KeyExchangeMLKEM768X25519+"\n") {
		unavailable("OpenSSH at %s does not support %s, need 9.9 or later (run under mise)", path, ssh.KeyExchangeMLKEM768X25519)
	}
	return path
}

// lockedBuffer collects sshd's log output from its goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startSSHD starts sshd on a free loopback port. kexAlgorithms is the
// sshd KexAlgorithms value, or "" for the OpenSSH default. It returns
// the port, the host key fingerprint and sshd's log.
func startSSHD(t *testing.T, sshdPath, dir, authorizedKey, kexAlgorithms string) (string, string, *lockedBuffer) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostPEM, err := ssh.MarshalPrivateKey(hostPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKeyPath := filepath.Join(dir, "ssh_host_ed25519_key")
	if err := os.WriteFile(hostKeyPath, pem.EncodeToMemory(hostPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	authorizedKeysPath := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authorizedKeysPath, []byte(authorizedKey), 0o600); err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()

	config := fmt.Sprintf(`ListenAddress 127.0.0.1:%s
HostKey %s
AuthorizedKeysFile %s
PidFile none
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowTcpForwarding yes
LogLevel DEBUG1
`, port, hostKeyPath, authorizedKeysPath)
	if kexAlgorithms != "" {
		config += "KexAlgorithms " + kexAlgorithms + "\n"
	}
	configPath := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	log := &lockedBuffer{}
	cmd := exec.Command(sshdPath, "-D", "-e", "-f", configPath)
	cmd.Stdout = log
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		cmd.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("sshd log:\n%s", log.String())
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		select {
		case err := <-exited:
			exited <- err // for the cleanup
			t.Fatalf("sshd exited: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshd did not listen on port %s: %v", port, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return port, ssh.FingerprintSHA256(hostSigner.PublicKey()), log
}

// startAgent serves an in-process SSH agent with one ed25519 key and
// points the -agent flag at it. It returns the key's authorized_keys line.
func startAgent(t *testing.T, dir string) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				agent.ServeAgent(keyring, c)
			}()
		}
	}()
	t.Cleanup(func() { l.Close() })

	original := agentSocket
	agentSocket = sock
	t.Cleanup(func() { agentSocket = original })

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

func TestIntegrationOpenSSHKex(t *testing.T) {
	sshdPath := findSSHD(t)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	classical := "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"
	tests := []struct {
		name          string
		kexAlgorithms string
		weakKex       string
		wantKex       string // "" for a refused connection
	}{
		{"OpenSSH default kex", "", "", ssh.KeyExchangeMLKEM768X25519},
		{"sshd offers only ML-KEM", ssh.KeyExchangeMLKEM768X25519, "", ssh.KeyExchangeMLKEM768X25519},
		{"sshd offers only classical kex", classical, "", ""},
		{"weak_kex with OpenSSH default kex", "", ssh.KeyExchangeCurve25519, ssh.KeyExchangeMLKEM768X25519},
		{"weak_kex with classical kex", classical, ssh.KeyExchangeCurve25519, ssh.KeyExchangeCurve25519},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Use a short directory name, since unix socket paths are
			// limited in length.
			dir, err := os.MkdirTemp("", "mews-it-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })

			authorizedKey := startAgent(t, dir)
			port, fingerprint, sshdLog := startSSHD(t, sshdPath, dir, authorizedKey, tt.kexAlgorithms)

			bastion := &Bastion{
				Name:        "it-bastion",
				Host:        "127.0.0.1",
				Port:        port,
				User:        u.Username,
				Fingerprint: fingerprint,
				WeakKex:     tt.weakKex,
			}
			client, err := connectToBastion(bastion)
			if tt.wantKex == "" {
				if err == nil {
					client.Close()
					t.Fatal("connected to sshd without ML-KEM, want failure")
				}
				if !strings.Contains(err.Error(), "does not support post-quantum key exchange") {
					t.Fatalf("error = %v, want post-quantum key exchange failure", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("connectToBastion: %v", err)
			}
			defer client.Close()

			// sshd logs the negotiated kex at LogLevel DEBUG1.
			want := "kex: algorithm: " + tt.wantKex
			if !strings.Contains(sshdLog.String(), want) {
				t.Fatalf("sshd log does not contain %q", want)
			}

			// Check that the connection carries traffic: open a
			// direct-tcpip channel through sshd to a local listener.
			echo, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer echo.Close()
			go func() {
				c, err := echo.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.Write([]byte("hello"))
			}()
			c, err := client.Dial("tcp", echo.Addr().String())
			if err != nil {
				t.Fatalf("direct-tcpip through sshd: %v", err)
			}
			defer c.Close()
			buf := make([]byte, 5)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Read(buf); err != nil || string(buf) != "hello" {
				t.Fatalf("read through tunnel = %q, %v; want \"hello\"", buf, err)
			}
		})
	}
}
