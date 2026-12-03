package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// identityAgentRegex matches the identityagent line from ssh -G output
var identityAgentRegex = regexp.MustCompile(`(?m)^identityagent\s+(.*)$`)

// Connection manages a single SSH connection to a bastion set
type Connection struct {
	setName      string
	bastions     []Bastion
	client       *ssh.Client
	currentIndex int
	mu           sync.RWMutex
	reconnecting bool
	stopCh       chan struct{}
	readyCh      chan struct{}
	readyOnce    sync.Once

	// Muxer state (see muxer.go). When the active bastion has muxer: true,
	// bc.sshMuxer caches one sshMuxer -- an SSH session whose stdio carries a
	// stream-multiplexing protocol -- so all upstream dials share one session
	// instead of opening a channel each. muxerMu guards the field; only
	// getOrCreateMuxer/dropMuxer touch it. nil when no muxer has started.
	muxerMu  sync.Mutex
	sshMuxer *sshMuxer
}

func NewConnection(setName string, bastions []Bastion) *Connection {
	return &Connection{
		setName:      setName,
		bastions:     bastions,
		currentIndex: 0,
		stopCh:       make(chan struct{}),
		readyCh:      make(chan struct{}),
	}
}

func (bc *Connection) Connect() error {
	bc.mu.Lock()
	defer bc.mu.Unlock()

	if bc.client != nil {
		return nil // Already connected
	}

	if len(bc.bastions) == 0 {
		return fmt.Errorf("no bastions available in set %s", bc.setName)
	}

	bastion := &bc.bastions[bc.currentIndex]
	client, err := connectToBastion(bastion)
	if err != nil {
		log.Printf("Failed to connect to bastion %s in set %s: %v", bastion.Name, bc.setName, err)
		return err
	}

	bc.client = client
	log.Printf("Established connection to bastion set %s via %s (%d/%d)", bc.setName, bastion.Name, bc.currentIndex+1, len(bc.bastions))

	// Signal that connection is ready (only once)
	bc.readyOnce.Do(func() { close(bc.readyCh) })

	return nil
}

func connectToBastion(bastion *Bastion) (*ssh.Client, error) {
	agentSock, err := getAgentSocket(bastion.Host)
	if err != nil {
		return nil, fmt.Errorf("failed to get SSH agent socket: %w", err)
	}
	if agentSock == "" {
		return nil, fmt.Errorf("SSH agent socket not found (check -agent flag, .ssh/config IdentityAgent, or SSH_AUTH_SOCK)")
	}

	agentConn, err := net.Dial("unix", agentSock)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to SSH agent: %w", err)
	}

	addr := net.JoinHostPort(bastion.Host, bastion.Port)
	config := bastionClientConfig(bastion, ssh.PublicKeysCallback(agent.NewClient(agentConn).Signers))

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to bastion %s: %w", bastion.Name, err)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		var negErr *ssh.AlgorithmNegotiationError
		if errors.As(err, &negErr) && negErr.What == "key exchange" {
			if bastion.WeakKex != "" {
				return nil, fmt.Errorf("bastion %s supports neither %s nor weak_kex %s: %w", bastion.Name, ssh.KeyExchangeMLKEM768X25519, bastion.WeakKex, err)
			}
			return nil, fmt.Errorf("bastion %s does not support post-quantum key exchange %s (OpenSSH 9.9 or later has it; weak_kex in the config allows a weaker one): %w", bastion.Name, ssh.KeyExchangeMLKEM768X25519, err)
		}
		return nil, fmt.Errorf("failed to establish SSH connection to bastion %s: %w", bastion.Name, err)
	}
	if kex := sshConn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange; kex != ssh.KeyExchangeMLKEM768X25519 {
		log.Printf("Warning: bastion %s uses weak key exchange %s, allowed by weak_kex; upgrade its sshd to OpenSSH 9.9 or later", bastion.Name, kex)
	}

	// Handle server-sent global requests (e.g., keepalive@openssh.com)
	go func() {
		for req := range reqs {
			if req == nil {
				return
			}
			if req.Type == "keepalive@openssh.com" {
				req.Reply(true, nil)
			} else {
				req.Reply(false, nil)
			}
		}
	}()

	client := ssh.NewClient(sshConn, chans, nil)
	log.Printf("Connected to bastion %s (%s) - host key verified", bastion.Name, addr)
	return client, nil
}

// bastionKeyExchanges returns the key exchanges mews offers to a
// bastion, in order of preference. First is the hybrid of ML-KEM-768
// and X25519, whose shared secret stays secure if either part does.
// It needs OpenSSH 9.9 or later. The bastion's weak_kex, if set, comes
// second, so that an upgraded sshd gets ML-KEM with no change to the
// config.
func bastionKeyExchanges(bastion *Bastion) []string {
	kex := []string{ssh.KeyExchangeMLKEM768X25519}
	if bastion.WeakKex != "" {
		kex = append(kex, bastion.WeakKex)
	}
	return kex
}

func bastionClientConfig(bastion *Bastion, auth ssh.AuthMethod) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		Config:            ssh.Config{KeyExchanges: bastionKeyExchanges(bastion)},
		User:              bastion.User,
		Auth:              []ssh.AuthMethod{auth},
		HostKeyCallback:   verifyHostKeyFingerprint(bastion),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           10 * time.Second,
	}
}

func verifyHostKeyFingerprint(bastion *Bastion) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		// SSH fingerprints must be in SHA256:base64 format (from ssh-keygen -lf)
		if !strings.HasPrefix(bastion.Fingerprint, "SHA256:") {
			return fmt.Errorf("bastion %s: fingerprint must be in SSH format (SHA256:base64), got: %s", bastion.Name, bastion.Fingerprint)
		}

		expectedBase64 := strings.TrimPrefix(bastion.Fingerprint, "SHA256:")
		// SHA256 is 32 bytes = 43 base64 characters (without padding)
		if len(expectedBase64) != 43 {
			return fmt.Errorf("bastion %s: invalid fingerprint length (expected 43 base64 chars, got %d)", bastion.Name, len(expectedBase64))
		}

		hash := sha256.Sum256(key.Marshal())
		calculatedBase64 := base64.RawStdEncoding.EncodeToString(hash[:])

		if calculatedBase64 != expectedBase64 {
			return fmt.Errorf("host key verification failed for %s: got SHA256:%s, expected %s", bastion.Name, calculatedBase64, bastion.Fingerprint)
		}

		log.Printf("Host key verified for bastion %s: SHA256:%s", bastion.Name, calculatedBase64)
		return nil
	}
}

func (bc *Connection) reconnect() {
	bc.mu.Lock()
	if bc.reconnecting {
		bc.mu.Unlock()
		return // Already reconnecting
	}
	bc.reconnecting = true

	// Close dead connection
	oldIndex := bc.currentIndex
	oldBastion := bc.bastions[oldIndex].Name
	if bc.client != nil {
		bc.client.Close()
		bc.client = nil
	}
	bc.mu.Unlock()
	bc.dropMuxer()

	log.Printf("Reconnecting bastion set %s (was connected to %s)...", bc.setName, oldBastion)

	// Try each bastion in order (round-robin)
	for i := 0; i < len(bc.bastions); i++ {
		// Move to next bastion in shuffled list
		bc.mu.Lock()
		bc.currentIndex = (bc.currentIndex + 1) % len(bc.bastions)
		nextIndex := bc.currentIndex
		bc.mu.Unlock()

		bastion := &bc.bastions[nextIndex]
		client, err := connectToBastion(bastion)
		if err != nil {
			log.Printf("Retry %d/%d: Failed to connect to bastion %s: %v", i+1, len(bc.bastions), bastion.Name, err)
			time.Sleep(time.Duration(1+i) * time.Second) // Exponential backoff
			continue
		}

		bc.mu.Lock()
		bc.client = client
		bc.reconnecting = false
		bc.mu.Unlock()

		log.Printf("Successfully reconnected bastion set %s to %s (%d/%d)", bc.setName, bastion.Name, nextIndex+1, len(bc.bastions))
		return
	}

	bc.mu.Lock()
	bc.reconnecting = false
	bc.mu.Unlock()

	log.Printf("Failed to reconnect bastion set %s after trying all %d bastions", bc.setName, len(bc.bastions))
}

func (bc *Connection) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	bc.mu.RLock()
	client := bc.client
	bc.mu.RUnlock()

	if client == nil {
		return nil, fmt.Errorf("no active connection to bastion set %s", bc.setName)
	}

	conn, err := client.Dial(network, addr)
	if err != nil {
		// Only trigger reconnect if the error suggests the SSH connection is dead
		// Don't reconnect for application-level errors like "connection refused" or "missing port"
		if strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "broken pipe") || strings.Contains(err.Error(), "connection reset") {
			go bc.reconnect()
		}
		return nil, fmt.Errorf("failed to dial %s via bastion set %s: %w", addr, bc.setName, err)
	}

	return conn, nil
}

func (bc *Connection) IsConnected() bool {
	bc.mu.RLock()
	defer bc.mu.RUnlock()
	return bc.client != nil
}

func (bc *Connection) WaitReady() <-chan struct{} {
	return bc.readyCh
}

func (bc *Connection) Close() {
	close(bc.stopCh)
	bc.dropMuxer()

	bc.mu.Lock()
	defer bc.mu.Unlock()

	if bc.client != nil {
		bc.client.Close()
		bc.client = nil
	}
}

// getAgentSocket resolves the SSH agent socket path for a given hostname.
// Precedence order (highest to lowest):
// 1. -agent flag (agentSocket global variable from main.go)
// 2. .ssh/config IdentityAgent setting (via ssh -G)
// 3. SSH_AUTH_SOCK environment variable
func getAgentSocket(hostname string) (string, error) {
	// 1. Check -agent flag (highest precedence)
	if agentSocket != "" {
		return agentSocket, nil
	}

	// 2. Try to get IdentityAgent from ssh -G
	identityAgent, err := getIdentityAgentFromSSHConfig(hostname)
	if err != nil {
		// If ssh -G fails, fall back to SSH_AUTH_SOCK
		log.Printf("Warning: ssh -G failed for %s: %v, falling back to SSH_AUTH_SOCK", hostname, err)
		return os.Getenv("SSH_AUTH_SOCK"), nil
	}

	// Handle special values
	if identityAgent == "" || identityAgent == "none" {
		// Not set or explicitly disabled, use SSH_AUTH_SOCK
		return os.Getenv("SSH_AUTH_SOCK"), nil
	}

	if identityAgent == "SSH_AUTH_SOCK" {
		// Explicitly set to use the environment variable
		return os.Getenv("SSH_AUTH_SOCK"), nil
	}

	// ssh -G has already expanded paths (e.g., ~ to home directory)
	// so we can use the value directly
	return identityAgent, nil
}

// getIdentityAgentFromSSHConfig uses `ssh -G` to resolve the IdentityAgent setting
// for a given hostname from .ssh/config files.
func getIdentityAgentFromSSHConfig(hostname string) (string, error) {
	cmd := exec.Command("ssh", "-G", hostname)
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("ssh -G %s failed: %w", hostname, err)
	}

	// Use regex to find `identityagent` value
	matches := identityAgentRegex.FindSubmatch(output)
	if len(matches) > 1 {
		return string(matches[1]), nil
	}

	// identityagent not found in output, return empty string
	return "", nil
}
