package pairclient_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/pair-transport/go/pairclient"
)

func TestDevicePolicyFailClosedAndMissingHelperDegradation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Missing helper socket degrades cleanly to ErrNotSupported.
	missingClient := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath: filepath.Join(dir, "missing.sock"),
	})
	if err := missingClient.CheckAvailable(); !errors.Is(err, pairclient.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported for missing socket, got %v", err)
	}

	// Valid JSONC policy parses cleanly.
	validPath := filepath.Join(dir, "device-policy.jsonc")
	validContent := `{
		// Local policy
		"remote_pairing_enabled": true,
		/* OAP scopes only */
		"allowed_scopes": ["oap_operator", "oap_worker"],
		"relay_urls": ["https://eu1.relay.example.com/"]
	}`
	if err := os.WriteFile(validPath, []byte(validContent), 0o644); err != nil {
		t.Fatalf("write valid policy: %v", err)
	}
	policy, err := pairclient.LoadRequiredDevicePolicy(validPath)
	if err != nil {
		t.Fatalf("expected valid policy, got err: %v", err)
	}
	if !policy.RemotePairingEnabled {
		t.Fatal("expected RemotePairingEnabled=true")
	}

	// Group-writable policy fails closed.
	if err := os.Chmod(validPath, 0o664); err != nil {
		t.Fatalf("chmod 0664: %v", err)
	}
	p, err := pairclient.LoadOptionalDevicePolicy(validPath)
	if err == nil || p.RemotePairingEnabled {
		t.Fatalf("expected fail-closed on group-writable policy, got policy=%+v err=%v", p, err)
	}
	if err := os.Chmod(validPath, 0o644); err != nil {
		t.Fatalf("restore 0644: %v", err)
	}

	// Symlink policy fails closed.
	linkPath := filepath.Join(dir, "link-policy.jsonc")
	if err := os.Symlink(validPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	p, err = pairclient.LoadOptionalDevicePolicy(linkPath)
	if err == nil || p.RemotePairingEnabled {
		t.Fatalf("expected fail-closed on symlink policy, got policy=%+v err=%v", p, err)
	}

	// Wrong type fails closed.
	badPath := filepath.Join(dir, "bad.jsonc")
	if err := os.WriteFile(badPath, []byte(`{"remote_pairing_enabled": "yes"}`), 0o644); err != nil {
		t.Fatalf("write bad policy: %v", err)
	}
	p, err = pairclient.LoadOptionalDevicePolicy(badPath)
	if err == nil || p.RemotePairingEnabled {
		t.Fatalf("expected fail-closed on invalid type, got policy=%+v err=%v", p, err)
	}

	// Unknown grant scope fails closed.
	badScopePath := filepath.Join(dir, "bad-scope.jsonc")
	if err := os.WriteFile(badScopePath, []byte(`{"remote_pairing_enabled": true, "allowed_scopes": ["root_admin"]}`), 0o644); err != nil {
		t.Fatalf("write bad scope policy: %v", err)
	}
	p, err = pairclient.LoadOptionalDevicePolicy(badScopePath)
	if err == nil || p.RemotePairingEnabled {
		t.Fatalf("expected fail-closed on unknown scope, got policy=%+v err=%v", p, err)
	}

	// Missing required remote_pairing_enabled fails closed.
	emptyPath := filepath.Join(dir, "empty.jsonc")
	if err := os.WriteFile(emptyPath, []byte(`{}`), 0o644); err != nil {
		t.Fatalf("write empty policy: %v", err)
	}
	p, err = pairclient.LoadOptionalDevicePolicy(emptyPath)
	if err == nil || p.RemotePairingEnabled {
		t.Fatalf("expected fail-closed on missing remote_pairing_enabled, got policy=%+v err=%v", p, err)
	}

	// Disabled policy blocks CheckAvailable with ErrPolicyDisabled.
	disabledPath := filepath.Join(dir, "disabled.jsonc")
	if err := os.WriteFile(disabledPath, []byte(`{"remote_pairing_enabled": false}`), 0o644); err != nil {
		t.Fatalf("write disabled policy: %v", err)
	}
	disabledClient := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath: filepath.Join(dir, "missing.sock"),
		PolicyPath: disabledPath,
	})
	if err := disabledClient.CheckAvailable(); !errors.Is(err, pairclient.ErrPolicyDisabled) {
		t.Fatalf("expected ErrPolicyDisabled, got %v", err)
	}
}

func TestParsePairAddr(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		addr       string
		defaultSvc string
		wantPeer   string
		wantSvc    string
		wantErr    bool
	}{
		{
			name:       "pair scheme with service",
			addr:       "pair://abcd1234/oap-http",
			defaultSvc: "fallback",
			wantPeer:   "abcd1234",
			wantSvc:    "oap-http",
		},
		{
			name:       "http transport host:port uses default service",
			addr:       "abcd1234:80",
			defaultSvc: "oap-http",
			wantPeer:   "abcd1234",
			wantSvc:    "oap-http",
		},
		{
			name:       "slash form",
			addr:       "abcd1234/oap-worker",
			defaultSvc: "",
			wantPeer:   "abcd1234",
			wantSvc:    "oap-worker",
		},
		{
			name:       "missing service errors",
			addr:       "abcd1234",
			defaultSvc: "",
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			peer, svc, err := pairclient.ParsePairAddr(tc.addr, tc.defaultSvc)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.addr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if peer != tc.wantPeer || svc != tc.wantSvc {
				t.Fatalf("got (%q, %q), want (%q, %q)", peer, svc, tc.wantPeer, tc.wantSvc)
			}
		})
	}
}

// Test 6: End-to-end Go pairclient (CGO_ENABLED=0) <-> pair-helper <-> pair-relay <-> pair-helper
// loopback HTTP and RFC 6455 WebSocket stream test!
func TestEndToEndGoPairClientThroughHelperAndRelay(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	relayBin := findBinary(t, repoRoot, "pair-relay")
	helperBin := findBinary(t, repoRoot, "pair-net-helper")
	if relayBin == "" || helperBin == "" {
		t.Fatalf("pair-relay (%q) and pair-net-helper (%q) binaries must be built before running E2E test", relayBin, helperBin)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. Start two real local Go HTTP + RFC 6455 WebSocket loopback target servers so we can verify
	// both initial dialing and live in-place `service.retarget` over the PQ relay.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"ok","via":"pair-transport","backend":"A"}`)
		case "/ws/worker":
			handleTestWebSocketEcho(t, w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	backendB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"ok","via":"pair-transport","backend":"B"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer backendB.Close()
	backendBAddr := strings.TrimPrefix(backendB.URL, "http://")

	tmp := t.TempDir()

	// 2. Mint an Ed25519 signing key for rat_v1 tokens and spawn local `pair-relay` (strict PQ + v3).
	signerPub, signerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate rat_v1 signer key: %v", err)
	}
	certDerPath := filepath.Join(tmp, "relay.der")

	relayCmd := exec.CommandContext(
		ctx,
		relayBin,
		"--dev-localhost",
		"--dev-cert-out", certDerPath,
		"--region", "local",
		"--token-key", "testkid:"+hex.EncodeToString(signerPub),
		"--print-ready-json",
	)
	relayReady := startProcessAndReadReady(t, relayCmd)
	relayURL := relayReady["relay_url"]
	if relayURL == "" {
		t.Fatalf("relay ready banner missing relay_url: %+v", relayReady)
	}

	// 3. Pre-generate deterministic helper identities by starting/reading or minting tokens after EIDs are known.
	// Start host & client pair-net-helper once without relay to create 0600 keys, or derive EIDs directly
	// by writing valid pair-ed25519-v1 keys (0600) so we can mint exact rat_v1 tokens bound to each EID!
	hostState := filepath.Join(tmp, "host-state")
	clientState := filepath.Join(tmp, "client-state")
	hostEID := writeTestIdentityKey(t, hostState)
	clientEID := writeTestIdentityKey(t, clientState)

	exp := uint64(time.Now().Add(15 * time.Minute).Unix())
	hostToken := mintRatV1(t, "testkid", signerPriv, hostEID, "local", exp)
	clientToken := mintRatV1(t, "testkid", signerPriv, clientEID, "local", exp)

	hostSock := filepath.Join(tmp, "host.sock")
	clientSock := filepath.Join(tmp, "client.sock")

	// 4. Spawn host `pair-net-helper` (forced --relay-only so traffic MUST traverse pair-relay!)
	// exposing both `oap-http` and `oap-ws` pointing at our loopback Go backend.
	hostCmd := exec.CommandContext(
		ctx,
		helperBin,
		"--uds-path", hostSock,
		"--state-dir", hostState,
		"--relay-url", relayURL,
		"--relay-auth-token", hostToken,
		"--relay-ca-cert-der", certDerPath,
		"--relay-only",
		"--service", "oap-http=oap_read_runs="+backendAddr,
		"--service", "oap-ws=oap_steer_run="+backendAddr,
		"--print-ready-json",
	)
	hostReady := startProcessAndReadReady(t, hostCmd)
	if hostReady["endpoint_id"] != hostEID {
		t.Fatalf("host EID mismatch: got %q want %q", hostReady["endpoint_id"], hostEID)
	}

	// 5. Spawn client `pair-net-helper` (also forced --relay-only!).
	clientCmd := exec.CommandContext(
		ctx,
		helperBin,
		"--uds-path", clientSock,
		"--state-dir", clientState,
		"--relay-url", relayURL,
		"--relay-auth-token", clientToken,
		"--relay-ca-cert-der", certDerPath,
		"--relay-only",
		"--print-ready-json",
	)
	clientReady := startProcessAndReadReady(t, clientCmd)
	if clientReady["endpoint_id"] != clientEID {
		t.Fatalf("client EID mismatch: got %q want %q", clientReady["endpoint_id"], clientEID)
	}

	hostClient := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath: hostSock,
	})
	oapClient := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath:     clientSock,
		DefaultService: "oap-http",
	})

	// 6. Verify zero outbound connections while idle!
	idleStatus, err := hostClient.Status(ctx)
	if err != nil {
		t.Fatalf("host status: %v", err)
	}
	if idleStatus.EndpointOnline {
		t.Fatal("host helper must remain offline (zero outbound connections) while idle")
	}

	// 7. Pair host & client via Go pairclient over pair-relay (strict PQ + iroh-relay-v3 + rat_v1).
	offer, err := hostClient.OpenPairing(ctx, pairclient.OpenPairingRequest{
		Scope:     "oap_operator",
		TTLSecs:   120,
		HostLabel: "ws-oap",
	})
	if err != nil {
		t.Fatalf("open pairing: %v", err)
	}

	type joinOutcome struct {
		resp *pairclient.JoinResponse
		err  error
	}
	joinCh := make(chan joinOutcome, 1)
	go func() {
		resp, err := oapClient.Join(ctx, pairclient.JoinRequest{
			Invite:          offer.Invite,
			PeerLabel:       "go-oap-cli",
			WaitForDecision: true,
		})
		joinCh <- joinOutcome{resp: resp, err: err}
	}()

	// Poll host status until the remote reservation & 6-digit TLS EKM SAS appear.
	var pendingSAS string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st, err := hostClient.Status(ctx)
		if err != nil {
			t.Fatalf("poll host status: %v", err)
		}
		for _, inv := range st.PendingInvites {
			if inv.InviteID == offer.InviteID && inv.ReservedBy != nil && inv.PendingSAS != nil {
				if *inv.ReservedBy != clientEID {
					t.Fatalf("unexpected reserved_by %q", *inv.ReservedBy)
				}
				pendingSAS = *inv.PendingSAS
				break
			}
		}
		if pendingSAS != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pendingSAS == "" {
		t.Fatal("timed out waiting for host pending SAS reservation")
	}

	// Confirm locally on host UDS.
	if err := hostClient.ConfirmPairing(ctx, pairclient.ConfirmPairingRequest{
		InviteID: offer.InviteID,
		PeerEID:  clientEID,
		SAS:      pendingSAS,
	}); err != nil {
		t.Fatalf("confirm pairing locally: %v", err)
	}

	outcome := <-joinCh
	if outcome.err != nil {
		t.Fatalf("client join failed: %v", outcome.err)
	}
	if outcome.resp.Approved == nil || !*outcome.resp.Approved {
		t.Fatalf("expected approved join, got %+v", outcome.resp)
	}
	if outcome.resp.SAS != pendingSAS {
		t.Fatalf("SAS mismatch: client=%q host=%q", outcome.resp.SAS, pendingSAS)
	}

	// 8. Exercise standard Go net/http.Transport using pairclient.DialContext over pair-relay!
	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: oapClient.DialContext,
		},
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostEID+"/api/v1/health", nil)
	if err != nil {
		t.Fatalf("new http request: %v", err)
	}
	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP GET over pairclient.DialContext failed: %v", err)
	}
	defer func() {
		_ = httpResp.Body.Close()
	}()
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		t.Fatalf("read http body: %v", err)
	}
	if httpResp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"via":"pair-transport"`) {
		t.Fatalf("unexpected HTTP response: status=%d body=%s", httpResp.StatusCode, string(body))
	}

	// 9. Exercise RFC 6455 WebSocket upgrade & bidirectional frame exchange over pairclient.DialContext!
	wsConn, err := oapClient.DialContext(ctx, "tcp", "pair://"+hostEID+"/oap-ws")
	if err != nil {
		t.Fatalf("dial ws stream: %v", err)
	}
	defer func() {
		_ = wsConn.Close()
	}()

	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	upgradeReq := fmt.Sprintf(
		"GET /ws/worker HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		hostEID, wsKey,
	)
	if _, err := io.WriteString(wsConn, upgradeReq); err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}

	br := bufio.NewReader(wsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 Switching Protocols, got line=%q err=%v", statusLine, err)
	}
	expectedAccept := computeWSAccept(wsKey)
	gotAccept := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read ws header: %v", err)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if k, v, ok := strings.Cut(trimmed, ":"); ok && strings.EqualFold(k, "Sec-WebSocket-Accept") {
			gotAccept = strings.TrimSpace(v)
		}
	}
	if gotAccept != expectedAccept {
		t.Fatalf("Sec-WebSocket-Accept mismatch: got %q want %q", gotAccept, expectedAccept)
	}

	// Send one masked client text frame (RFC 6455) and verify echoed unmasked server text frame.
	payload := []byte("hello-oap-worker-pq-ws")
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	frame := make([]byte, 0, 6+len(payload))
	frame = append(frame, 0x81, 0x80|byte(len(payload)), mask[0], mask[1], mask[2], mask[3])
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	if _, err := wsConn.Write(frame); err != nil {
		t.Fatalf("write ws text frame: %v", err)
	}

	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read ws echo header: %v", err)
	}
	if hdr[0] != 0x81 {
		t.Fatalf("unexpected ws opcode byte %#x", hdr[0])
	}
	echoLen := int(hdr[1] & 0x7f)
	echoBuf := make([]byte, echoLen)
	if _, err := io.ReadFull(br, echoBuf); err != nil {
		t.Fatalf("read ws echo payload: %v", err)
	}
	if string(echoBuf) != string(payload) {
		t.Fatalf("ws echo mismatch: got %q want %q", string(echoBuf), string(payload))
	}

	// 10. Exercise local UDS `service.retarget` live from backend A -> backend B without restart!
	retargeted, err := hostClient.RetargetService(ctx, pairclient.RetargetServiceRequest{
		Name:   "oap-http",
		Target: backendBAddr,
	})
	if err != nil {
		t.Fatalf("RetargetService failed: %v", err)
	}
	if retargeted.Target != backendBAddr || retargeted.Created {
		t.Fatalf("unexpected RetargetService response: %+v", retargeted)
	}

	httpClientB := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: oapClient.DialContext,
		},
	}
	httpReqB, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostEID+"/api/v1/health", nil)
	if err != nil {
		t.Fatalf("new http request B: %v", err)
	}
	httpRespB, err := httpClientB.Do(httpReqB)
	if err != nil {
		t.Fatalf("HTTP GET after RetargetService failed: %v", err)
	}
	defer func() {
		_ = httpRespB.Body.Close()
	}()
	bodyB, err := io.ReadAll(httpRespB.Body)
	if err != nil {
		t.Fatalf("read http body B: %v", err)
	}
	if httpRespB.StatusCode != http.StatusOK || !strings.Contains(string(bodyB), `"backend":"B"`) {
		t.Fatalf("expected backend B response after RetargetService, got status=%d body=%s", httpRespB.StatusCode, string(bodyB))
	}

	// 11. Exercise local UDS `helper.shutdown` -> graceful exit 0 and clean socket removal!
	if err := hostClient.ShutdownHelper(ctx); err != nil {
		t.Fatalf("ShutdownHelper failed: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- hostCmd.Wait()
	}()
	select {
	case waitErr := <-waitDone:
		if waitErr != nil {
			t.Fatalf("expected clean exit 0 from host pair-net-helper, got: %v", waitErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for host pair-net-helper graceful exit")
	}
	if _, err := os.Lstat(hostSock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected host socket %s to be removed on graceful shutdown, got err=%v", hostSock, err)
	}
}

// Regression test: local control/lifecycle RPCs (Status, RetargetService, ShutdownHelper) MUST
// remain callable over the local 0600 UDS even when PolicyPath disables pairing or fails closed,
// while CheckAvailable and pairing/dial RPCs continue returning ErrPolicyDisabled.
func TestGoClientLocalControlRPCsWorkWhenPolicyDisabled(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	helperBin := findBinary(t, repoRoot, "pair-net-helper")
	if helperBin == "" {
		t.Fatalf("pair-net-helper binary must be built before running test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "device-policy.jsonc")
	if err := os.WriteFile(policyPath, []byte(`{"remote_pairing_enabled": false}`), 0o644); err != nil {
		t.Fatalf("write disabled policy: %v", err)
	}

	sockPath := filepath.Join(tmp, "helper.sock")
	stateDir := filepath.Join(tmp, "state")
	cmd := exec.CommandContext(
		ctx,
		helperBin,
		"--uds-path", sockPath,
		"--state-dir", stateDir,
		"--policy-path", policyPath,
		"--service", "oap-http=oap_read_runs=127.0.0.1:18080",
		"--print-ready-json",
	)
	_ = startProcessAndReadReady(t, cmd)

	client := pairclient.NewClient(pairclient.ClientConfig{
		SocketPath: sockPath,
		PolicyPath: policyPath,
	})

	// Policy-gated checks and pairing RPCs must still return ErrPolicyDisabled.
	if err := client.CheckAvailable(); !errors.Is(err, pairclient.ErrPolicyDisabled) {
		t.Fatalf("expected ErrPolicyDisabled from CheckAvailable, got %v", err)
	}
	if _, err := client.OpenPairing(ctx, pairclient.OpenPairingRequest{Scope: "oap_viewer"}); !errors.Is(err, pairclient.ErrPolicyDisabled) {
		t.Fatalf("expected ErrPolicyDisabled from OpenPairing, got %v", err)
	}

	// Status() must succeed and truthfully report PolicyEnabled == false.
	st, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status should succeed when policy is disabled: %v", err)
	}
	if st.PolicyEnabled {
		t.Fatal("expected Status.PolicyEnabled == false")
	}

	// Corrupt policy file -> Status() must still succeed and surface non-empty PolicyError!
	if err := os.WriteFile(policyPath, []byte(`{ malformed jsonc`), 0o644); err != nil {
		t.Fatalf("write malformed policy: %v", err)
	}
	stBad, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status should succeed on fail-closed policy: %v", err)
	}
	if stBad.PolicyEnabled || stBad.PolicyError == "" {
		t.Fatalf("expected PolicyEnabled=false and non-empty PolicyError, got %+v", stBad)
	}

	// RetargetService() must succeed while policy is disabled.
	retargeted, err := client.RetargetService(ctx, pairclient.RetargetServiceRequest{
		Name:   "oap-http",
		Target: "127.0.0.1:19090",
	})
	if err != nil {
		t.Fatalf("RetargetService should succeed while policy disabled: %v", err)
	}
	if retargeted.Target != "127.0.0.1:19090" {
		t.Fatalf("unexpected retargeted target: %+v", retargeted)
	}

	// ShutdownHelper() must cleanly shut down the helper with exit 0 and remove the socket!
	if err := client.ShutdownHelper(ctx); err != nil {
		t.Fatalf("ShutdownHelper should succeed while policy disabled: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	select {
	case waitErr := <-waitDone:
		if waitErr != nil {
			t.Fatalf("expected exit 0 on ShutdownHelper, got: %v", waitErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for helper graceful shutdown")
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected socket %s to be removed, got err=%v", sockPath, err)
	}
}

func findBinary(t *testing.T, repoRoot, name string) string {
	t.Helper()
	candidates := []string{
		filepath.Join(repoRoot, "target", "debug", name),
		filepath.Join(repoRoot, "target", "release", name),
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func startProcessAndReadReady(t *testing.T, cmd *exec.Cmd) map[string]string {
	t.Helper()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", cmd.Path, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		br := bufio.NewReader(stdout)
		line, err := br.ReadString('\n')
		if err != nil {
			errCh <- err
			return
		}
		lineCh <- line
	}()

	select {
	case line := <-lineCh:
		var out map[string]string
		if err := json.Unmarshal([]byte(line), &out); err != nil {
			t.Fatalf("parse ready json %q: %v", line, err)
		}
		return out
	case err := <-errCh:
		t.Fatalf("process %s exited before ready banner: %v", cmd.Path, err)
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for %s ready banner", cmd.Path)
	}
	return nil
}

func writeTestIdentityKey(t *testing.T, stateDir string) string {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", stateDir, err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	seedHex := hex.EncodeToString(priv.Seed())
	keyPath := filepath.Join(stateDir, "identity.key")
	if err := os.WriteFile(keyPath, []byte("pair-ed25519-v1:"+seedHex+"\n"), 0o600); err != nil {
		t.Fatalf("write identity key: %v", err)
	}
	return hex.EncodeToString(pub)
}

func mintRatV1(t *testing.T, kid string, priv ed25519.PrivateKey, eidHex, region string, exp uint64) string {
	t.Helper()
	claims := map[string]any{
		"v":    1,
		"kid":  kid,
		"eid":  eidHex,
		"rgn":  region,
		"exp":  exp,
		"tier": "bootstrap",
		"kbps": 512,
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := "rat_v1." + payloadB64
	sig := ed25519.Sign(priv, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return signingInput + "." + sigB64
}

func computeWSAccept(key string) string {
	const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func handleTestWebSocketEcho(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() {
		_ = conn.Close()
	}()

	accept := computeWSAccept(key)
	resp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	if _, err := rw.WriteString(resp); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}

	var hdr [2]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return
	}
	masked := (hdr[1] & 0x80) != 0
	length := int(hdr[1] & 0x7f)
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(rw, mask[:]); err != nil {
			return
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(rw, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}

	out := make([]byte, 0, 2+len(payload))
	out = append(out, 0x81, byte(len(payload)))
	out = append(out, payload...)
	_, _ = rw.Write(out)
	_ = rw.Flush()
}

func TestParseDevicePolicyJSONCBaroRemoteConfig(t *testing.T) {
	p, err := pairclient.ParseDevicePolicyJSONC([]byte(`{
		"remote_pairing_enabled": true,
		"allowed_scopes": ["baro_read_only", "baro_remote_config"]
	}`))
	if err != nil {
		t.Fatalf("ParseDevicePolicyJSONC failed: %v", err)
	}
	if !p.RemotePairingEnabled || len(p.AllowedScopes) != 2 || p.AllowedScopes[1] != "baro_remote_config" {
		t.Fatalf("unexpected parsed policy: %+v", p)
	}
	def := pairclient.DefaultWorkstationPolicy()
	found := false
	for _, s := range def.AllowedScopes {
		if s == "baro_remote_config" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected baro_remote_config in DefaultWorkstationPolicy, got %+v", def.AllowedScopes)
	}
}
