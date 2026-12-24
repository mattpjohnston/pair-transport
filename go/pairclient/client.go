package pairclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultRPCTimeout       = 15 * time.Second
	maxControlLineBytes     = 16 * 1024
)

// ClientConfig configures a local UDS client talking to pair-net-helper (oap-net-pair).
type ClientConfig struct {
	// SocketPath is the path to the 0600 pair-net-helper Unix domain socket.
	SocketPath string
	// PolicyPath optionally points to OS-protected device-policy.jsonc.
	PolicyPath string
	// DefaultService is used when DialContext receives "<peer_eid>" or "<peer_eid>:80"
	// (as passed by net/http.Transport or coder/websocket).
	DefaultService string
	// DirectAddrs optionally hints direct peer UDP addresses for LAN/local testing.
	DirectAddrs []string
}

// Client speaks JSON-RPC and raw stream splicing over the local pair-net-helper UDS.
type Client struct {
	cfg ClientConfig
}

// NewClient constructs a Client bound to cfg.
func NewClient(cfg ClientConfig) *Client {
	return &Client{cfg: cfg}
}

// Status mirrors pair-helper's UDS `status` response.
type Status struct {
	EndpointID     string          `json:"endpoint_id"`
	EndpointOnline bool            `json:"endpoint_online"`
	RelayURL       *string         `json:"relay_url"`
	DirectAddrs    []string        `json:"direct_addrs"`
	PolicyEnabled  bool            `json:"policy_enabled"`
	PolicyError    string          `json:"policy_error,omitempty"`
	ActivePeers    []string        `json:"active_peers"`
	PendingInvites []PendingInvite `json:"pending_invites"`
}

// PendingInvite describes a host pairing reservation awaiting local SAS confirmation.
type PendingInvite struct {
	InviteID      string  `json:"invite_id"`
	Scope         string  `json:"scope"`
	ReservedBy    *string `json:"reserved_by"`
	PendingSAS    *string `json:"pending_sas"`
	PeerLabel     *string `json:"peer_label"`
	ExpiresAtUnix uint64  `json:"expires_at_unix"`
}

// OpenPairingRequest requests a single-use pairing invite from the local host helper.
type OpenPairingRequest struct {
	Scope           string  `json:"scope"`
	TTLSecs         uint64  `json:"ttl_secs,omitempty"`
	GrantTTLSecs    *uint64 `json:"grant_ttl_secs,omitempty"`
	HostLabel       string  `json:"host_label,omitempty"`
	BaseFragmentURL string  `json:"base_fragment_url,omitempty"`
	TerminalCols    int     `json:"terminal_cols,omitempty"`
	TerminalRows    int     `json:"terminal_rows,omitempty"`
}

// OpenPairingResponse contains the minted pair-invite/1:... and optional QR/fragment URL.
type OpenPairingResponse struct {
	InviteID    string   `json:"invite_id"`
	Invite      string   `json:"invite"`
	HostEID     string   `json:"host_eid"`
	RelayURL    string   `json:"relay_url"`
	DirectAddrs []string `json:"direct_addrs"`
	FragmentURL string   `json:"fragment_url,omitempty"`
	QR          string   `json:"qr,omitempty"`
	QRError     string   `json:"qr_error,omitempty"`
}

// ConfirmPairingRequest confirms a pending join strictly over the local UDS.
type ConfirmPairingRequest struct {
	InviteID string `json:"invite_id"`
	PeerEID  string `json:"peer_eid"`
	SAS      string `json:"sas"`
}

// JoinRequest initiates a pairing join using an out-of-band invite.
type JoinRequest struct {
	Invite          string   `json:"invite"`
	PeerLabel       string   `json:"peer_label,omitempty"`
	DirectAddrs     []string `json:"direct_addrs,omitempty"`
	WaitForDecision bool     `json:"wait_for_decision"`
}

// JoinResponse reports the derived TLS EKM SAS and host confirmation result.
type JoinResponse struct {
	InviteID        string  `json:"invite_id"`
	HostEID         string  `json:"host_eid"`
	SAS             string  `json:"sas"`
	IdempotentRetry bool    `json:"idempotent_retry"`
	Approved        *bool   `json:"approved"`
	Scope           *string `json:"scope"`
	Reason          *string `json:"reason"`
}

// RetargetServiceRequest updates or registers a local service target in-place over local UDS.
type RetargetServiceRequest struct {
	Name               string `json:"name"`
	Target             string `json:"target"`
	RequiredCapability string `json:"required_capability,omitempty"`
}

// RetargetServiceResponse reports the updated local service binding.
type RetargetServiceResponse struct {
	Name               string `json:"name"`
	RequiredCapability string `json:"required_capability"`
	Target             string `json:"target"`
	Created            bool   `json:"created"`
}

type shutdownHelperResponse struct {
	ShuttingDown bool `json:"shutting_down"`
}

type udsRequest struct {
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

type udsResponse struct {
	OK     bool            `json:"ok"`
	Status int             `json:"status"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// CheckAvailable verifies policy and UDS socket presence, degrading cleanly to
// ErrPolicyDisabled or ErrNotSupported when unavailable.
func (c *Client) CheckAvailable() error {
	if err := c.checkPolicy(); err != nil {
		return err
	}
	return c.checkSocket()
}

func (c *Client) checkPolicy() error {
	if c.cfg.PolicyPath == "" {
		return nil
	}
	policy, err := LoadOptionalDevicePolicy(c.cfg.PolicyPath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPolicyDisabled, err)
	}
	if !policy.RemotePairingEnabled {
		return ErrPolicyDisabled
	}
	return nil
}

func (c *Client) checkSocket() error {
	if c.cfg.SocketPath == "" {
		return fmt.Errorf("%w: empty socket path", ErrNotSupported)
	}
	info, err := os.Lstat(c.cfg.SocketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: helper socket %s missing", ErrNotSupported, c.cfg.SocketPath)
		}
		return fmt.Errorf("stat helper socket %s: %w", c.cfg.SocketPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: helper socket %s is a symlink", ErrPermissionDenied, c.cfg.SocketPath)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: helper path %s is not a Unix socket", ErrPermissionDenied, c.cfg.SocketPath)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: helper socket %s has insecure permissions %#o", ErrPermissionDenied, c.cfg.SocketPath, perm)
	}
	return nil
}

// Status queries the local helper's runtime status (including PolicyEnabled and PolicyError
// even when device-policy.jsonc currently disables pairing).
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var out Status
	if err := c.callLocalRPC(ctx, "status", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// OpenPairing opens a single-use pairing window on the local host helper.
func (c *Client) OpenPairing(ctx context.Context, req OpenPairingRequest) (*OpenPairingResponse, error) {
	var out OpenPairingResponse
	if err := c.callRPC(ctx, "pairing.open", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfirmPairing locally confirms a pending pairing reservation after SAS verification.
func (c *Client) ConfirmPairing(ctx context.Context, req ConfirmPairingRequest) error {
	return c.callRPC(ctx, "pairing.confirm", req, nil)
}

// RevokePeer revokes a paired peer grant and closes active streams (allowed even while policy is disabled).
func (c *Client) RevokePeer(ctx context.Context, peerEID string) error {
	return c.callLocalRPC(ctx, "pairing.revoke", map[string]string{"peer_eid": peerEID}, nil)
}

// Join joins a remote host using an out-of-band pair-invite/1:... token or #fragment URL.
func (c *Client) Join(ctx context.Context, req JoinRequest) (*JoinResponse, error) {
	var out JoinResponse
	if err := c.callRPC(ctx, "join", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RetargetService atomically updates a registered local service target (loopback TCP or unix:/abs/path)
// without restarting pair-net-helper or dropping its active endpoint.
func (c *Client) RetargetService(ctx context.Context, req RetargetServiceRequest) (*RetargetServiceResponse, error) {
	var out RetargetServiceResponse
	if err := c.callLocalRPC(ctx, "service.retarget", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ShutdownHelper requests a graceful local shutdown of pair-net-helper (clean exit 0 + UDS cleanup).
func (c *Client) ShutdownHelper(ctx context.Context) error {
	var out shutdownHelperResponse
	if err := c.callLocalRPC(ctx, "helper.shutdown", map[string]any{}, &out); err != nil {
		return err
	}
	if !out.ShuttingDown {
		return errors.New("pair helper did not acknowledge shutdown")
	}
	return nil
}

// DialContext opens a raw bidirectional PQ-encrypted stream to a paired remote peer via
// pair-net-helper's UDS stream splice. Its signature matches net.Dialer.DialContext,
// net/http.Transport.DialContext, and coder/websocket HTTPClient transport dialing.
func (c *Client) DialContext(ctx context.Context, _ string, addr string) (net.Conn, error) {
	if err := c.CheckAvailable(); err != nil {
		return nil, err
	}
	peerEID, service, err := ParsePairAddr(addr, c.cfg.DefaultService)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", c.cfg.SocketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrNotSupported, err)
		}
		return nil, fmt.Errorf("dial pair helper uds: %w", err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(defaultHandshakeTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set handshake deadline: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})

	directAddrs := c.cfg.DirectAddrs
	if directAddrs == nil {
		directAddrs = []string{}
	}
	req := udsRequest{
		Method: "dial",
		Params: map[string]any{
			"peer_eid":     peerEID,
			"service":      service,
			"direct_addrs": directAddrs,
		},
	}
	if err := writeJSONLine(conn, req); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("send dial header: %w", err)
	}

	resp, err := readJSONLineUnbuffered(conn)
	if err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("read dial response: %w", err)
	}
	if !resp.OK {
		stopCancel()
		_ = conn.Close()
		return nil, mapStatusError(resp.Status, resp.Error)
	}

	stopCancel()
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Clear handshake deadline so the caller owns stream timeouts on the spliced net.Conn.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clear handshake deadline: %w", err)
	}
	return conn, nil
}

func (c *Client) callRPC(ctx context.Context, method string, params any, dst any) error {
	if err := c.CheckAvailable(); err != nil {
		return err
	}
	return c.sendRPC(ctx, method, params, dst)
}

func (c *Client) callLocalRPC(ctx context.Context, method string, params any, dst any) error {
	if err := c.checkSocket(); err != nil {
		return err
	}
	return c.sendRPC(ctx, method, params, dst)
}

func (c *Client) sendRPC(ctx context.Context, method string, params any, dst any) error {

	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", c.cfg.SocketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %w", ErrNotSupported, err)
		}
		return fmt.Errorf("dial pair helper uds: %w", err)
	}
	defer func() {
		_ = conn.Close()
	}()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return fmt.Errorf("set deadline: %w", err)
		}
	} else if method != "join" {
		if err := conn.SetDeadline(time.Now().Add(defaultRPCTimeout)); err != nil {
			return fmt.Errorf("set default rpc deadline: %w", err)
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	if err := writeJSONLine(conn, udsRequest{Method: method, Params: params}); err != nil {
		return fmt.Errorf("write rpc %s: %w", method, err)
	}

	reader := bufio.NewReader(io.LimitReader(conn, maxControlLineBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read rpc %s response: %w", method, err)
	}

	var resp udsResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("decode rpc %s response: %w", method, err)
	}
	if !resp.OK {
		return mapStatusError(resp.Status, resp.Error)
	}
	if dst != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, dst); err != nil {
			return fmt.Errorf("decode rpc %s result: %w", method, err)
		}
	}
	return nil
}

func writeJSONLine(w io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

// readJSONLineUnbuffered reads one newline-delimited JSON line byte-by-byte without over-reading
// into a bufio.Reader, ensuring subsequent raw stream bytes belong untouched to the returned net.Conn.
func readJSONLineUnbuffered(r io.Reader) (udsResponse, error) {
	line := make([]byte, 0, 128)
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if err != nil {
			return udsResponse{}, err
		}
		if n == 0 {
			return udsResponse{}, io.ErrUnexpectedEOF
		}
		line = append(line, b[0])
		if b[0] == '\n' {
			break
		}
		if len(line) > maxControlLineBytes {
			return udsResponse{}, errors.New("helper dial response exceeded 16 KiB limit")
		}
	}
	var resp udsResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return udsResponse{}, err
	}
	return resp, nil
}

func mapStatusError(status int, msg string) error {
	if status == 403 {
		return fmt.Errorf("%w: %s", ErrPermissionDenied, msg)
	}
	return fmt.Errorf("pair helper error (status %d): %s", status, msg)
}
