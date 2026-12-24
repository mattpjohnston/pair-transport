// Package pairclient provides a zero-CGO Go client for the local pair-net-helper daemon.
package pairclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

var (
	// ErrNotSupported indicates that pairing is unavailable on this host (for example,
	// pair-net-helper is not installed or its UDS socket is absent).
	ErrNotSupported = errors.New("pair transport not supported")
	// ErrPolicyDisabled indicates that device-policy.jsonc disabled remote pairing or failed closed.
	ErrPolicyDisabled = errors.New("remote pairing disabled by device policy")
	// ErrPermissionDenied indicates that pair-net-helper rejected the request with status 403.
	ErrPermissionDenied = errors.New("pair helper permission denied")
)

// DevicePolicy mirrors pair-core's fail-closed device-policy.jsonc schema.
type DevicePolicy struct {
	RemotePairingEnabled     bool     `json:"remote_pairing_enabled"`
	AllowedScopes            []string `json:"allowed_scopes"`
	AllowClassicalRelayProxy bool     `json:"allow_classical_relay_proxy"`
	AllowLanMdns             bool     `json:"allow_lan_mdns"`
	RelayURLs                []string `json:"relay_urls"`
	MaxGrantTTLSecs          *uint64  `json:"max_grant_ttl_secs"`
}

// DisabledPolicy returns a fail-closed policy with remote pairing disabled.
func DisabledPolicy() DevicePolicy {
	return DevicePolicy{
		RemotePairingEnabled: false,
	}
}

// DefaultWorkstationPolicy returns the default local policy when no OS policy file exists.
func DefaultWorkstationPolicy() DevicePolicy {
	return DevicePolicy{
		RemotePairingEnabled: true,
		AllowedScopes: []string{
			"baro_read_only",
			"baro_remote_config",
			"oap_viewer",
			"oap_operator",
			"oap_worker",
		},
	}
}

// LoadOptionalDevicePolicy loads an OS-protected device-policy.jsonc file with fail-closed semantics.
//
// If path does not exist, DefaultWorkstationPolicy is returned with a nil error.
// If path is a symlink, group/world-writable, malformed JSONC, contains unknown fields,
// or has invalid types, DisabledPolicy is returned alongside a non-nil error.
func LoadOptionalDevicePolicy(path string) (DevicePolicy, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return DefaultWorkstationPolicy(), nil
	}
	return LoadRequiredDevicePolicy(path)
}

// LoadRequiredDevicePolicy loads path strictly, failing closed on missing files or any validation error.
func LoadRequiredDevicePolicy(path string) (DevicePolicy, error) {
	raw, err := readVerifiedPolicyFile(path)
	if err != nil {
		return DisabledPolicy(), err
	}
	policy, err := ParseDevicePolicyJSONC(raw)
	if err != nil {
		return DisabledPolicy(), fmt.Errorf("parse device policy %s: %w", path, err)
	}
	return policy, nil
}

type rawDevicePolicy struct {
	RemotePairingEnabled     *bool    `json:"remote_pairing_enabled"`
	AllowedScopes            []string `json:"allowed_scopes"`
	AllowClassicalRelayProxy bool     `json:"allow_classical_relay_proxy"`
	AllowLanMdns             bool     `json:"allow_lan_mdns"`
	RelayURLs                []string `json:"relay_urls"`
	MaxGrantTTLSecs          *uint64  `json:"max_grant_ttl_secs"`
}

func isValidGrantScope(scope string) bool {
	switch scope {
	case "baro_read_only", "baro_remote_config", "oap_viewer", "oap_operator", "oap_worker":
		return true
	default:
		return false
	}
}

// ParseDevicePolicyJSONC strips JSONC comments and decodes a strict DevicePolicy.
func ParseDevicePolicyJSONC(raw []byte) (DevicePolicy, error) {
	stripped, err := stripJSONCComments(raw)
	if err != nil {
		return DisabledPolicy(), err
	}

	var parsed rawDevicePolicy
	dec := json.NewDecoder(bytes.NewReader(stripped))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return DisabledPolicy(), fmt.Errorf("decode jsonc: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return DisabledPolicy(), fmt.Errorf("trailing tokens in device-policy.jsonc")
	}
	if parsed.RemotePairingEnabled == nil {
		return DisabledPolicy(), fmt.Errorf("missing required field remote_pairing_enabled")
	}

	scopes := parsed.AllowedScopes
	if scopes == nil {
		scopes = DefaultWorkstationPolicy().AllowedScopes
	} else {
		for _, s := range scopes {
			if !isValidGrantScope(s) {
				return DisabledPolicy(), fmt.Errorf("unknown grant scope %q in device-policy.jsonc", s)
			}
		}
	}

	for _, rawURL := range parsed.RelayURLs {
		parsedURL, err := url.Parse(rawURL)
		if err != nil || (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") || parsedURL.Host == "" {
			return DisabledPolicy(), fmt.Errorf("invalid relay url %q in device-policy.jsonc", rawURL)
		}
	}
	return DevicePolicy{
		RemotePairingEnabled:     *parsed.RemotePairingEnabled,
		AllowedScopes:            scopes,
		AllowClassicalRelayProxy: parsed.AllowClassicalRelayProxy,
		AllowLanMdns:             parsed.AllowLanMdns,
		RelayURLs:                parsed.RelayURLs,
		MaxGrantTTLSecs:          parsed.MaxGrantTTLSecs,
	}, nil
}

func stripJSONCComments(input []byte) ([]byte, error) {
	out := make([]byte, 0, len(input))
	inString := false
	escaped := false

	for i := 0; i < len(input); {
		b := input[i]
		if inString {
			out = append(out, b)
			i++
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}

		if b == '"' {
			inString = true
			out = append(out, b)
			i++
			continue
		}

		if b == '/' && i+1 < len(input) && input[i+1] == '/' {
			i += 2
			for i < len(input) && input[i] != '\n' {
				i++
			}
			continue
		}

		if b == '/' && i+1 < len(input) && input[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < len(input) {
				if input[i] == '*' && input[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				if input[i] == '\n' {
					out = append(out, '\n')
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated block comment in device-policy.jsonc")
			}
			continue
		}

		out = append(out, b)
		i++
	}

	return out, nil
}

// ParsePairAddr parses a dial address into (peerEID, service).
//
// Supported forms:
//   - "pair://<peer_eid>/<service>"
//   - "<peer_eid>/<service>"
//   - "<peer_eid>:<port>" (stripping host:port added by net/http or websocket dialers, using defaultService)
//   - "<peer_eid>" (using defaultService)
func ParsePairAddr(addr, defaultService string) (peerEID, service string, err error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", "", errors.New("empty pair address")
	}

	if strings.HasPrefix(trimmed, "pair://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", "", fmt.Errorf("parse pair addr %q: %w", addr, err)
		}
		host := u.Hostname()
		svc := strings.TrimPrefix(u.Path, "/")
		if svc == "" {
			svc = defaultService
		}
		if host == "" || svc == "" {
			return "", "", fmt.Errorf("pair addr %q requires peer_eid and service", addr)
		}
		return host, svc, nil
	}

	if host, svc, ok := strings.Cut(trimmed, "/"); ok {
		if host == "" || svc == "" {
			return "", "", fmt.Errorf("pair addr %q requires peer_eid and service", addr)
		}
		return host, svc, nil
	}

	// net/http.Transport appends ":80" or ":443" to hostnames before calling DialContext.
	host := trimmed
	if h, _, ok := strings.Cut(trimmed, ":"); ok {
		host = h
	}
	if host == "" || defaultService == "" {
		return "", "", fmt.Errorf("pair addr %q missing service (set DefaultService)", addr)
	}
	return host, defaultService, nil
}
