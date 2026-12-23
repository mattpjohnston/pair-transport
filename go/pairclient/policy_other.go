//go:build !unix

package pairclient

import (
	"fmt"
	"io"
	"os"
)

const maxPolicyFileBytes = 4 * 1024 * 1024

func readVerifiedPolicyFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat device policy %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("device policy %s: symlink rejected: %w", path, ErrPolicyDisabled)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("device policy %s: non-regular file rejected: %w", path, ErrPolicyDisabled)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open device policy %s: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read device policy %s: %w", path, err)
	}
	if len(raw) > maxPolicyFileBytes {
		return nil, fmt.Errorf("device policy %s: exceeds maximum size: %w", path, ErrPolicyDisabled)
	}
	return raw, nil
}
