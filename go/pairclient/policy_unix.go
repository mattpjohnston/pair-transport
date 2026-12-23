//go:build unix

package pairclient

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const maxPolicyFileBytes = 4 * 1024 * 1024

func readVerifiedPolicyFile(path string) ([]byte, error) {
	// Open directly with O_NOFOLLOW | O_NONBLOCK so symlinks fail atomically with ELOOP
	// and a FIFO cannot block before fstat rejects non-regular files.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("device policy %s: symlink rejected: %w", path, ErrPolicyDisabled)
		}
		return nil, fmt.Errorf("open device policy %s: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat device policy %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("device policy %s: non-regular file rejected: %w", path, ErrPolicyDisabled)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return nil, fmt.Errorf("device policy %s: insecure permissions %#o: %w", path, perm, ErrPolicyDisabled)
	}
	if info.Size() > maxPolicyFileBytes {
		return nil, fmt.Errorf("device policy %s: exceeds maximum size: %w", path, ErrPolicyDisabled)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read device policy %s: %w", path, err)
	}
	if len(raw) > maxPolicyFileBytes {
		return nil, fmt.Errorf("device policy %s: exceeds maximum size: %w", path, ErrPolicyDisabled)
	}
	return raw, nil
}
