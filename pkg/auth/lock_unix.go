//go:build !windows

package auth

import (
	"fmt"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

func lockFileExclusive(f *os.File) error {
	fd := f.Fd()
	if fd > math.MaxInt {
		return fmt.Errorf("file descriptor %d overflows int", fd)
	}
	if err := unix.Flock(int(fd), unix.LOCK_EX); err != nil {
		return fmt.Errorf("acquiring flock: %w", err)
	}
	return nil
}

func unlockFileExclusive(f *os.File) error {
	fd := f.Fd()
	if fd > math.MaxInt {
		return fmt.Errorf("file descriptor %d overflows int", fd)
	}
	if err := unix.Flock(int(fd), unix.LOCK_UN); err != nil {
		return fmt.Errorf("releasing flock: %w", err)
	}
	return nil
}
