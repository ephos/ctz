//go:build unix

package checkpoint

import (
	"os"
	"syscall"
)

// lock takes an exclusive lock on f without waiting. The lock belongs to the
// open file, so it is released when the file is closed or the process ends,
// however it ends.
func lock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
