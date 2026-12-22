//go:build unix

package toolplane

import (
	"os"
	"syscall"
)

// keepOwner gives path the owner and group of fi.
func keepOwner(path string, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		os.Chown(path, int(st.Uid), int(st.Gid))
	}
}
