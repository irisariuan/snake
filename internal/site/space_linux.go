package site

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// space returns the free and the total bytes of the file system at path.
func space(path string) (free, size int64) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, 0
	}
	return int64(st.Bavail) * int64(st.Bsize), int64(st.Blocks) * int64(st.Bsize)
}

// forget drops the file's pages from memory.
func forget(f *os.File) { _ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED) }
