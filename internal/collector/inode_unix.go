//go:build !windows

package collector

import (
	"fmt"
	"os"
	"syscall"
)

func getFileIdentity(fi os.FileInfo) string {
	if stat, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
	}
	return fmt.Sprintf("sz:%d", fi.ModTime().UnixNano())
}
