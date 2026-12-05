//go:build windows

package collector

import (
	"fmt"
	"os"
)

func getFileIdentity(fi os.FileInfo) string {
	return fmt.Sprintf("win:%s", fi.Name())
}
