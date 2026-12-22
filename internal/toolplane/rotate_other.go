//go:build !unix

package toolplane

import "os"

func keepOwner(string, os.FileInfo) {}
