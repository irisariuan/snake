//go:build !linux

package site

import "os"

func space(string) (free, size int64) { return 0, 0 }

func forget(*os.File) {}
