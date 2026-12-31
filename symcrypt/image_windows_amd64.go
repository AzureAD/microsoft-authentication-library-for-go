// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package symcrypt

// #include "bridge.h"
import "C"

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const libraryName = "symcrypt.dll"
const librarySHA256 = "55532eb177f309cc68e23e44b58b68f86e0b06cd72405cdb497b53bba09a222a"

func moduleImage(path string) (*os.File, *C.sc_path, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || !strings.EqualFold(filepath.Base(path), libraryName) {
		return nil, nil, errors.New("symcrypt: expected an absolute drive path to symcrypt.dll")
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(h), path), (*C.sc_path)(p), nil
}
