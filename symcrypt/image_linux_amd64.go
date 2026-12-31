// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package symcrypt

// #cgo LDFLAGS: -ldl
// #include "bridge.h"
import "C"

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const libraryName = "libsymcrypt.so.103.13.0"
const librarySHA256 = "3e5f7d6ad1d7740fbce03ba884b6a3b51fc0a815f69715bf946c162619d7b849"
const imageSize = 669944

func moduleImage(path string) (*os.File, *C.sc_path, error) {
	if !filepath.IsAbs(path) || filepath.Base(path) != libraryName {
		return nil, nil, errors.New("symcrypt: expected an absolute path to " + libraryName)
	}
	source, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != imageSize || info.Mode().Perm()&0022 != 0 {
		return nil, nil, errors.New("symcrypt: expected the pinned regular file without group/other write access")
	}
	// Hash and load the same immutable bytes; renames or writes to the
	// supplied path cannot redirect dlopen. Keep its fd until after dlclose.
	fd := C.sc_snapshot_fd()
	if fd < 0 {
		return nil, nil, nativeError("create module snapshot", fd)
	}
	image := os.NewFile(uintptr(fd), libraryName)
	if _, err := io.CopyN(image, source, imageSize); err != nil {
		image.Close()
		return nil, nil, err
	}
	if status := C.sc_seal(fd); status != 0 {
		image.Close()
		return nil, nil, nativeError("seal module snapshot", status)
	}
	if _, err := image.Seek(0, io.SeekStart); err != nil {
		image.Close()
		return nil, nil, err
	}
	p := append([]byte(fmt.Sprintf("/proc/self/fd/%d", fd)), 0)
	return image, (*C.sc_path)(unsafe.Pointer(&p[0])), nil
}
