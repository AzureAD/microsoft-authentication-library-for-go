// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package verification

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// WithNode verifies only public material with an independent OpenSSL backend.
func WithNode(t *testing.T, leaf *x509.Certificate, input, sig []byte) {
	t.Helper()
	cmd := exec.Command(nodeExecutable(t), "testdata/verify_mldsa.cjs")
	cmd.Env = []string{}
	if root := os.Getenv("SystemRoot"); root != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+root)
	}
	var stdin bytes.Buffer
	for _, b := range [][]byte{leaf.Raw, input, sig} {
		fmt.Fprintln(&stdin, base64.StdEncoding.EncodeToString(b))
	}

	cmd.Stdin = &stdin
	if err := cmd.Run(); err != nil {
		t.Fatalf("independent Node/OpenSSL verification failed: %v", err)
	}
}

func nodeExecutable(t *testing.T) string {
	t.Helper()
	path := os.Getenv("MSAL_GO_MLDSA_NODE")
	// The protected Windows launcher supplies exactly the approved Node directory
	// and System32. Accept that binding without searching an ambient PATH.
	if path == "" && runtime.GOOS == "windows" {
		dirs := filepath.SplitList(os.Getenv("PATH"))
		system32 := filepath.Join(os.Getenv("SystemRoot"), "System32")
		if len(dirs) == 2 && filepath.IsAbs(dirs[0]) && strings.EqualFold(dirs[1], system32) {
			path = filepath.Join(dirs[0], "node.exe")
		}
	}
	if !filepath.IsAbs(path) {
		t.Fatal("set MSAL_GO_MLDSA_NODE to the approved absolute Node executable path")
	}
	return path
}
