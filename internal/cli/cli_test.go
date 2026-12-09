package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunStripsDockerHost(t *testing.T) {
	homeDir := t.TempDir()
	certsDir := filepath.Join(homeDir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "vm1.pem"), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OCT_HOME", homeDir)
	t.Setenv("DOCKER_HOST", "unix:///wrong/docker.sock")
	t.Setenv("DOCKER_CONTEXT", "other")

	outFile := filepath.Join(t.TempDir(), "env.txt")
	code, err := Run("vm1", []string{`printf '%s\n%s\n' "${DOCKER_HOST-unset}" "${DOCKER_CONTEXT-unset}" > "` + outFile + `"`})
	if err != nil || code != 0 {
		t.Fatalf("Run: code=%d err=%v", code, err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || lines[0] != "unset" || lines[1] != "vm1" {
		t.Fatalf("child saw DOCKER_HOST / DOCKER_CONTEXT = %q, want unset / vm1", lines)
	}
}
