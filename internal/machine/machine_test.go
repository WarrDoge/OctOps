package machine

import (
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestServeRefusesWithoutTheSecret(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	docker, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer docker.Close()
	go func() {
		for {
			c, err := docker.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("docker"))
			c.Close()
		}
	}()

	ask := func(relayIP, firstLine string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() { _ = Serve(ln, relayIP, "right", sock) }()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte(firstLine + "\n"))
		out, _ := io.ReadAll(c)
		return string(out)
	}
	if out := ask("127.0.0.1", "right"); out != "docker" {
		t.Fatalf("the relay with the right secret got %q", out)
	}
	if out := ask("127.0.0.1", "wrong"); out != "" {
		t.Fatalf("a wrong secret got %q", out)
	}
	if out := ask("10.99.0.1", "right"); out != "" {
		t.Fatalf("a caller that is not the relay got %q", out)
	}
}
