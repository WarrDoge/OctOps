package host

import (
	"os"
	"strings"
	"testing"
)

func TestRefreshUnit(t *testing.T) {
	unitDir = t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	old := func(execStart string) string {
		return "[Unit]\nAfter=network-online.target docker.service\n\n[Service]\nExecStart=" + execStart + "\n"
	}
	read := func(name string) string {
		b, err := os.ReadFile(unitFile(name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// An older unit of this program is rewritten once.
	if err := os.WriteFile(unitFile("oct"), []byte(old(exe+" machine")), 0o600); err != nil {
		t.Fatal(err)
	}
	if !refreshUnit("oct", "machine") || !strings.Contains(read("oct"), "Before=docker.service") {
		t.Fatalf("the old unit was not rewritten:\n%s", read("oct"))
	}
	if refreshUnit("oct", "machine") {
		t.Fatal("a current unit was rewritten again")
	}

	// The unit of another program, such as an installed oct seen by a test binary, stays.
	other := old("/usr/local/bin/oct relay")
	if err := os.WriteFile(unitFile("oct-relay"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if refreshUnit("oct-relay", "relay") || read("oct-relay") != other {
		t.Fatal("the unit of another program was rewritten")
	}
	if refreshUnit("missing", "relay") {
		t.Fatal("a unit was created where none was installed")
	}
}
