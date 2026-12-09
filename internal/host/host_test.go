package host

import (
	"os"
	"slices"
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

func TestStaleAddresses(t *testing.T) {
	out := "5: oct0    inet 10.99.0.2/24 scope global oct0\\       valid_lft forever preferred_lft forever\n" +
		"5: oct0    inet 10.99.0.3/24 scope global secondary oct0\\       valid_lft forever preferred_lft forever\n"
	if got := staleAddresses(out, "10.99.0.3/24"); !slices.Equal(got, []string{"10.99.0.2/24"}) {
		t.Fatalf("staleAddresses: got %v, want [10.99.0.2/24]", got)
	}
	only := "5: oct0    inet 10.99.0.3/24 scope global oct0\\       valid_lft forever preferred_lft forever\n"
	if got := staleAddresses(only, "10.99.0.3/24"); len(got) != 0 {
		t.Fatalf("staleAddresses when unchanged: got %v, want empty", got)
	}
	if got := staleAddresses("", "10.99.0.3/24"); len(got) != 0 {
		t.Fatalf("staleAddresses on empty output: got %v, want empty", got)
	}
}
