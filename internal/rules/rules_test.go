package rules

import "testing"

func TestFreeHost(t *testing.T) {
	used := map[int]bool{2: true, 3: true, 5: true}
	if host, ok := FreeHost(256, used); !ok || host != 4 {
		t.Fatalf("got %d, %v; want the lowest free offset, 4", host, ok)
	}
	if host, ok := FreeHost(4, map[int]bool{2: true}); ok {
		t.Fatalf("a full subnet gave offset %d", host)
	}
}
