// Package rules holds the two rules of OctOps that are proven, not only
// tested. Gobra (https://github.com/viperproject/gobra) checks the `// @`
// annotations against the code; the README has the command. The package imports
// nothing, because Gobra can only reason about code whose every dependency
// has a specification.
package rules

// MaxName is the longest machine or token name.
const MaxName = 32

// @ decreases
// @ pure
func lower(b byte) bool { return 'a' <= b && b <= 'z' }

// @ decreases
// @ pure
func nameByte(b byte) bool { return lower(b) || ('0' <= b && b <= '9') || b == '-' }

// ValidName reports whether s can name a machine or a token. A name becomes a
// file name, a Docker context name and a certificate field, so the proof is
// about what a valid name can never contain: every byte is a lowercase
// letter, a digit or a dash. That rules out '/', '.', spaces and quotes.
//
// @ ensures ok == (1 <= len(s) && len(s) <= MaxName && lower(s[0]) &&
// @ 	forall i int :: { s[i] } 0 <= i && i < len(s) ==> nameByte(s[i]))
// @ decreases
func ValidName(s string) (ok bool) {
	if len(s) < 1 || len(s) > MaxName || !lower(s[0]) {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> nameByte(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !nameByte(s[i]) {
			return false
		}
	}
	return true
}

// FreeHost picks the private address of a new machine in a subnet of size
// addresses, as an offset from the subnet's first address. Offset 0 is the
// network, offset 1 is the relay and offset size-1 is the broadcast address.
// The proof: the answer is a machine address that nobody uses, it is the
// lowest such address, and FreeHost fails only when every one is taken. Two
// machines with one address would receive each other's traffic.
//
// @ requires size >= 4
// @ preserves acc(used, 1/2)
// @ ensures ok ==> 2 <= host && host < size-1 && !(host elem domain(used))
// @ ensures ok ==> forall h int :: { h elem domain(used) } 2 <= h && h < host ==> h elem domain(used)
// @ ensures !ok ==> forall h int :: { h elem domain(used) } 2 <= h && h < size-1 ==> h elem domain(used)
// @ decreases
func FreeHost(size int, used map[int]bool) (host int, ok bool) {
	// @ invariant 2 <= h && h <= size-1
	// @ invariant acc(used, 1/2)
	// @ invariant forall g int :: { g elem domain(used) } 2 <= g && g < h ==> g elem domain(used)
	// @ decreases size - h
	for h := 2; h < size-1; h++ {
		if _, taken := used[h]; !taken {
			return h, true
		}
	}
	return 0, false
}
