package proto

import "testing"

func TestTokenRoundTrip(t *testing.T) {
	in := Token{Kind: KindJoin, Relay: "203.0.113.7:7443", CA: "ab", Name: "vm1", Secret: "s"}
	out, err := ParseToken(in.String()+"\n", KindJoin)
	if err != nil || out != in {
		t.Fatalf("got %+v, %v", out, err)
	}
	if _, err := ParseToken(in.String(), KindAccess); err == nil {
		t.Fatal("a join token passed as an access token")
	}
	if _, err := ParseToken("garbage", KindJoin); err == nil {
		t.Fatal("garbage parsed as a token")
	}
}

func TestValidName(t *testing.T) {
	for name, ok := range map[string]bool{
		"vm1": true, "db-eu-1": true,
		"": false, "1vm": false, "VM": false, "a_b": false, "default": false, "relay": false, "ls": false,
	} {
		if err := ValidName(name); (err == nil) != ok {
			t.Errorf("ValidName(%q) = %v, want ok=%v", name, err, ok)
		}
	}
}
