package users

import "testing"

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	if stringsContainsSecret(hash, "correct-horse") {
		t.Fatal("hash contains the password")
	}
	ok, err := VerifyPassword(hash, "correct-horse")
	if err != nil || !ok {
		t.Fatalf("verify ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(hash, "wrong-horse")
	if err != nil || ok {
		t.Fatalf("wrong password ok=%v err=%v", ok, err)
	}
}

func stringsContainsSecret(hash, password string) bool {
	return len(password) > 0 && len(hash) > 0 && contains(hash, password)
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (s == sub || len(s) > len(sub) && search(s, sub))
}

func search(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
