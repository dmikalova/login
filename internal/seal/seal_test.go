package seal

import (
	"bytes"
	"errors"
	"testing"
)

const kek = "0123456789abcdef0123456789abcdef"

func TestSealOpen(t *testing.T) {
	k, err := New(kek)
	if err != nil {
		t.Fatal(err)
	}

	sealed := k.Seal(PurposeFlow, []byte("secret"), []byte("aad"))

	got, err := k.Open(PurposeFlow, sealed, []byte("aad"))
	if err != nil || string(got) != "secret" {
		t.Fatalf("open: %q %v", got, err)
	}

	if _, err := k.Open(PurposePoW, sealed, []byte("aad")); !errors.Is(err, ErrOpen) {
		t.Fatal("another purpose opened the data")
	}

	if _, err := k.Open(PurposeFlow, sealed, []byte("other")); !errors.Is(err, ErrOpen) {
		t.Fatal("another aad opened the data")
	}

	sealed[len(sealed)-1] ^= 1
	if _, err := k.Open(PurposeFlow, sealed, []byte("aad")); !errors.Is(err, ErrOpen) {
		t.Fatal("changed data opened")
	}

	other, _ := New(kek + "x")
	if _, err := other.Open(
		PurposeFlow,
		k.Seal(PurposeFlow, []byte("s"), nil),
		nil,
	); !errors.Is(
		err,
		ErrOpen,
	) {
		t.Fatal("another KEK opened the data")
	}

	if _, err := k.Open(PurposeFlow, []byte("short"), nil); !errors.Is(err, ErrOpen) {
		t.Fatal("short data")
	}
}

func TestShortKEK(t *testing.T) {
	if _, err := New("short"); err == nil {
		t.Fatal("short KEK accepted")
	}
}

func TestMACAndTokens(t *testing.T) {
	k, _ := New(kek)
	if bytes.Equal(k.MAC(PurposePoW, []byte("x")), k.MAC(PurposeFlow, []byte("x"))) {
		t.Fatal("purposes share a key")
	}

	a, b := Token(), Token()
	if a == b || len(a) != 43 {
		t.Fatalf("tokens %q %q", a, b)
	}

	if len(Hash(a)) != 32 {
		t.Fatal("hash size")
	}
}
