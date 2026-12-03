// Package seal derives the keys of the login service from one key encryption
// key (KEK) in the config, and seals and opens data with them.
//
// Each purpose gets its own key through HKDF-SHA256, so a key of one purpose
// never opens or signs the data of another.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// The purposes of the derived keys.
const (
	PurposeSigningKey = "login signing key v1"
	PurposeFlow       = "login oauth flow v1"
	PurposePoW        = "login pow v1"
)

// MinKEK is the shortest KEK that New accepts.
const MinKEK = 32

// ErrOpen means the data is not sealed with this key, or was changed.
var ErrOpen = errors.New("cannot open the sealed data")

// Keyring holds the KEK.
type Keyring struct {
	kek []byte
}

// New returns a Keyring of a KEK of at least MinKEK bytes.
func New(kek string) (*Keyring, error) {
	if len(kek) < MinKEK {
		return nil, errors.New("the key encryption key is shorter than 32 characters")
	}

	return &Keyring{kek: []byte(kek)}, nil
}

func (k *Keyring) key(purpose string) []byte {
	b, err := hkdf.Key(sha256.New, k.kek, nil, purpose, 32)
	if err != nil {
		panic(err) // Only for a length that sha256 cannot give.
	}

	return b
}

func (k *Keyring) aead(purpose string) cipher.AEAD {
	block, err := aes.NewCipher(k.key(purpose))
	if err != nil {
		panic(err) // The key is always 32 bytes.
	}

	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}

	return g
}

// Seal encrypts and authenticates plaintext with the key of purpose. aad is
// authenticated but not encrypted.
func (k *Keyring) Seal(purpose string, plaintext, aad []byte) []byte {
	g := k.aead(purpose)
	nonce := make([]byte, g.NonceSize(), g.NonceSize()+len(plaintext)+g.Overhead())
	_, _ = rand.Read(nonce)

	return g.Seal(nonce, nonce, plaintext, aad)
}

// Open reverses Seal.
func (k *Keyring) Open(purpose string, sealed, aad []byte) ([]byte, error) {
	g := k.aead(purpose)
	if len(sealed) < g.NonceSize()+g.Overhead() {
		return nil, ErrOpen
	}

	out, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], aad)
	if err != nil {
		return nil, ErrOpen
	}

	return out, nil
}

// MAC returns the HMAC-SHA256 of data with the key of purpose.
func (k *Keyring) MAC(purpose string, data []byte) []byte {
	m := hmac.New(sha256.New, k.key(purpose))
	m.Write(data)

	return m.Sum(nil)
}

// Hash returns the SHA-256 of a token. The store keeps tokens as hashes.
func Hash(token string) []byte {
	h := sha256.Sum256([]byte(token))

	return h[:]
}

// Token returns a random token of 32 bytes, base64url.
func Token() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)

	return enc.EncodeToString(b)
}
