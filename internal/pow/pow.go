// Package pow is a self-hosted proof-of-work challenge for the email form,
// in the style of ALTCHA. It needs no third party and no cookie.
//
// The server picks a random salt with an expiry and a secret number, and
// sends SHA-256(salt + number) with an HMAC signature. The browser tries the
// numbers from 0 until the hash matches (about MaxNumber/2 hashes), and
// sends the number back. The server checks the signature, the expiry and
// the hash, and spends the challenge so that it works once.
package pow

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dmikalova/login/internal/seal"
)

// The challenge settings.
const (
	Algorithm = "SHA-256"
	// MaxNumber is the largest secret number. A browser needs about 1
	// second on a phone for the average case.
	MaxNumber = 50_000
	// Lifetime is how long a challenge is valid.
	Lifetime   = 10 * time.Minute
	maxPayload = 2048
)

// ErrInvalid means the solution is wrong, expired, forged or used.
var ErrInvalid = errors.New("invalid proof of work")

// Challenge is the JSON that the widget gets.
type Challenge struct {
	Algorithm string `json:"algorithm"`
	Challenge string `json:"challenge"`
	MaxNumber int    `json:"maxnumber"`
	Salt      string `json:"salt"`
	Signature string `json:"signature"`
}

// Solution is the JSON that the widget sends back, base64-encoded.
type Solution struct {
	Algorithm string `json:"algorithm"`
	Challenge string `json:"challenge"`
	Number    int    `json:"number"`
	Salt      string `json:"salt"`
	Signature string `json:"signature"`
}

// Spender records a used challenge. It returns false for a challenge that
// was used before.
type Spender interface {
	SpendChallenge(ctx context.Context, hash []byte, expires time.Time) (bool, error)
}

// Checker makes and checks the challenges.
type Checker struct {
	Ring      *seal.Keyring
	Spent     Spender
	MaxNumber int
	Now       func() time.Time
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}

	return time.Now()
}

func (c *Checker) max() int {
	if c.MaxNumber > 0 {
		return c.MaxNumber
	}

	return MaxNumber
}

func hashHex(salt string, n int) string {
	h := sha256.Sum256([]byte(salt + strconv.Itoa(n)))

	return hex.EncodeToString(h[:])
}

func (c *Checker) sign(challenge string) string {
	return hex.EncodeToString(c.Ring.MAC(seal.PurposePoW, []byte(challenge)))
}

// New makes a challenge.
func (c *Checker) New() (Challenge, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(c.max())+1))
	if err != nil {
		return Challenge{}, err
	}

	raw := make([]byte, 12)
	_, _ = rand.Read(raw)
	salt := hex.EncodeToString(
		raw,
	) + "?expires=" + strconv.FormatInt(
		c.now().Add(Lifetime).Unix(),
		10,
	)
	ch := hashHex(salt, int(n.Int64()))

	return Challenge{
		Algorithm: Algorithm,
		Challenge: ch,
		MaxNumber: c.max(),
		Salt:      salt,
		Signature: c.sign(ch),
	}, nil
}

// Verify checks a base64 solution and spends its challenge.
func (c *Checker) Verify(ctx context.Context, payload string) error {
	if payload == "" || len(payload) > maxPayload {
		return ErrInvalid
	}

	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return ErrInvalid
	}

	var s Solution
	if err := json.Unmarshal(
		raw,
		&s,
	); err != nil || s.Algorithm != Algorithm || s.Number < 0 ||
		s.Number > c.max() {
		return ErrInvalid
	}

	expires, ok := saltExpiry(s.Salt)
	if !ok || !c.now().Before(expires) {
		return ErrInvalid
	}

	if !hmac.Equal([]byte(s.Signature), []byte(c.sign(s.Challenge))) ||
		!hmac.Equal([]byte(s.Challenge), []byte(hashHex(s.Salt, s.Number))) {
		return ErrInvalid
	}

	sum := sha256.Sum256([]byte(s.Challenge))

	fresh, err := c.Spent.SpendChallenge(ctx, sum[:], expires)
	if err != nil {
		return err
	}

	if !fresh {
		return ErrInvalid
	}

	return nil
}

func saltExpiry(salt string) (time.Time, bool) {
	_, query, ok := strings.Cut(salt, "?")
	if !ok {
		return time.Time{}, false
	}

	v, err := url.ParseQuery(query)
	if err != nil {
		return time.Time{}, false
	}

	sec, err := strconv.ParseInt(v.Get("expires"), 10, 64)
	if err != nil {
		return time.Time{}, false
	}

	return time.Unix(sec, 0), true
}

// Solve finds the number of a challenge. Tests and the dev tools use it.
func Solve(ch Challenge) (string, bool) {
	for n := 0; n <= ch.MaxNumber; n++ {
		if hashHex(ch.Salt, n) == ch.Challenge {
			b, _ := json.Marshal(Solution{
				Algorithm: ch.Algorithm,
				Challenge: ch.Challenge,
				Number:    n,
				Salt:      ch.Salt,
				Signature: ch.Signature,
			})

			return base64.StdEncoding.EncodeToString(b), true
		}
	}

	return "", false
}
