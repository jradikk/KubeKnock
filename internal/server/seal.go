package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Sealer encrypts the secrets that the server keeps in the database, so that a copy
// of the database alone does not give them away.
type Sealer struct{ aead cipher.AEAD }

// NewSealer derives the key from a secret of at least 32 characters.
func NewSealer(secret string) (*Sealer, error) {
	if len(secret) < 32 {
		return nil, errors.New("the key for stored secrets must have at least 32 characters")
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "stored secrets", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(b)
	return &Sealer{a}, err
}

// Seal encrypts a secret for one place, and only there it can be opened again.
func (s *Sealer) Seal(place, secret string) []byte {
	return s.aead.Seal(nil, nil, []byte(secret), []byte(place))
}

// Open is the reverse of Seal.
func (s *Sealer) Open(place string, sealed []byte) (string, error) {
	b, err := s.aead.Open(nil, nil, sealed, []byte(place))
	if err != nil {
		return "", errors.New("the stored secret cannot be read, so the key of the server has changed: enter the secret again")
	}
	return string(b), nil
}

// randomToken has 256 bits.
func randomToken(prefix string) (token string, hash []byte) {
	token = prefix + rand.Text() + rand.Text()
	return token, hashToken(token)
}

func hashToken(t string) []byte { h := sha256.Sum256([]byte(t)); return h[:] }
