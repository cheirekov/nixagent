// Package bip340 signs Nostr event IDs only. math/big has variable timing,
// so keep this offline key separate from every nixagent authority.
package bip340

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
)

func number(s string) *big.Int { v, _ := new(big.Int).SetString(s, 16); return v }

type point struct{ x, y *big.Int }

var (
	p = number("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")
	n = number("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
	g = point{number("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"), number("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")}
)

// The zero value is the point at infinity. Inputs may also be the generator.
func add(a, b point) point {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}
	top := new(big.Int).Sub(b.y, a.y)
	bottom := new(big.Int).Sub(b.x, a.x)
	if bottom.Sign() == 0 {
		if top.Sign() != 0 || a.y.Sign() == 0 {
			return point{}
		}
		top.Mul(a.x, a.x)
		top.Mul(top, big.NewInt(3))
		bottom.Lsh(a.y, 1)
	}
	slope := top.Mul(top, bottom.ModInverse(bottom, p))
	x := new(big.Int).Mul(slope, slope)
	x.Sub(x, a.x).Sub(x, b.x).Mod(x, p)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(y, slope).Sub(y, a.y).Mod(y, p)
	return point{x, y}
}

func mul(a point, k *big.Int) point {
	var r point
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = add(r, r)
		if k.Bit(i) == 1 {
			r = add(r, a)
		}
	}
	return r
}

func word(x *big.Int) []byte { return x.FillBytes(make([]byte, 32)) }

func hash(tag string, parts ...[]byte) []byte {
	t := sha256.Sum256([]byte("BIP0340/" + tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

// X-only keys stand for the point with even Y.
func even(k *big.Int) (*big.Int, point) {
	q := mul(g, k)
	if q.y.Bit(0) == 1 {
		k = new(big.Int).Sub(n, k)
		q.y = new(big.Int).Sub(p, q.y)
	}
	return k, q
}

type Key struct {
	secret *big.Int
	public point
}

func New(seed []byte) (*Key, error) {
	d := new(big.Int).SetBytes(seed)
	if len(seed) != 32 || d.Sign() == 0 || d.Cmp(n) >= 0 {
		return nil, errors.New("невалиден ключ за Nostr")
	}
	d, q := even(d)
	return &Key{d, q}, nil
}

func (k *Key) Public() []byte { return word(k.public.x) }

func (k *Key) Sign(msg []byte) ([]byte, error) {
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		return nil, err
	}
	return k.sign(msg, aux[:])
}

func (k *Key) sign(msg, aux []byte) ([]byte, error) {
	t := hash("aux", aux)
	for i, b := range word(k.secret) {
		t[i] ^= b
	}
	nonce := new(big.Int).SetBytes(hash("nonce", t, k.Public(), msg))
	nonce.Mod(nonce, n)
	if nonce.Sign() == 0 {
		return nil, errors.New("неуспешен подпис за Nostr")
	}
	nonce, r := even(nonce)
	e := new(big.Int).SetBytes(hash("challenge", word(r.x), k.Public(), msg))
	s := new(big.Int).Mul(e, k.secret)
	s.Add(s, nonce).Mod(s, n)
	sig := append(word(r.x), word(s)...)
	if !k.verify(msg, sig) {
		return nil, errors.New("грешка при проверка на собствения подпис за Nostr")
	}
	return sig, nil
}

func (k *Key) verify(msg, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	s := new(big.Int).SetBytes(sig[32:])
	if s.Cmp(n) >= 0 {
		return false
	}
	e := new(big.Int).SetBytes(hash("challenge", sig[:32], k.Public(), msg))
	e.Mod(e, n)
	r := add(mul(g, s), mul(k.public, e.Sub(n, e)))
	return r.x != nil && r.y.Bit(0) == 0 && bytes.Equal(sig[:32], word(r.x))
}
