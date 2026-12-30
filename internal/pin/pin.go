// Package pin provides TLS 1.3 where each side is identified by its public key.
// Certificate dates are ignored on purpose: a machine with a dead CMOS battery
// must still be able to reach its administrator.
package pin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

func certificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nixagent"},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2120, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// PeerKey returns the key whose possession the peer proved in the handshake.
func PeerKey(cs *tls.ConnectionState) ([]byte, error) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil, errors.New("няма ключ на отсрещната страна")
	}
	key, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("неподдържан вид ключ")
	}
	return key, nil
}

func Client(key ed25519.PrivateKey, hub []byte) (*tls.Config, error) {
	cert, err := certificate(key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// Replaced by the key check below, which also runs on resumed sessions.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			got, err := PeerKey(&cs)
			if err != nil {
				return err
			}
			if !bytes.Equal(got, hub) {
				return errors.New("на този адрес отговаря друго управление")
			}
			return nil
		},
	}, nil
}

func Server(key ed25519.PrivateKey) (*tls.Config, error) {
	cert, err := certificate(key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := PeerKey(&cs)
			return err
		},
	}, nil
}
