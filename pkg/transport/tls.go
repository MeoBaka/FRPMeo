// Copyright 2023 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transport

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"
)

func newCustomTLSKeyPair(certfile, keyfile string) (*tls.Certificate, error) {
	tlsCert, err := tls.LoadX509KeyPair(certfile, keyfile)
	if err != nil {
		return nil, err
	}
	return &tlsCert, nil
}

func newRandomTLSKeyPair() (*tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	// Generate a random positive serial number with 128 bits of entropy.
	// RFC 5280 requires serial numbers to be positive integers (not zero).
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}
	// Ensure serial number is positive (not zero)
	if serialNumber.Sign() == 0 {
		serialNumber = big.NewInt(1)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour * 10),
	}

	certDER, err := x509.CreateCertificate(
		rand.Reader,
		&template,
		&template,
		&key.PublicKey,
		key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tlsCert, nil
}

// Only support one ca file to add
func newCertPool(caPath string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if err := appendCertsFromFile(pool, caPath); err != nil {
		return nil, err
	}
	return pool, nil
}

func appendCertsFromFile(pool *x509.CertPool, caPath string) error {
	caCrt, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}

	if !pool.AppendCertsFromPEM(caCrt) {
		return fmt.Errorf("failed to parse CA certificate from file %q: no valid PEM certificates found", caPath)
	}

	return nil
}

func NewServerTLSConfig(certPath, keyPath, caPath string) (*tls.Config, error) {
	base := &tls.Config{}

	if certPath == "" || keyPath == "" {
		// server will generate tls conf by itself
		cert, err := newRandomTLSKeyPair()
		if err != nil {
			return nil, err
		}
		base.Certificates = []tls.Certificate{*cert}
	} else {
		cert, err := newCustomTLSKeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}

		base.Certificates = []tls.Certificate{*cert}
	}

	if caPath != "" {
		pool, err := newCertPool(caPath)
		if err != nil {
			return nil, err
		}

		base.ClientAuth = tls.RequireAndVerifyClientCert
		base.ClientCAs = pool
	}

	return base, nil
}

func NewClientTLSConfig(certPath, keyPath, caPath, serverName string) (*tls.Config, error) {
	return NewClientTLSConfigWithSystemCA(certPath, keyPath, caPath, serverName, false)
}

// NewClientTLSConfigWithSystemCA enables verification against system CAs when
// useSystemCa is true, adding certificates from caPath if it is also set.
// Without either trust source, server certificate verification remains disabled.
func NewClientTLSConfigWithSystemCA(certPath, keyPath, caPath, serverName string, useSystemCa bool) (*tls.Config, error) {
	return newClientTLSConfig(certPath, keyPath, caPath, serverName, useSystemCa, x509.SystemCertPool)
}

func newClientTLSConfig(
	certPath, keyPath, caPath, serverName string,
	useSystemCa bool,
	systemCertPool func() (*x509.CertPool, error),
) (*tls.Config, error) {
	base := &tls.Config{}

	if certPath != "" && keyPath != "" {
		cert, err := newCustomTLSKeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}

		base.Certificates = []tls.Certificate{*cert}
	}

	base.ServerName = serverName

	switch {
	case caPath != "" && useSystemCa:
		// SystemCertPool returns a copy, so appending does not change the system pool.
		// Design basis: Go 1.26.7 crypto/x509/verify.go:559-573 first uses the
		// Windows/macOS verifier, then falls back to Go verification using only the
		// added CAs if platform verification fails. This platform behavior has not been
		// tested here; preserve the system pool instead of copying its subjects.
		pool, err := systemCertPool()
		if err != nil {
			return nil, fmt.Errorf("failed to load system CA pool: %w", err)
		}
		if pool == nil {
			return nil, fmt.Errorf("failed to load system CA pool: no pool returned")
		}
		if err := appendCertsFromFile(pool, caPath); err != nil {
			return nil, err
		}
		base.RootCAs = pool
		base.InsecureSkipVerify = false
	case caPath != "":
		pool, err := newCertPool(caPath)
		if err != nil {
			return nil, err
		}

		base.RootCAs = pool
		base.InsecureSkipVerify = false
	case useSystemCa:
		// A nil RootCAs makes crypto/tls use the host root store, through the
		// platform verifier on macOS and Windows.
		base.InsecureSkipVerify = false
	default:
		base.InsecureSkipVerify = true
	}

	return base, nil
}

func NewRandomPrivateKey() ([]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	return keyPEM, nil
}

// deriveP256PrivateKey derives a deterministic ECDSA P-256 private key from
// secretKey using HKDF-SHA-256. The key is stable across restarts so the
// visitor can pin its public key without an out-of-band cert exchange.
func deriveP256PrivateKey(secretKey string) (*ecdsa.PrivateKey, error) {
	// Derive 32 bytes: enough for a P-256 scalar.
	raw, err := hkdf.Key(sha256.New, []byte(secretKey), []byte("frp-xtcp-quic-tls-v1"), "", 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf key derivation: %w", err)
	}

	// Construct the private key scalar. We reduce mod (n-1) and add 1 to
	// guarantee d ∈ [1, n-1] without looping.
	curve := elliptic.P256()
	n := curve.Params().N
	d := new(big.Int).SetBytes(raw)
	d.Mod(d, new(big.Int).Sub(n, big.NewInt(1)))
	d.Add(d, big.NewInt(1))

	dBytes := make([]byte, 32)
	d.FillBytes(dBytes)
	return ecdsa.ParseRawPrivateKey(curve, dBytes)
}

// NewDeterministicServerTLSConfig returns a TLS config for the xtcp QUIC
// listener (provider) whose certificate is derived deterministically from
// secretKey. The cert's public key is stable so a visitor using
// NewDeterministicClientTLSConfig with the same secretKey can pin it.
func NewDeterministicServerTLSConfig(secretKey string) (*tls.Config, error) {
	privKey, err := deriveP256PrivateKey(secretKey)
	if err != nil {
		return nil, fmt.Errorf("derive server tls key: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<32-1, 0),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, fmt.Errorf("create deterministic cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("marshal ec key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{tlsCert}}, nil
}

// NewDeterministicClientTLSConfig returns a TLS config for the xtcp QUIC
// visitor that pins the server's public key instead of trusting a CA. The
// expected public key is derived from secretKey, matching the provider's cert
// created by NewDeterministicServerTLSConfig. Any certificate presenting a
// different public key is rejected — including a MITM using its own cert.
func NewDeterministicClientTLSConfig(secretKey, serverName string) (*tls.Config, error) {
	privKey, err := deriveP256PrivateKey(secretKey)
	if err != nil {
		return nil, fmt.Errorf("derive client tls key: %w", err)
	}
	expectedPub, err := privKey.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("derive client tls key: marshal expected public key: %w", err)
	}

	return &tls.Config{
		ServerName:             serverName,
		InsecureSkipVerify:     true, // CA chain not applicable; we pin the public key below.
		SessionTicketsDisabled: true, // Prevent session resumption from bypassing VerifyPeerCertificate.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("xtcp quic: no peer certificate presented")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("xtcp quic: parse peer certificate: %w", err)
			}
			peerPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				return fmt.Errorf("xtcp quic: unexpected peer key type %T", cert.PublicKey)
			}
			peerBytes, err := peerPub.Bytes()
			if err != nil || !bytes.Equal(peerBytes, expectedPub) {
				return fmt.Errorf("xtcp quic: peer public key does not match secretKey (possible MITM)")
			}
			return nil
		},
	}, nil
}
