// Package wgcrypto gera pares de chaves Curve25519 (X25519) e Preshared Keys
// 100% compatíveis com WireGuard (`wg genkey` / `wg pubkey` / `wg genpsk`)
// usando apenas a biblioteca padrão do Go (crypto/ecdh).
package wgcrypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// KeyPair representa um par de chaves WireGuard codificado em Base64 (44 chars).
type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateKeyPair gera uma nova chave privada X25519 (com clamping RFC 7748) e sua pública.
func GenerateKeyPair() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate x25519 key: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// GeneratePresharedKey gera uma PSK aleatória de 32 bytes em Base64.
func GeneratePresharedKey() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate psk: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}
