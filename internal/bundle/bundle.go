// Package bundle implementa a serialização e criptografia autenticada do arquivo
// `.wgmesh` (AES-256-GCM + PBKDF2-SHA256) usado no Modo 2 (Bootstrap Offline para
// filiais só com Starlink/CGNAT via AnyDesk/RustDesk).
package bundle

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	FormatVersion    = 1
	pbkdf2Iterations = 210000
	saltLen          = 16
	keyLen           = 32
)

// Envelope é o formato JSON salvo no disco como `<site>.wgmesh`.
type Envelope struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at,omitempty"`
	SourceSite string `json:"source_site"`
	TargetSite string `json:"target_site"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Seal criptografa qualquer payload JSON com senha temporária usando AES-256-GCM.
func Seal(payload any, password, sourceSite, targetSite string, ttl time.Duration) ([]byte, error) {
	if len(password) < 6 {
		return nil, errors.New("senha do bundle .wgmesh deve ter pelo menos 6 caracteres")
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, keyLen)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	env := Envelope{
		Format:     "wgmesh-bundle",
		Version:    FormatVersion,
		CreatedAt:  now.Format(time.RFC3339),
		SourceSite: sourceSite,
		TargetSite: targetSite,
		KDF:        "pbkdf2-sha256",
		Iterations: pbkdf2Iterations,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
	}
	if ttl != 0 {
		env.ExpiresAt = now.Add(ttl).Format(time.RFC3339)
	}

	// AAD amarra metadados do envelope à tag GCM (impede adulteração de source/target/expiração).
	aad := []byte(fmt.Sprintf("%s|%d|%s|%s|%s", env.Format, env.Version, env.SourceSite, env.TargetSite, env.ExpiresAt))
	ct := gcm.Seal(nil, nonce, plain, aad)
	env.Ciphertext = base64.StdEncoding.EncodeToString(ct)

	return json.MarshalIndent(env, "", "  ")
}

// Open valida e descriptografa um arquivo `.wgmesh` para o destino `out`.
func Open(raw []byte, password string, out any) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return env, fmt.Errorf("arquivo .wgmesh invalido: %w", err)
	}
	if env.Format != "wgmesh-bundle" || env.Version != FormatVersion {
		return env, fmt.Errorf("formato/versao nao suportado: %s v%d", env.Format, env.Version)
	}
	if env.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, env.ExpiresAt)
		if err == nil && time.Now().UTC().After(exp) {
			return env, fmt.Errorf("bundle .wgmesh expirado em %s", env.ExpiresAt)
		}
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return env, fmt.Errorf("salt invalido: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return env, fmt.Errorf("nonce invalido: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return env, fmt.Errorf("ciphertext invalido: %w", err)
	}

	iters := env.Iterations
	if iters < 10000 {
		iters = pbkdf2Iterations
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iters, keyLen)
	if err != nil {
		return env, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return env, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return env, err
	}
	aad := []byte(fmt.Sprintf("%s|%d|%s|%s|%s", env.Format, env.Version, env.SourceSite, env.TargetSite, env.ExpiresAt))
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return env, errors.New("senha incorreta ou arquivo .wgmesh corrompido")
	}

	if err := json.Unmarshal(plain, out); err != nil {
		return env, fmt.Errorf("falha ao decodificar payload: %w", err)
	}
	return env, nil
}
