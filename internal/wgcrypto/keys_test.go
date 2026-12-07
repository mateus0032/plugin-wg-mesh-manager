package wgcrypto

import "testing"

func TestGenerateKeyPairAndPSK(t *testing.T) {
	k1, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(k1.PrivateKey) != 44 || len(k1.PublicKey) != 44 {
		t.Fatalf("chaves devem ter 44 chars base64: priv=%d pub=%d", len(k1.PrivateKey), len(k1.PublicKey))
	}
	if k1.PrivateKey == k2.PrivateKey || k1.PublicKey == k2.PublicKey {
		t.Fatalf("chaves geradas nao podem ser iguais")
	}
	psk, err := GeneratePresharedKey()
	if err != nil || len(psk) != 44 {
		t.Fatalf("PSK invalida: err=%v len=%d", err, len(psk))
	}
}
