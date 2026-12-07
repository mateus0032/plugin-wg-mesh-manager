package bundle

import (
	"testing"
	"time"
)

func TestSealAndOpenBundle(t *testing.T) {
	type sample struct {
		Site string `json:"site"`
		Port int    `json:"port"`
	}
	in := sample{Site: "Filial Nova", Port: 51530}
	sealed, err := Seal(in, "SenhaForte123", "Matriz", "Filial Nova", time.Hour)
	if err != nil {
		t.Fatalf("Seal falhou: %v", err)
	}

	var out sample
	env, err := Open(sealed, "SenhaForte123", &out)
	if err != nil {
		t.Fatalf("Open falhou: %v", err)
	}
	if out.Site != in.Site || out.Port != in.Port || env.TargetSite != "Filial Nova" {
		t.Fatalf("payload divergente: out=%+v env=%+v", out, env)
	}

	// Senha errada deve falhar
	if _, err := Open(sealed, "SenhaErrada", &out); err == nil {
		t.Fatalf("Open deveria falhar com senha incorreta")
	}

	// Bundle expirado deve falhar
	expSealed, err := Seal(in, "SenhaForte123", "Matriz", "Filial Nova", -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(expSealed, "SenhaForte123", &out); err == nil {
		t.Fatalf("Open deveria falhar para bundle expirado")
	}
}
