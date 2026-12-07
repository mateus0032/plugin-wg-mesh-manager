# WireGuard Mesh Manager (Orquestrador Multi-WAN)

Plugin nativo para **OPNsense** (motor em Go estático `CGO_ENABLED=0` + WebGUI MVC) para orquestrar malhas Multi-WAN WireGuard entre Matriz e Filiais.

## Recursos
- **Descoberta automática (`wgmesh discover`):** detecta WANs, gateways, LAN e próxima porta UDP / bloco `/30` livre.
- **Planejador Multi-WAN (`internal/planner`):**
  - Gera chaves Curve25519 + PSK nativamente (`crypto/ecdh`);
  - Bloqueia automaticamente pares `CGNAT × CGNAT`;
  - Calcula direção de iniciação, `PersistentKeepalive=25`, regras de **WAN In**, **Floating Pinning**, **Anti-Leak**, **SNAT `route-to` (`static-port`)**, **SNAT simétrico**, **`reply-to`**, **Gateways/Gateway Group** e integração com **ProbeLink**.
- **Modo 1 — API Direta (`wgmesh push-remote`):** quando a filial tem IP fixo, provisiona ambos os firewalls automaticamente via HTTPS.
- **Modo 2 — Bootstrap Offline (`.wgmesh`):** quando a filial só tem Starlink/CGNAT, gera um bundle criptografado (**AES-256-GCM + PBKDF2-SHA256**) para importar na filial via AnyDesk/RustDesk.

## Build & Empacotamento
```sh
make test          # Roda testes unitários com -race
make package       # Compila FreeBSD amd64 e gera dist/opnsense-wgmesh-1.0.0-freebsd-amd64.tar.gz
```
