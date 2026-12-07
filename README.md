# WireGuard Mesh Manager (Orquestrador Multi-WAN para OPNsense)

Plugin nativo para **OPNsense 26.x+** composto por um motor em **Go estático (`CGO_ENABLED=0`, zero dependências externas)** + interface **WebGUI MVC nativa** (`VPN → WireGuard Mesh Manager`), projetado para criar, gerenciar e monitorar malhas **Multi-WAN WireGuard** entre Matriz e Filiais — incluindo ambientes com **IP Público Fixo**, **múltiplos links de fibra** e **links atrás de CGNAT**.

---

## Sumário

1. [Visão Geral e Problema Resolvido](#visão-geral-e-problema-resolvido)
2. [Funcionalidades Principais](#funcionalidades-principais)
3. [Pré-requisitos Obrigatórios](#pré-requisitos-obrigatórios)
4. [Arquitetura e Estrutura do Projeto](#arquitetura-e-estrutura-do-projeto)
5. [Compilação, Testes e Empacotamento](#compilação-testes-e-empacotamento)
6. [Instalação, Atualização e Desinstalação no OPNsense](#instalação-atualização-e-desinstalação-no-opnsense)
7. [Guia de Uso na WebGUI](#guia-de-uso-na-webgui)
8. [Referência Completa da CLI (`wgmesh`)](#referência-completa-da-cli-wgmesh)
9. [Segurança e Backups Automáticos](#segurança-e-backups-automáticos)
10. [Solução de Problemas (Troubleshooting)](#solução-de-problemas-troubleshooting)

---

## Visão Geral e Problema Resolvido

Fechar VPNs WireGuard em firewalls OPNsense com **múltiplas WANs** (ex.: WAN1 + WAN2 + link CGNAT) exige dezenas de objetos sincronizados nos dois lados: chaves Curve25519 + PSK, sub-redes `/30`, portas UDP sem conflito, regras de entrada na WAN, regras Floating de **Pinning** e **Anti-Leak**, **Source NAT `route-to` com `static-port`**, atribuição de interfaces `wgX`, **Gateways**, **SNAT simétrico** e regras de entrada com **`reply-to`**.

O **WireGuard Mesh Manager** automatiza todo esse ciclo em um único local, com dois modos de provisionamento:

- **Modo 1 — Conexão Direta via API (Filial com IP Fixo ou alcançável via VPN):** a Matriz conecta diretamente no OPNsense da filial via HTTPS (com escolha de interface de origem: LAN, Link WAN ou Túnel WG), descobre automaticamente as WANs/IPs públicos e aplica os túneis nos **dois firewalls com 1 clique**.
- **Modo 2 — Bootstrap Offline (`.wgmesh`) para Filiais em CGNAT:** quando a filial está atrás de CGNAT sem porta de entrada, a Matriz gera um arquivo `.wgmesh` criptografado (**AES-256-GCM + PBKDF2-SHA256** com validade configurável). Basta abrir a WebGUI da filial (ex.: via acesso remoto), importar o arquivo, vincular cada WAN às interfaces reais da filial e aplicar.

---

## Funcionalidades Principais

### 1. Gerenciamento de Instâncias WireGuard Existentes
- Lista todas as instâncias WireGuard já configuradas no OPNsense (`wgX`, status, porta UDP, `/30`, peers, endpoints e keepalive) sem alterar nada existente.
- **Edição automatizada com sincronização de regras:** ao editar uma instância ou seu Peer vinculado (ex.: mudança de **IP Público do Endpoint** ou **Porta UDP**), o plugin atualiza automaticamente todas as regras de **Firewall** (WAN In, Pinning, Anti-Leak) e **SNAT (`route-to`)** vinculadas.
- **Deleção automatizada em cascata:** ao deletar uma instância (com confirmação explícita), remove automaticamente a instância WG, o(s) Peer(s) exclusivos (preservando peers compartilhados), regras de Firewall e SNAT vinculadas, Gateway, membro do Gateway Group e atribuição de interface `optN`.

### 2. Criação de Múltiplos Túneis (Multi-WAN)
- **Fluxo simples por pares de interfaces:** adicione 1 ou vários túneis de uma vez escolhendo apenas `Interface Local → Interface da Filial`.
- **Detecção automática de rede:** detecta IPs públicos ativos (PPPoE, DHCP, IP estático, VLAN via `net.InterfaceByName` + fallback `ifconfig`), identifica automaticamente interfaces CGNAT e normaliza a rede LAN (`10.0.10.1/24` → `10.0.10.0/24`).
- **Inversão automática de papel (CGNAT × IP Público):**
  - **Local = CGNAT × Filial = IP Público:** o lado local atua como **Iniciador (Peer)** com `Endpoint` apontando para o IP público da filial e `Keepalive = 25s` (sem abrir WAN In local); a filial atua como **Respondedor** com WAN In aberta e Endpoint vazio.
  - **Local = IP Público × Filial = CGNAT:** inverso automático.
  - **IP Público × IP Público:** bidirecional com `Keepalive = 25s` e WAN In nos dois lados.
  - **CGNAT × CGNAT:** **bloqueado automaticamente** na interface e no motor Go.
- **Validação cruzada contra duplicidade:** ao conectar via API, cruza `Endpoint IP` + regras de `Pinning` (gateway da WAN) nos dois firewalls e bloqueia a criação se já existir túnel para aquele par de WANs ou porta UDP em uso.
- **Modo estritamente aditivo:** novas criações nunca removem ou sobrescrevem túneis, peers, gateways ou regras existentes; colisões de porta UDP ou `/30` abortam antes de gravar.
- **Driver OPNsense MVC em 4 passos:** executa processos PHP separados para evitar o cache interno do `ModelRelationField` no OPNsense 26.x:
  1. Categorias + Peers (`\OPNsense\WireGuard\Client`)
  2. Instâncias (`\OPNsense\WireGuard\Server`) + WAN In + Floating Pinning + Anti-Leak + SNAT `route-to` (`static-port`)
  3. Atribuição de interfaces `wgX → optN` + Gateways individuais (`\OPNsense\Routing\Gateways`)
  4. SNAT Simétrico nos túneis (`SNAT - TUNEIS WG`) + Entrada nos túneis com `reply-to`
- **Gateway Group e [Probe Link](https://github.com/mateus0032/plugin-probe-opnsense-go):** a criação de **Gateway Groups** no OPNsense e o cadastro de grupos no **[Probe Link](https://github.com/mateus0032/plugin-probe-opnsense-go)** permanecem **manuais** por design, dando total controle sobre tiers e políticas de failover.

### 3. Status ao Vivo (`wg show`)
- Aba **Status** dedicada com atualização automática a cada **2 segundos** (ativa apenas enquanto a aba está visível, com opção de pausar).
- Exibe o nome amigável da instância ao lado de `wgX`, status `UP`/`DOWN`, Endpoint ativo, **Último Handshake** formatado (`s`, `m`, `h`, `d`) e tráfego **RX / TX** em `B`, `KB`, `MB`, `GB`, `TB`.

---

## Pré-requisitos Obrigatórios

### 1. MSS Clamping (`Max MSS = 1360`) em AMBOS os firewalls (Matriz e Filial)
Os túneis WireGuard operam com **MTU 1420**, enquanto interfaces LAN/WAN operam com MTU 1500/1492 (anunciando `MSS=1460` no handshake TCP). Sem MSS Clamping, conexões HTTPS/TLS/TCP (incluindo chamadas de API via LAN/VPN) podem falhar com `write: message too long` (`EMSGSIZE`) ou travar aguardando resposta.

Configure **em ambos os firewalls (Matriz e Filial)**:
1. Acesse **Firewall → Settings → Normalization**
2. Clique em **+ (Adicionar)**:
   - **Interface:** `WireGuard (Group)`
   - **Protocol:** `TCP` (ou `any`)
   - **Max MSS:** `1360`
   - **Description:** `Clamp MSS 1360 para tuneis WireGuard (MTU 1420)`
3. Clique em **Save** e depois em **Apply**.

### 2. Plugin instalado nos dois lados (para Modo 1 — API Direta)
Para que a Matriz consiga descobrir interfaces e aplicar túneis remotamente na Filial via API, o plugin **WireGuard Mesh Manager** precisa estar instalado **também no OPNsense da Filial**.

### 3. Permissão de API Key no OPNsense remoto
O usuário dono da **API Key / API Secret** na Filial precisa ser administrador (`root`) ou possuir a permissão **`VPN: WireGuard Mesh Manager`** habilitada em **System → Access → Users**.

---

## Arquitetura e Estrutura do Projeto

```text
plugin-wg-mesh-manager/
├── cmd/wgmesh/
│   └── main.go                 # CLI principal (discover, plan, apply, bundles, API remota, update/delete, status)
├── internal/
│   ├── wgcrypto/               # Geração de chaves Curve25519 (crypto/ecdh) e PresharedKey + testes
│   ├── bundle/                 # Criptografia AES-256-GCM + PBKDF2-SHA256 + TTL (.wgmesh) + testes
│   ├── planner/                # Planejador Multi-WAN (pares, CGNAT, portas, /30, Pinning, Anti-Leak, SNAT) + testes
│   ├── opnsense/               # Driver OPNsense (discover config.xml/ifconfig, apply 4-step MVC, update/delete, status) + testes
│   └── remoteapi/              # Cliente HTTPS do Modo 1 (bind de IP de origem LAN/LINK/WG + MTU-safe TLS)
├── plugin-wgmesh/              # Arquivos instalados em /usr/local/ no OPNsense
│   └── usr/local/opnsense/
│       ├── mvc/app/
│       │   ├── controllers/OPNsense/WGMesh/
│       │   │   ├── IndexController.php
│       │   │   └── Api/ServiceController.php
│       │   ├── models/OPNsense/WGMesh/
│       │   │   ├── Menu/Menu.xml
│       │   │   └── ACL/ACL.xml
│       │   └── views/OPNsense/WGMesh/
│       │       └── index.volt
│       └── service/conf/actions.d/
│           └── actions_wgmesh.conf
├── scripts/
│   ├── install-opnsense.sh     # Instala binário, MVC, limpa caches de menu/ACL e reinicia configd/webgui
│   └── uninstall-opnsense.sh   # Remove apenas arquivos do plugin (nunca altera /conf/config.xml)
├── Makefile
└── go.mod                      # Go 1.26+, zero dependências externas
```

---

## Compilação, Testes e Empacotamento

Requisitos na máquina de build (macOS/Linux): **Go 1.24+** (testado com Go 1.26.4).

```sh
# 1. Rodar todos os testes unitários com detector de race conditions
make test

# 2. Compilar apenas o binário estático FreeBSD amd64
make build-freebsd

# 3. Compilar + gerar pacote completo dist/opnsense-wgmesh-1.0.0-freebsd-amd64.tar.gz
make package

# 4. Limpar artefatos de build
make clean
```

---

## Instalação, Atualização e Desinstalação no OPNsense

### Instalar ou Atualizar via SSH

#### Opção A — Usuário não-root com `sudo` e porta SSH customizada (ex.: porta `2222`)
```sh
# 1. Enviar o pacote para o OPNsense (ajuste usuário, porta e IP conforme o firewall)
scp -P 2222 dist/opnsense-wgmesh-1.0.0-freebsd-amd64.tar.gz usuario@<IP_DO_FIREWALL>:/tmp/

# 2. Extrair e executar o instalador
ssh -t -p 2222 usuario@<IP_DO_FIREWALL> 'rm -rf /tmp/wgmesh-pkg && mkdir -p /tmp/wgmesh-pkg && tar -xzf /tmp/opnsense-wgmesh-1.0.0-freebsd-amd64.tar.gz -C /tmp/wgmesh-pkg && sudo sh /tmp/wgmesh-pkg/scripts/install-opnsense.sh'
```

#### Opção B — Usuário `root` (porta padrão `22`; adicione `-P PORTA` / `-p PORTA` se customizada)
```sh
# 1. Enviar o pacote para o OPNsense
scp dist/opnsense-wgmesh-1.0.0-freebsd-amd64.tar.gz root@<IP_DO_FIREWALL>:/tmp/

# 2. Extrair e executar o instalador
ssh root@<IP_DO_FIREWALL> 'rm -rf /tmp/wgmesh-pkg && mkdir -p /tmp/wgmesh-pkg && tar -xzf /tmp/opnsense-wgmesh-1.0.0-freebsd-amd64.tar.gz -C /tmp/wgmesh-pkg && sh /tmp/wgmesh-pkg/scripts/install-opnsense.sh'
```

#### Validar a instalação via SSH (opcional)
```sh
ssh -t -p 2222 usuario@<IP_DO_FIREWALL> 'sudo wgmesh version && sudo wgmesh status'
```

Após instalar, faça **Ctrl+Shift+R** (ou **Cmd+Shift+R**) na WebGUI do OPNsense e acesse **VPN → WireGuard Mesh Manager**.

> O instalador copia apenas o binário `/usr/local/bin/wgmesh`, os arquivos MVC e `actions_wgmesh.conf`, limpa os caches de menu/ACL (`/usr/local/opnsense/mvc/app/cache/*`, `/var/lib/php/tmp/opnsense_*`) e recarrega o `configd` + WebGUI. **O `/conf/config.xml` não é modificado durante a instalação.**

### Desinstalar (preservando 100% do `/conf/config.xml`)

```sh
ssh -t -p 2222 usuario@<IP_DO_FIREWALL> 'sudo sh /tmp/wgmesh-pkg/scripts/uninstall-opnsense.sh'
```

---

## Guia de Uso na WebGUI

Acesse **VPN → WireGuard Mesh Manager**:

1. **Aba `Instâncias WireGuard`:**
   - Exibe todas as instâncias WireGuard existentes no firewall com busca em tempo real.
   - **Editar:** abre o modal com os dados da Instância e do Peer vinculado; mantenha marcada a opção de sincronização para propagar alterações de IP Público e Porta UDP automaticamente para as regras de Firewall e SNAT.
   - **Deletar:** remove a instância e limpa em cascata Peer exclusivo, regras de Firewall/SNAT, Gateway e interface `optN` vinculada.
2. **Aba `Criar Túneis (Multi-WAN)`:**
   - **Passo 1:** escolha entre **Conectar direto na Filial via API** (informando URL, interface de origem `LAN`/`LINK`/`WG`, API Key e Secret) ou **Gerar arquivo `.wgmesh`** (para filiais atrás de CGNAT).
   - **Passo 2:** clique em **+ Adicionar Túnel** para vincular 1 ou mais pares `Interface Local → Interface da Filial`. Confira a **Porta UDP** (sugerida automaticamente) e o badge de direção/validação.
   - **Passo 3:** clique em **Simular (Dry-Run)** para revisar tudo antes, e depois em **Criar Túneis na Matriz + Filial (API)** ou **Aplicar Aqui e Baixar `.wgmesh` da Filial**.
3. **Aba `Importar .wgmesh (Filial)`:**
   - Selecione o arquivo `.wgmesh` gerado na Matriz, digite a senha temporária e clique em **Descriptografar e Visualizar**.
   - Associe cada WAN do bundle à interface/gateway real da filial no seletor exibido.
   - Use **Simular (Dry-Run)** e depois **Aplicar na Filial (Aditivo)**.
4. **Aba `Status`:**
   - Monitoramento em tempo real (`wg show`) com atualização automática a cada **2 segundos**, handshake formatado e contadores RX/TX legíveis.

---

## Referência Completa da CLI (`wgmesh`)

Todos os subcomandos podem ser executados diretamente via SSH no OPNsense (como `root` ou com `sudo`):

```sh
# Versão instalada
wgmesh version

# Inventário somente leitura (WANs, IPs públicos, LAN normalizada, instâncias, peers, gateways, regras)
wgmesh discover

# Status ao vivo dos túneis (JSON)
wgmesh status

# Gerar plano espelhado (LocalPlan + RemotePlan) a partir de um PlanRequest JSON
wgmesh plan -in request.json -out mesh_plan.json

# Simular (dry-run) ou aplicar um SitePlan localmente (modo aditivo com backup automático)
wgmesh apply -in site_plan.json -dry-run
wgmesh apply -in site_plan.json

# Exportar, inspecionar e importar bundle criptografado .wgmesh (Modo CGNAT / Offline)
wgmesh export-bundle -in mesh_plan.json -out filial.wgmesh -pass "SenhaForte123" -ttl-hours 24
wgmesh inspect-bundle -in filial.wgmesh -pass "SenhaForte123"
wgmesh import-bundle -in filial.wgmesh -pass "SenhaForte123" -wanmap wanmap.json -dry-run
wgmesh import-bundle -in filial.wgmesh -pass "SenhaForte123" -wanmap wanmap.json

# Descobrir ou aplicar remotamente via API HTTPS (Modo IP Fixo / VPN)
wgmesh discover-remote -url "https://<IP_FILIAL>:<PORTA>" -source-ip "<IP_ORIGEM_LOCAL>" -key "KEY" -secret "SECRET" -insecure
wgmesh push-remote -url "https://<IP_FILIAL>:<PORTA>" -source-ip "<IP_ORIGEM_LOCAL>" -key "KEY" -secret "SECRET" -in remote_plan.json -dry-run

# Editar ou deletar túnel existente (com sincronização/limpeza de regras + backup)
wgmesh update-tunnel -req update.json
wgmesh delete-tunnel -uuid "<server-uuid>"
```

---

## Segurança e Backups Automáticos

- **Backup prévio obrigatório:** toda operação de escrita (`apply`, `update-tunnel`, `delete-tunnel`) salva automaticamente uma cópia do `/conf/config.xml` antes de qualquer alteração:
  - `/conf/config.xml.bak_wgmesh_<YYYYMMDD_HHMMSS>`
  - `/conf/config.xml.bak_wgmesh_upd_<YYYYMMDD_HHMMSS>`
  - `/conf/config.xml.bak_wgmesh_del_<YYYYMMDD_HHMMSS>`
- **Credenciais de API protegidas:** API Key e Secret são enviadas ao `wgmesh` via arquivo temporário com permissão `0600` e removidas imediatamente após a execução (nunca expostas na linha de comando ou em `ps`).
- **Bundles `.wgmesh` cifrados:** utilizam **AES-256-GCM** com chave derivada por **PBKDF2-SHA256** (210.000 iterações), salt aleatório e timestamp de expiração (TTL).

---

## Solução de Problemas (Troubleshooting)

| Sintoma | Causa | Solução |
| :--- | :--- | :--- |
| **Menu `WireGuard Mesh Manager` não aparece em VPN** | Cache de menu/ACL do OPNsense 26.x não limpo ou usuário sem permissão | Execute `sudo rm -rf /usr/local/opnsense/mvc/app/cache/* /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json && sudo /usr/local/sbin/pluginctl -c webgui` e dê **F5**. |
| **`HTTP 404` ao conectar na Filial via API** | Plugin ainda não instalado no OPNsense da Filial | Instale o mesmo pacote `.tar.gz` na Filial. |
| **`HTTP 401` ou `HTTP 403` na API remota** | API Key/Secret incorretos ou usuário sem ACL | Verifique a chave/secret e marque a permissão `VPN: WireGuard Mesh Manager` no usuário da Filial. |
| **`write: message too long` ou `timeout while awaiting headers` via LAN/VPN** | Falta de MSS Clamping nos túneis WireGuard (MTU 1420) ou conexão saindo pelo link default | Configure **Max MSS = `1360`** em **Firewall → Settings → Normalization** (`WireGuard (Group)`) **em ambos os firewalls** e selecione a interface **`[LAN]`** no campo *Sair pela Interface*. |
| **Par bloqueado `CGNAT × CGNAT`** | Ambas as WANs estão atrás de CGNAT | Pelo menos um dos lados precisa ter IP público fixo para receber o handshake inicial. |

---

## Licença

Este projeto está licenciado sob a **MIT License** — consulte o arquivo [LICENSE](LICENSE) para mais detalhes.
