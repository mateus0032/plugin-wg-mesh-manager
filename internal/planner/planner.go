// Package planner calcula a topologia Multi-WAN WireGuard completa entre dois sites
// (Matriz <-> Filial ou Filial <-> Filial), gerando planos declarativos espelhados
// para ambos os lados com:
//   - Chaves Curve25519 + PSK por túnel
//   - Sub-redes /30 e portas UDP sequenciais sem conflito
//   - Regras de Floating Pinning + Anti-Leak
//   - Regras de Source NAT route-to (static-port) + SNAT simétrico por túnel
//   - Regras de entrada em cada túnel com reply-to explícito
//   - Regras de acesso local do próprio firewall ((self)) com Anti-Leak
//   - Gateways, Gateway Group e entrada pronta para o ProbeLink.
package planner

import (
	"fmt"
	"strings"

	"github.com/mateus0032/plugin-wg-mesh-manager/internal/wgcrypto"
)

// WANSpec descreve uma interface WAN de um firewall.
type WANSpec struct {
	ID          string `json:"id"`           // Ex: "opt1", "opt2", "wan" (no modo offline pode ser remapeado na importação)
	Code        string `json:"code"`         // Sigla curta para nome de túnel: "TOP", "ALL", "STAR", "SATT", "PD"
	Name        string `json:"name"`         // Nome amigável: "TOPFIBRA", "STARLINK"
	GatewayName string `json:"gateway_name"` // Ex: "TOPFIBRA_PPPOE", "STARLINK_DHCP"
	PublicIP    string `json:"public_ip"`    // IP público fixo ou DDNS (vazio se CGNAT)
	IsCGNAT     bool   `json:"is_cgnat"`     // true para Starlink / CGNAT (não aceita conexões de entrada)
}

// SiteSpec descreve um site (Matriz ou Filial).
type SiteSpec struct {
	Name      string    `json:"name"`       // Ex: "Matriz", "Filial Porto"
	Code      string    `json:"code"`       // Sigla curta: "MTZ", "JRA", "PRT"
	LANCIDR   string    `json:"lan_cidr"`   // Ex: "192.168.0.0/24"
	LANAlias  string    `json:"lan_alias"`  // Ex: "REDE_JUARA_MATRIZ" (opcional)
	VPNSource string    `json:"vpn_source"` // Alias de origens para SNAT simétrico (ex: "REDES_VPN_OUTBOUND")
	WANs      []WANSpec `json:"wans"`
}

// PairSelection define um par desejado (WAN do Hub × WAN da Filial) e porta UDP opcional.
type PairSelection struct {
	LocalWANCode  string `json:"local_wan_code"`
	RemoteWANCode string `json:"remote_wan_code"`
	Port          int    `json:"port,omitempty"`
}

// PlanRequest concentra todos os parâmetros para gerar a malha entre dois sites.
type PlanRequest struct {
	LocalSite       SiteSpec        `json:"local_site"`
	RemoteSite      SiteSpec        `json:"remote_site"`
	Pairs           []PairSelection `json:"pairs"`
	BasePort        int             `json:"base_port"`         // Ex: 51530
	TunnelPrefix    string          `json:"tunnel_prefix"`     // Ex: "10.250"
	SiteBlock       int             `json:"site_block"`        // Ex: 40 -> 10.250.41.0/30, 10.250.42.0/30...
	EnableSelfRoute bool            `json:"enable_self_route"` // Regra (self) para SSH/ping do próprio firewall
	EnableProbeLink bool            `json:"enable_probelink"`  // Registrar Gateway Group no ProbeLink
}

// TunnelPlan descreve um túnel WireGuard + todos os objetos associados de UM lado.
type TunnelPlan struct {
	Index             int      `json:"index"`
	Name              string   `json:"name"`          // Ex: "WG_MTZ_TOP_PRT_STAR"
	GatewayName       string   `json:"gateway_name"`  // Ex: "GW_MTZ_TOP_PRT_STAR"
	LocalWANCode      string   `json:"local_wan_code"`
	LocalWANID        string   `json:"local_wan_id"`
	LocalWANName      string   `json:"local_wan_name"`
	LocalWANGateway   string   `json:"local_wan_gateway"`
	OtherWANIDs       []string `json:"other_wan_ids"`
	OtherWANNames     []string `json:"other_wan_names"`
	LocalTunnelIP     string   `json:"local_tunnel_ip"`  // Ex: "10.250.41.1"
	RemoteTunnelIP    string   `json:"remote_tunnel_ip"` // Ex: "10.250.41.2"
	TunnelCIDR        string   `json:"tunnel_cidr"`      // Ex: "10.250.41.1/30"
	ListenPort        int      `json:"listen_port"`
	EndpointIP        string   `json:"endpoint_ip"` // Preenchido quando o lado remoto tem IP fixo
	EndpointPort      int      `json:"endpoint_port"`
	Keepalive         int      `json:"keepalive"` // 25 quando local é CGNAT ou bidirecional
	LocalPrivateKey   string   `json:"local_private_key"`
	LocalPublicKey    string   `json:"local_public_key"`
	RemotePublicKey   string   `json:"remote_public_key"`
	PresharedKey      string   `json:"preshared_key"`
	NeedWANInbound    bool     `json:"need_wan_inbound"`    // true se local tem IP fixo
	NeedOutboundPin   bool     `json:"need_outbound_pin"`   // true se local inicia para EndpointIP
	NeedSNATRouteTo   bool     `json:"need_snat_route_to"`  // true se local inicia e há múltiplas WANs
	RemoteSiteName    string   `json:"remote_site_name"`
	RemoteSiteCode    string   `json:"remote_site_code"`
	RemoteLANCIDR     string   `json:"remote_lan_cidr"`
}

// SitePlan é o plano completo pronto para aplicar em UM firewall (Local ou Remoto).
type SitePlan struct {
	PlanVersion     int          `json:"plan_version"`
	LocalSite       SiteSpec     `json:"local_site"`
	RemoteSite      SiteSpec     `json:"remote_site"`
	GatewayGroup    string       `json:"gateway_group"`    // Ex: "ROTA_WG_FILIAL_NOVA"
	SiteCategory    string       `json:"site_category"`    // Ex: "WG - FILIAL NOVA"
	EnableSelfRoute bool         `json:"enable_self_route"`
	EnableProbeLink bool         `json:"enable_probelink"`
	Tunnels         []TunnelPlan `json:"tunnels"`
}

// MeshPlan contém os dois planos espelhados (Hub e Filial) + avisos de pares ignorados.
type MeshPlan struct {
	LocalPlan  SitePlan `json:"local_plan"`
	RemotePlan SitePlan `json:"remote_plan"`
	Warnings   []string `json:"warnings,omitempty"`
}

func findWAN(site SiteSpec, code string) (WANSpec, bool) {
	u := strings.ToUpper(strings.TrimSpace(code))
	for _, w := range site.WANs {
		if strings.ToUpper(strings.TrimSpace(w.Code)) == u || strings.EqualFold(w.Name, code) || strings.EqualFold(w.ID, code) {
			return w, true
		}
	}
	return WANSpec{}, false
}

func otherWANs(site SiteSpec, selectedCode string) ([]string, []string) {
	var ids, names []string
	u := strings.ToUpper(strings.TrimSpace(selectedCode))
	for _, w := range site.WANs {
		if strings.ToUpper(strings.TrimSpace(w.Code)) == u {
			continue
		}
		if w.ID != "" {
			ids = append(ids, w.ID)
		}
		names = append(names, w.Name)
	}
	return ids, names
}

func sanitizeGroupCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "_")
	s = strings.ReplaceAll(s, "-", "_")
	return s
}

// BuildMeshPlan gera os planos espelhados para o Hub (Local) e para a Filial (Remote).
func BuildMeshPlan(req PlanRequest) (*MeshPlan, error) {
	if req.LocalSite.Code == "" || req.RemoteSite.Code == "" {
		return nil, fmt.Errorf("codigos dos sites local e remoto sao obrigatorios")
	}
	if len(req.Pairs) == 0 {
		return nil, fmt.Errorf("selecione pelo menos um par de WANs")
	}
	if req.BasePort <= 0 {
		req.BasePort = 51530
	}
	if req.TunnelPrefix == "" {
		req.TunnelPrefix = "10.250"
	}
	if req.SiteBlock <= 0 {
		req.SiteBlock = 40
	}

	localCode := sanitizeGroupCode(req.LocalSite.Code)
	remoteCode := sanitizeGroupCode(req.RemoteSite.Code)

	mp := &MeshPlan{
		LocalPlan: SitePlan{
			PlanVersion:     1,
			LocalSite:       req.LocalSite,
			RemoteSite:      req.RemoteSite,
			GatewayGroup:    "ROTA_WG_" + remoteCode,
			SiteCategory:    "WG - " + strings.ToUpper(strings.TrimSpace(req.RemoteSite.Name)),
			EnableSelfRoute: req.EnableSelfRoute,
			EnableProbeLink: req.EnableProbeLink,
		},
		RemotePlan: SitePlan{
			PlanVersion:     1,
			LocalSite:       req.RemoteSite,
			RemoteSite:      req.LocalSite,
			GatewayGroup:    "ROTA_WG_" + localCode,
			SiteCategory:    "WG - " + strings.ToUpper(strings.TrimSpace(req.LocalSite.Name)),
			EnableSelfRoute: req.EnableSelfRoute,
			EnableProbeLink: req.EnableProbeLink,
		},
	}

	idx := 0
	for _, p := range req.Pairs {
		lw, okL := findWAN(req.LocalSite, p.LocalWANCode)
		rw, okR := findWAN(req.RemoteSite, p.RemoteWANCode)
		if !okL || !okR {
			mp.Warnings = append(mp.Warnings, fmt.Sprintf("Par ignorado (%s x %s): WAN nao encontrada", p.LocalWANCode, p.RemoteWANCode))
			continue
		}

		// Regra fundamental: CGNAT x CGNAT não fecha túnel direto!
		localHasPublic := !lw.IsCGNAT && strings.TrimSpace(lw.PublicIP) != ""
		remoteHasPublic := !rw.IsCGNAT && strings.TrimSpace(rw.PublicIP) != ""
		if !localHasPublic && !remoteHasPublic {
			mp.Warnings = append(mp.Warnings, fmt.Sprintf("Par bloqueado (%s/%s x %s/%s): ambos estao em CGNAT/sem IP publico",
				localCode, lw.Code, remoteCode, rw.Code))
			continue
		}

		idx++
		port := p.Port
		if port <= 0 {
			port = req.BasePort + (idx - 1)
		}
		octet3 := req.SiteBlock + idx
		if octet3 > 254 {
			return nil, fmt.Errorf("estouro de sub-rede /30 (terceiro octeto > 254)")
		}
		localIP := fmt.Sprintf("%s.%d.1", req.TunnelPrefix, octet3)
		remoteIP := fmt.Sprintf("%s.%d.2", req.TunnelPrefix, octet3)

		kLocal, err := wgcrypto.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		kRemote, err := wgcrypto.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		psk, err := wgcrypto.GeneratePresharedKey()
		if err != nil {
			return nil, err
		}

		lOtherIDs, lOtherNames := otherWANs(req.LocalSite, lw.Code)
		rOtherIDs, rOtherNames := otherWANs(req.RemoteSite, rw.Code)

		lName := fmt.Sprintf("WG_%s_%s_%s_%s", localCode, sanitizeGroupCode(lw.Code), remoteCode, sanitizeGroupCode(rw.Code))
		rName := fmt.Sprintf("WG_%s_%s_%s_%s", remoteCode, sanitizeGroupCode(rw.Code), localCode, sanitizeGroupCode(lw.Code))

		// Direção de iniciação: quem fala com IP público remoto precisa de Endpoint + Pinning + SNAT route-to
		localInitiates := remoteHasPublic
		remoteInitiates := localHasPublic

		localKeepalive := 0
		if lw.IsCGNAT || (localHasPublic && remoteHasPublic) {
			localKeepalive = 25
		}
		remoteKeepalive := 0
		if rw.IsCGNAT || (localHasPublic && remoteHasPublic) {
			remoteKeepalive = 25
		}

		lTun := TunnelPlan{
			Index:           idx,
			Name:            lName,
			GatewayName:     "GW_" + strings.TrimPrefix(lName, "WG_"),
			LocalWANCode:    lw.Code,
			LocalWANID:      lw.ID,
			LocalWANName:    lw.Name,
			LocalWANGateway: lw.GatewayName,
			OtherWANIDs:     lOtherIDs,
			OtherWANNames:   lOtherNames,
			LocalTunnelIP:   localIP,
			RemoteTunnelIP:  remoteIP,
			TunnelCIDR:      localIP + "/30",
			ListenPort:      port,
			Keepalive:       localKeepalive,
			LocalPrivateKey: kLocal.PrivateKey,
			LocalPublicKey:  kLocal.PublicKey,
			RemotePublicKey: kRemote.PublicKey,
			PresharedKey:    psk,
			NeedWANInbound:  localHasPublic,
			NeedOutboundPin: localInitiates && len(req.LocalSite.WANs) > 1,
			NeedSNATRouteTo: localInitiates && len(req.LocalSite.WANs) > 1,
			RemoteSiteName:  req.RemoteSite.Name,
			RemoteSiteCode:  remoteCode,
			RemoteLANCIDR:   req.RemoteSite.LANCIDR,
		}
		if localInitiates {
			lTun.EndpointIP = strings.TrimSpace(rw.PublicIP)
			lTun.EndpointPort = port
		}

		rTun := TunnelPlan{
			Index:           idx,
			Name:            rName,
			GatewayName:     "GW_" + strings.TrimPrefix(rName, "WG_"),
			LocalWANCode:    rw.Code,
			LocalWANID:      rw.ID,
			LocalWANName:    rw.Name,
			LocalWANGateway: rw.GatewayName,
			OtherWANIDs:     rOtherIDs,
			OtherWANNames:   rOtherNames,
			LocalTunnelIP:   remoteIP,
			RemoteTunnelIP:  localIP,
			TunnelCIDR:      remoteIP + "/30",
			ListenPort:      port,
			Keepalive:       remoteKeepalive,
			LocalPrivateKey: kRemote.PrivateKey,
			LocalPublicKey:  kRemote.PublicKey,
			RemotePublicKey: kLocal.PublicKey,
			PresharedKey:    psk,
			NeedWANInbound:  remoteHasPublic,
			NeedOutboundPin: remoteInitiates && len(req.RemoteSite.WANs) > 1,
			NeedSNATRouteTo: remoteInitiates && len(req.RemoteSite.WANs) > 1,
			RemoteSiteName:  req.LocalSite.Name,
			RemoteSiteCode:  localCode,
			RemoteLANCIDR:   req.LocalSite.LANCIDR,
		}
		if remoteInitiates {
			rTun.EndpointIP = strings.TrimSpace(lw.PublicIP)
			rTun.EndpointPort = port
		}

		mp.LocalPlan.Tunnels = append(mp.LocalPlan.Tunnels, lTun)
		mp.RemotePlan.Tunnels = append(mp.RemotePlan.Tunnels, rTun)
	}

	if len(mp.LocalPlan.Tunnels) == 0 {
		return nil, fmt.Errorf("nenhum par valido gerado (verifique se ao menos um lado tem IP publico fixo)")
	}

	return mp, nil
}

// RemapLocalWANs permite que uma filial importando um `.wgmesh` associe os códigos
// lógicos de WAN (ex: "STAR") aos IDs/gateways reais daquele firewall (ex: "opt3" / "STARLINK_DHCP").
func (sp *SitePlan) RemapLocalWANs(wanMap map[string]WANSpec) {
	if len(wanMap) == 0 {
		return
	}
	// Atualiza lista de WANs do site local
	newWANs := make([]WANSpec, 0, len(sp.LocalSite.WANs))
	for _, w := range sp.LocalSite.WANs {
		if mapped, ok := wanMap[strings.ToUpper(w.Code)]; ok {
			w.ID = mapped.ID
			if mapped.Name != "" {
				w.Name = mapped.Name
			}
			if mapped.GatewayName != "" {
				w.GatewayName = mapped.GatewayName
			}
		}
		newWANs = append(newWANs, w)
	}
	sp.LocalSite.WANs = newWANs

	for i := range sp.Tunnels {
		t := &sp.Tunnels[i]
		if mapped, ok := wanMap[strings.ToUpper(t.LocalWANCode)]; ok {
			t.LocalWANID = mapped.ID
			if mapped.Name != "" {
				t.LocalWANName = mapped.Name
			}
			if mapped.GatewayName != "" {
				t.LocalWANGateway = mapped.GatewayName
			}
		}
		t.OtherWANIDs, t.OtherWANNames = otherWANs(sp.LocalSite, t.LocalWANCode)
		t.NeedOutboundPin = t.EndpointIP != "" && len(sp.LocalSite.WANs) > 1
		t.NeedSNATRouteTo = t.EndpointIP != "" && len(sp.LocalSite.WANs) > 1
	}
}
