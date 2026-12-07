// Package opnsense implementa o driver de descoberta (inventário completo somente leitura),
// aplicação estritamente aditiva via PHP MVC (com 2-step commit para ModelRelationField)
// e diagnóstico WireGuard para OPNsense 26.x+.
package opnsense

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mateus0032/plugin-wg-mesh-manager/internal/planner"
)

const DefaultConfigXML = "/conf/config.xml"

// ExistingInterface descreve uma interface já configurada no OPNsense.
type ExistingInterface struct {
	ID         string `json:"id"`
	Descr      string `json:"descr"`
	Device     string `json:"device"`
	IPAddr     string `json:"ipaddr"`
	LiveIP     string `json:"live_ip,omitempty"`
	Subnet     string `json:"subnet"`
	Enabled    bool   `json:"enabled"`
	Kind       string `json:"kind"` // WAN, LAN, WireGuard, Other
	Gateway    string `json:"gateway,omitempty"`
	VPNRelated bool   `json:"vpn_related"`
}

// ExistingWGServer descreve uma instância WireGuard (Local) já existente.
type ExistingWGServer struct {
	UUID          string           `json:"uuid"`
	Instance      string           `json:"instance"`
	Name          string           `json:"name"`
	Enabled       bool             `json:"enabled"`
	Port          string           `json:"port"`
	TunnelAddress string           `json:"tunnel_address"`
	PublicKey     string           `json:"public_key"`
	DisableRoutes bool             `json:"disable_routes"`
	PeerNames     []string         `json:"peer_names"`
	Peers         []ExistingWGPeer `json:"peers"`
}

// TunnelUpdateRequest define os campos editáveis de uma instância WireGuard e seu peer principal.
type TunnelUpdateRequest struct {
	ServerUUID    string `json:"server_uuid"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Port          string `json:"port"`
	TunnelAddress string `json:"tunnel_address"`
	DisableRoutes bool   `json:"disable_routes"`
	PeerUUID      string `json:"peer_uuid,omitempty"`
	PeerName      string `json:"peer_name,omitempty"`
	PeerEnabled   bool   `json:"peer_enabled"`
	PeerPubKey    string `json:"peer_pubkey,omitempty"`
	PeerPSK       string `json:"peer_psk,omitempty"`
	EndpointIP    string `json:"endpoint_ip,omitempty"`
	EndpointPort  string `json:"endpoint_port,omitempty"`
	Keepalive     string `json:"keepalive,omitempty"`
	SyncRules     bool   `json:"sync_rules"`
}

// TunnelMutateReport resume o resultado de edição ou exclusão de um túnel WireGuard.
type TunnelMutateReport struct {
	Action          string `json:"action"`
	BackupPath      string `json:"backup_path"`
	PHPOutput       string `json:"php_output"`
	FilterReloadOut string `json:"filter_reload_out,omitempty"`
}

// ExistingWGPeer descreve um Peer WireGuard já existente.
type ExistingWGPeer struct {
	UUID          string `json:"uuid"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	PublicKey     string `json:"public_key"`
	HasPSK        bool   `json:"has_psk"`
	TunnelAddress string `json:"tunnel_address"`
	Endpoint      string `json:"endpoint"`
	Keepalive     string `json:"keepalive"`
}

// ExistingGateway descreve um Gateway já existente.
type ExistingGateway struct {
	Name       string `json:"name"`
	Interface  string `json:"interface"`
	Gateway    string `json:"gateway"`
	Monitor    string `json:"monitor"`
	IPProto    string `json:"ipprotocol"`
	Disabled   bool   `json:"disabled"`
	Descr      string `json:"descr"`
	VPNRelated bool   `json:"vpn_related"`
}

// ExistingGatewayGroup descreve um Gateway Group já existente.
type ExistingGatewayGroup struct {
	Name       string   `json:"name"`
	Trigger    string   `json:"trigger"`
	Members    []string `json:"members"`
	Descr      string   `json:"descr"`
	VPNRelated bool     `json:"vpn_related"`
}

// ExistingFilterRule descreve uma regra de Firewall MVC já existente.
type ExistingFilterRule struct {
	UUID        string   `json:"uuid"`
	Enabled     bool     `json:"enabled"`
	Action      string   `json:"action"`
	Interface   string   `json:"interface"`
	Direction   string   `json:"direction"`
	Protocol    string   `json:"protocol"`
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	DestPort    string   `json:"dest_port"`
	Gateway     string   `json:"gateway"`
	Categories  []string `json:"categories"`
	Description string   `json:"description"`
	VPNRelated  bool     `json:"vpn_related"`
}

// ExistingSNATRule descreve uma regra de Source NAT (Outbound) MVC já existente.
type ExistingSNATRule struct {
	UUID        string   `json:"uuid"`
	Enabled     bool     `json:"enabled"`
	Interface   string   `json:"interface"`
	Protocol    string   `json:"protocol"`
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	DestPort    string   `json:"dest_port"`
	Target      string   `json:"target"`
	StaticPort  bool     `json:"static_port"`
	Categories  []string `json:"categories"`
	Description string   `json:"description"`
	VPNRelated  bool     `json:"vpn_related"`
}

// DiscoveredState descreve todo o ambiente atual detectado no OPNsense local (somente leitura).
type DiscoveredState struct {
	Hostname          string                 `json:"hostname"`
	LANCIDR           string                 `json:"lan_cidr"`
	WANs              []planner.WANSpec      `json:"wans"`
	NextFreePort      int                    `json:"next_free_port"`
	NextFreeSiteBlock int                    `json:"next_free_site_block"`
	ExistingWGCount   int                    `json:"existing_wg_count"`
	Interfaces        []ExistingInterface    `json:"interfaces"`
	WGServers         []ExistingWGServer     `json:"wg_servers"`
	WGPeers           []ExistingWGPeer       `json:"wg_peers"`
	Gateways          []ExistingGateway      `json:"gateways"`
	GatewayGroups     []ExistingGatewayGroup `json:"gateway_groups"`
	FilterRules       []ExistingFilterRule   `json:"filter_rules"`
	SNATRules         []ExistingSNATRule     `json:"snat_rules"`
}

// TunnelLiveStatus representa o status ao vivo de um túnel WireGuard (`wg show`).
type TunnelLiveStatus struct {
	Interface       string `json:"interface"`
	PublicKey       string `json:"public_key"`
	Endpoint        string `json:"endpoint"`
	LatestHandshake int64  `json:"latest_handshake"`
	HandshakeAgeSec int64  `json:"handshake_age_sec"`
	RxBytes         int64  `json:"rx_bytes"`
	TxBytes         int64  `json:"tx_bytes"`
	Up              bool   `json:"up"`
}

// ApplyReport resume o resultado da aplicação (ou dry-run) de um SitePlan.
type ApplyReport struct {
	DryRun          bool     `json:"dry_run"`
	AdditiveOnly    bool     `json:"additive_only"`
	BackupPath      string   `json:"backup_path,omitempty"`
	TunnelsPlanned  int      `json:"tunnels_planned"`
	GatewayGroup    string   `json:"gateway_group"`
	Actions         []string `json:"actions"`
	PHPOutput       string   `json:"php_output,omitempty"`
	FilterReloadOut string   `json:"filter_reload_out,omitempty"`
}

type xmlGatewayItem struct {
	Interface string `xml:"interface"`
	Name      string `xml:"name"`
	Gateway   string `xml:"gateway"`
	Monitor   string `xml:"monitor"`
	IPProto   string `xml:"ipprotocol"`
	Disabled  string `xml:"disabled"`
	Descr     string `xml:"descr"`
}

type xmlGatewayGroup struct {
	Name    string   `xml:"name"`
	Trigger string   `xml:"trigger"`
	Items   []string `xml:"item"`
	Descr   string   `xml:"descr"`
}

type xmlWGServer struct {
	UUID          string `xml:"uuid,attr"`
	Instance      string `xml:"instance"`
	Enabled       string `xml:"enabled"`
	Name          string `xml:"name"`
	PubKey        string `xml:"pubkey"`
	Port          string `xml:"port"`
	TunnelAddress string `xml:"tunneladdress"`
	Peers         string `xml:"peers"`
	DisableRoutes string `xml:"disableroutes"`
}

type xmlWGClient struct {
	UUID          string `xml:"uuid,attr"`
	Enabled       string `xml:"enabled"`
	Name          string `xml:"name"`
	PubKey        string `xml:"pubkey"`
	PSK           string `xml:"psk"`
	TunnelAddress string `xml:"tunneladdress"`
	ServerAddress string `xml:"serveraddress"`
	ServerPort    string `xml:"serverport"`
	Keepalive     string `xml:"keepalive"`
}

type xmlCategory struct {
	UUID  string `xml:"uuid,attr"`
	Name  string `xml:"name"`
	Color string `xml:"color"`
}

type xmlFilterRule struct {
	UUID            string `xml:"uuid,attr"`
	Enabled         string `xml:"enabled"`
	Action          string `xml:"action"`
	Interface       string `xml:"interface"`
	Direction       string `xml:"direction"`
	Protocol        string `xml:"protocol"`
	SourceNet       string `xml:"source_net"`
	DestinationNet  string `xml:"destination_net"`
	DestinationPort string `xml:"destination_port"`
	Gateway         string `xml:"gateway"`
	Categories      string `xml:"categories"`
	Description     string `xml:"description"`
}

type xmlSNATRule struct {
	UUID            string `xml:"uuid,attr"`
	Enabled         string `xml:"enabled"`
	Interface       string `xml:"interface"`
	Protocol        string `xml:"protocol"`
	SourceNet       string `xml:"source_net"`
	DestinationNet  string `xml:"destination_net"`
	DestinationPort string `xml:"destination_port"`
	Target          string `xml:"target"`
	StaticNATPort   string `xml:"staticnatport"`
	Categories      string `xml:"categories"`
	Description     string `xml:"description"`
}

// DiscoverLocal inspeciona /conf/config.xml em modo SOMENTE LEITURA para listar
// todas as configurações existentes (interfaces, WG, peers, gateways, groups, regras, SNAT)
// e sugerir portas e blocos /30 livres sem colidir com nada já configurado.
func DiscoverLocal(configXMLPath string) (*DiscoveredState, error) {
	if configXMLPath == "" {
		configXMLPath = DefaultConfigXML
	}
	raw, err := os.ReadFile(configXMLPath)
	if err != nil {
		return nil, fmt.Errorf("ler %s: %w", configXMLPath, err)
	}

	host, _ := os.Hostname()
	st := &DiscoveredState{
		Hostname:          host,
		NextFreePort:      51530,
		NextFreeSiteBlock: 40,
		WANs:              []planner.WANSpec{},
		Interfaces:        []ExistingInterface{},
		WGServers:         []ExistingWGServer{},
		WGPeers:           []ExistingWGPeer{},
		Gateways:          []ExistingGateway{},
		GatewayGroups:     []ExistingGatewayGroup{},
		FilterRules:       []ExistingFilterRule{},
		SNATRules:         []ExistingSNATRule{},
	}

	type rawIface struct {
		XMLName xml.Name
		Descr   string `xml:"descr"`
		If      string `xml:"if"`
		IPAddr  string `xml:"ipaddr"`
		Subnet  string `xml:"subnet"`
		Enable  string `xml:"enable"`
	}
	type docXML struct {
		System struct {
			Hostname string `xml:"hostname"`
		} `xml:"system"`
		Interfaces struct {
			Items []rawIface `xml:",any"`
		} `xml:"interfaces"`
		LegacyGateways struct {
			Items  []xmlGatewayItem  `xml:"gateway_item"`
			Groups []xmlGatewayGroup `xml:"gateway_group"`
		} `xml:"gateways"`
		OPNsense struct {
			Gateways struct {
				Items []xmlGatewayItem `xml:"gateway_item"`
			} `xml:"Gateways"`
			WireGuard struct {
				Servers struct {
					Items []xmlWGServer `xml:"server"`
				} `xml:"server>servers"`
				Clients struct {
					Items []xmlWGClient `xml:"client"`
				} `xml:"client>clients"`
			} `xml:"wireguard"`
			Firewall struct {
				Category struct {
					Items []xmlCategory `xml:"categories>category"`
				} `xml:"Category"`
				Filter struct {
					Rules     []xmlFilterRule `xml:"rules>rule"`
					SNATRules []xmlSNATRule   `xml:"snatrules>rule"`
				} `xml:"Filter"`
			} `xml:"Firewall"`
		} `xml:"OPNsense"`
	}

	var doc docXML
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse config.xml: %w", err)
	}

	if strings.TrimSpace(doc.System.Hostname) != "" {
		st.Hostname = strings.TrimSpace(doc.System.Hostname)
	}

	// 1. Gateways (unificando MVC + legado sem duplicar)
	gwByIface := map[string]string{}
	seenGW := map[string]bool{}
	allGWItems := append([]xmlGatewayItem{}, doc.OPNsense.Gateways.Items...)
	allGWItems = append(allGWItems, doc.LegacyGateways.Items...)
	for _, g := range allGWItems {
		if g.Name == "" || seenGW[g.Name] {
			continue
		}
		seenGW[g.Name] = true
		if g.IPProto == "" || g.IPProto == "inet" {
			if _, exists := gwByIface[g.Interface]; !exists {
				gwByIface[g.Interface] = g.Name
			}
		}
		st.Gateways = append(st.Gateways, ExistingGateway{
			Name:      g.Name,
			Interface: g.Interface,
			Gateway:   g.Gateway,
			Monitor:   g.Monitor,
			IPProto:   g.IPProto,
			Disabled:  g.Disabled == "1",
			Descr:     g.Descr,
		})
	}

	// 2. Gateway Groups
	for _, grp := range doc.LegacyGateways.Groups {
		if grp.Name == "" {
			continue
		}
		st.GatewayGroups = append(st.GatewayGroups, ExistingGatewayGroup{
			Name:    grp.Name,
			Trigger: grp.Trigger,
			Members: grp.Items,
			Descr:   grp.Descr,
		})
	}

	// 3. Interfaces (todas listadas + detecção de WANs/LAN + mapa ID -> nome WebGUI)
	ifaceDescrByID := map[string]string{
		"lo0":       "Loopback",
		"wireguard": "WireGuard (Group)",
		"openvpn":   "OpenVPN",
		"ipsec":     "IPsec",
		"enc0":      "IPsec",
	}
	for _, it := range doc.Interfaces.Items {
		tag := it.XMLName.Local
		descr := strings.TrimSpace(it.Descr)
		if descr == "" {
			descr = strings.ToUpper(tag)
		}
		ifaceDescrByID[tag] = descr
		gwName, hasGW := gwByIface[tag]
		kind := "Other"
		switch {
		case tag == "lan":
			kind = "LAN"
			if it.IPAddr != "" && it.Subnet != "" {
				rawCIDR := fmt.Sprintf("%s/%s", it.IPAddr, it.Subnet)
				if _, ipnet, err := net.ParseCIDR(rawCIDR); err == nil && ipnet != nil {
					st.LANCIDR = ipnet.String()
				} else {
					st.LANCIDR = rawCIDR
				}
			}
		case strings.HasPrefix(it.If, "wg") || tag == "wireguard":
			kind = "WireGuard"
		case tag == "wan" || (hasGW && !strings.HasPrefix(it.If, "wg")) || it.IPAddr == "pppoe" || it.IPAddr == "dhcp":
			if tag != "lo0" && tag != "openvpn" {
				kind = "WAN"
			}
		}

		st.Interfaces = append(st.Interfaces, ExistingInterface{
			ID:         tag,
			Descr:      descr,
			Device:     it.If,
			IPAddr:     it.IPAddr,
			LiveIP:     detectAnyInterfaceIPv4(it.If, it.IPAddr),
			Subnet:     it.Subnet,
			Enabled:    it.Enable == "1" || tag == "lan" || tag == "wan",
			Kind:       kind,
			Gateway:    gwName,
			VPNRelated: kind == "WireGuard" || kind == "WAN",
		})

		if kind == "WAN" {
			code := sanitizeWANCode(descr, tag)
			pubIP, isCGNAT := detectWANPublicIP(it.If, it.IPAddr, descr)
			st.WANs = append(st.WANs, planner.WANSpec{
				ID:          tag,
				Code:        code,
				Name:        descr,
				GatewayName: gwName,
				PublicIP:    pubIP,
				IsCGNAT:     isCGNAT,
			})
		}
	}

	resolveIfaces := func(csv string) string {
		csv = strings.TrimSpace(csv)
		if csv == "" {
			return "Floating"
		}
		var names []string
		for _, id := range strings.Split(csv, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if nm, ok := ifaceDescrByID[id]; ok {
				names = append(names, nm)
			} else {
				names = append(names, id)
			}
		}
		if len(names) == 0 {
			return "Floating"
		}
		return strings.Join(names, ", ")
	}

	resolveNetToken := func(tok string) string {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return "any"
		}
		// Traduz tokens como wanip -> VIVO (IP), lannet -> LAN (Rede)
		for id, nm := range ifaceDescrByID {
			if tok == id+"ip" {
				return nm + " (IP)"
			}
			if tok == id+"net" {
				return nm + " (Rede)"
			}
		}
		return tok
	}

	// Atualiza o nome amigável da interface nos Gateways já coletados e marca quais pertencem à VPN/WAN
	ifaceKindByID := map[string]string{}
	wgIfaceIDs := map[string]bool{"wireguard": true}
	for _, inf := range st.Interfaces {
		ifaceKindByID[inf.ID] = inf.Kind
		if inf.Kind == "WireGuard" {
			wgIfaceIDs[inf.ID] = true
		}
	}
	wgGatewayNames := map[string]bool{}
	for i := range st.Gateways {
		origID := st.Gateways[i].Interface
		kind := ifaceKindByID[origID]
		isWG := kind == "WireGuard" || containsVPNKeyword(st.Gateways[i].Name)
		if isWG {
			wgGatewayNames[st.Gateways[i].Name] = true
		}
		st.Gateways[i].VPNRelated = isWG || kind == "WAN"
		if nm, ok := ifaceDescrByID[origID]; ok {
			st.Gateways[i].Interface = nm
		}
	}
	vpnGroupNames := map[string]bool{}
	for i := range st.GatewayGroups {
		isVPN := containsVPNKeyword(st.GatewayGroups[i].Name) || containsVPNKeyword(st.GatewayGroups[i].Descr)
		if !isVPN {
			for _, m := range st.GatewayGroups[i].Members {
				gwName := strings.Split(m, "|")[0]
				if wgGatewayNames[gwName] {
					isVPN = true
					break
				}
			}
		}
		st.GatewayGroups[i].VPNRelated = isVPN
		if isVPN {
			vpnGroupNames[st.GatewayGroups[i].Name] = true
		}
	}

	// 4. Peers WireGuard
	peerNameByUUID := map[string]string{}
	peerObjByUUID := map[string]ExistingWGPeer{}
	for _, c := range doc.OPNsense.WireGuard.Clients.Items {
		peerNameByUUID[c.UUID] = c.Name
		ep := strings.TrimSpace(c.ServerAddress)
		if ep != "" && strings.TrimSpace(c.ServerPort) != "" {
			ep = ep + ":" + strings.TrimSpace(c.ServerPort)
		}
		peerObj := ExistingWGPeer{
			UUID:          c.UUID,
			Name:          c.Name,
			Enabled:       c.Enabled == "1",
			PublicKey:     c.PubKey,
			HasPSK:        strings.TrimSpace(c.PSK) != "",
			TunnelAddress: c.TunnelAddress,
			Endpoint:      ep,
			Keepalive:     c.Keepalive,
		}
		peerObjByUUID[c.UUID] = peerObj
		st.WGPeers = append(st.WGPeers, peerObj)
	}

	// 5. Instâncias WireGuard (Servers) + cálculo de porta/bloco livres
	maxPort := 51529
	maxBlock := 30
	st.ExistingWGCount = len(doc.OPNsense.WireGuard.Servers.Items)
	for _, s := range doc.OPNsense.WireGuard.Servers.Items {
		var pnames []string
		var pobjs []ExistingWGPeer
		for _, pid := range strings.Split(s.Peers, ",") {
			pid = strings.TrimSpace(pid)
			if pid == "" {
				continue
			}
			if nm, ok := peerNameByUUID[pid]; ok {
				pnames = append(pnames, nm)
				pobjs = append(pobjs, peerObjByUUID[pid])
			} else {
				pnames = append(pnames, pid)
			}
		}
		st.WGServers = append(st.WGServers, ExistingWGServer{
			UUID:          s.UUID,
			Instance:      strings.TrimSpace(s.Instance),
			Name:          s.Name,
			Enabled:       s.Enabled == "1",
			Port:          strings.TrimSpace(s.Port),
			TunnelAddress: strings.TrimSpace(s.TunnelAddress),
			PublicKey:     s.PubKey,
			DisableRoutes: s.DisableRoutes == "1",
			PeerNames:     pnames,
			Peers:         pobjs,
		})

		if p, err := strconv.Atoi(strings.TrimSpace(s.Port)); err == nil && p > maxPort {
			maxPort = p
		}
		if strings.HasPrefix(s.TunnelAddress, "10.250.") {
			parts := strings.Split(s.TunnelAddress, ".")
			if len(parts) >= 3 {
				if oct, err := strconv.Atoi(parts[2]); err == nil && oct > maxBlock {
					maxBlock = oct
				}
			}
		}
	}
	st.NextFreePort = ((maxPort / 10) + 1) * 10
	st.NextFreeSiteBlock = ((maxBlock / 10) + 1) * 10

	// 6. Categorias -> nomes (varredura completa no XML para suportar qualquer versão/caminho do OPNsense)
	catNameByUUID := extractCategoryNames(raw)
	for _, cat := range doc.OPNsense.Firewall.Category.Items {
		if cat.UUID != "" && cat.Name != "" {
			catNameByUUID[cat.UUID] = cat.Name
		}
	}
	resolveCats := func(csv string) []string {
		var out []string
		for _, id := range strings.Split(csv, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if nm, ok := catNameByUUID[id]; ok {
				out = append(out, nm)
			} else {
				out = append(out, id)
			}
		}
		return out
	}

	// Índices de portas UDP e endpoints dos túneis WireGuard existentes para filtrar regras relevantes
	wgPorts := map[string]bool{}
	wgEndpoints := map[string]bool{}
	for _, s := range st.WGServers {
		if s.Port != "" {
			wgPorts[s.Port] = true
		}
	}
	for _, p := range st.WGPeers {
		if p.Endpoint != "" {
			hostPort := strings.Split(p.Endpoint, ":")
			if len(hostPort) >= 1 && hostPort[0] != "" {
				wgEndpoints[hostPort[0]] = true
			}
			if len(hostPort) >= 2 && hostPort[1] != "" {
				wgPorts[hostPort[1]] = true
			}
		}
	}

	hasWGIface := func(csv string) bool {
		for _, id := range strings.Split(csv, ",") {
			id = strings.TrimSpace(id)
			if wgIfaceIDs[id] {
				return true
			}
		}
		return false
	}

	// 7. Regras Firewall MVC
	for _, r := range doc.OPNsense.Firewall.Filter.Rules {
		cats := resolveCats(r.Categories)
		isVPN := hasWGIface(r.Interface) ||
			wgPorts[strings.TrimSpace(r.DestinationPort)] ||
			wgEndpoints[strings.TrimSpace(r.DestinationNet)] ||
			wgGatewayNames[r.Gateway] ||
			vpnGroupNames[r.Gateway] ||
			containsVPNKeyword(r.Gateway) ||
			containsVPNKeyword(r.Description) ||
			anyCategoryVPN(cats)

		st.FilterRules = append(st.FilterRules, ExistingFilterRule{
			UUID:        r.UUID,
			Enabled:     r.Enabled == "1",
			Action:      r.Action,
			Interface:   resolveIfaces(r.Interface),
			Direction:   r.Direction,
			Protocol:    r.Protocol,
			Source:      resolveNetToken(r.SourceNet),
			Destination: resolveNetToken(r.DestinationNet),
			DestPort:    r.DestinationPort,
			Gateway:     r.Gateway,
			Categories:  cats,
			Description: r.Description,
			VPNRelated:  isVPN,
		})
	}

	// 8. Regras SNAT MVC
	for _, s := range doc.OPNsense.Firewall.Filter.SNATRules {
		cats := resolveCats(s.Categories)
		isVPN := hasWGIface(s.Interface) ||
			wgPorts[strings.TrimSpace(s.DestinationPort)] ||
			wgEndpoints[strings.TrimSpace(s.DestinationNet)] ||
			containsVPNKeyword(s.Description) ||
			anyCategoryVPN(cats)

		st.SNATRules = append(st.SNATRules, ExistingSNATRule{
			UUID:        s.UUID,
			Enabled:     s.Enabled == "1",
			Interface:   resolveIfaces(s.Interface),
			Protocol:    s.Protocol,
			Source:      resolveNetToken(s.SourceNet),
			Destination: resolveNetToken(s.DestinationNet),
			DestPort:    s.DestinationPort,
			Target:      resolveNetToken(s.Target),
			StaticPort:  s.StaticNATPort == "1",
			Categories:  cats,
			Description: s.Description,
			VPNRelated:  isVPN,
		})
	}

	return st, nil
}

func containsVPNKeyword(s string) bool {
	u := strings.ToUpper(s)
	for _, kw := range []string{"WG_", "_WG", "WG ", "WIREGUARD", "VPN", "PINNING", "ANTI-LEAK", "ANTILEAK", "ROUTE-TO", "REPLY-TO", "TUNEIS", "TUNEL"} {
		if strings.Contains(u, kw) {
			return true
		}
	}
	return false
}

func anyCategoryVPN(cats []string) bool {
	for _, c := range cats {
		if containsVPNKeyword(c) {
			return true
		}
	}
	return false
}

func sanitizeWANCode(descr, fallback string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(descr) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if b.Len() >= 6 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return strings.ToUpper(fallback)
	}
	return b.String()
}

func isPrivateOrCGNAT(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return true
	}
	// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (CGNAT), 127.0.0.0/8, 169.254.0.0/16
	if ip4[0] == 10 || ip4[0] == 127 {
		return true
	}
	if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
		return true
	}
	if ip4[0] == 192 && ip4[1] == 168 {
		return true
	}
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	if ip4[0] == 169 && ip4[1] == 254 {
		return true
	}
	return false
}

func detectWANPublicIP(device, cfgIP, descr string) (string, bool) {
	// 1. Se config.xml já tem IP estático
	if ip := net.ParseIP(strings.TrimSpace(cfgIP)); ip != nil && ip.To4() != nil {
		if !isPrivateOrCGNAT(ip) {
			return ip.To4().String(), false
		}
		return "", true
	}
	// 2. Consulta todos os endereços IPv4 ativos na interface do SO (PPPoE, DHCP, VLAN etc.)
	sawPrivate := false
	if device != "" {
		if iface, err := net.InterfaceByName(device); err == nil {
			if addrs, err := iface.Addrs(); err == nil {
				for _, a := range addrs {
					if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil {
						if ip4 := ipnet.IP.To4(); ip4 != nil {
							if !isPrivateOrCGNAT(ip4) {
								return ip4.String(), false
							}
							sawPrivate = true
						}
					}
				}
			}
		}
		// Fallback via ifconfig no FreeBSD (útil para interfaces PPPoE point-to-point)
		if !sawPrivate {
			if out, err := exec.Command("ifconfig", device).Output(); err == nil {
				for _, line := range strings.Split(string(out), "\n") {
					fields := strings.Fields(line)
					if len(fields) >= 2 && fields[0] == "inet" {
						if ip4 := net.ParseIP(fields[1]); ip4 != nil && ip4.To4() != nil {
							if !isPrivateOrCGNAT(ip4) {
								return ip4.To4().String(), false
							}
							sawPrivate = true
						}
					}
				}
			}
		}
	}
	if sawPrivate {
		return "", true
	}
	// 3. Fallback heurístico se a interface estiver offline
	isCGNAT := strings.Contains(strings.ToUpper(descr), "STAR") || strings.EqualFold(cfgIP, "dhcp")
	return "", isCGNAT
}

// detectAnyInterfaceIPv4 retorna o IPv4 ativo (público ou privado) de uma interface para bind de origem (LAN/WAN/WG).
func detectAnyInterfaceIPv4(device, cfgIP string) string {
	if ip := net.ParseIP(strings.TrimSpace(cfgIP)); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	if device == "" {
		return ""
	}
	if iface, err := net.InterfaceByName(device); err == nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil {
					if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
						return ip4.String()
					}
				}
			}
		}
	}
	if out, err := exec.Command("ifconfig", device).Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "inet" {
				if ip4 := net.ParseIP(fields[1]); ip4 != nil && ip4.To4() != nil && !ip4.IsLoopback() {
					return ip4.To4().String()
				}
			}
		}
	}
	return ""
}

// extractCategoryNames varre qualquer nó <category uuid="..."> em todo o config.xml
// para resolver nomes de categorias independentemente do caminho/maiúsculas da versão do OPNsense.
func extractCategoryNames(raw []byte) map[string]string {
	out := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "category") {
			continue
		}
		var uuid string
		for _, a := range se.Attr {
			if strings.EqualFold(a.Name.Local, "uuid") {
				uuid = strings.TrimSpace(a.Value)
				break
			}
		}
		if uuid == "" {
			continue
		}
		var item struct {
			Name string `xml:"name"`
		}
		if err := dec.DecodeElement(&item, &se); err == nil && strings.TrimSpace(item.Name) != "" {
			out[uuid] = strings.TrimSpace(item.Name)
		}
	}
	return out
}

// ApplySitePlan aplica (ou simula via dryRun) um SitePlan no OPNsense local via PHP MVC nativo.
// GARANTIA ESTRITAMENTE ADITIVA: nunca remove nem sobrescreve túneis, peers, gateways ou regras existentes.
func ApplySitePlan(plan planner.SitePlan, dryRun bool) (*ApplyReport, error) {
	rep := &ApplyReport{
		DryRun:         dryRun,
		AdditiveOnly:   true,
		TunnelsPlanned: len(plan.Tunnels),
		GatewayGroup:   plan.GatewayGroup,
	}

	for _, t := range plan.Tunnels {
		rep.Actions = append(rep.Actions, fmt.Sprintf("[ADD-ONLY] WG %s (%s, UDP %d, Endpoint=%s, Keepalive=%ds)",
			t.Name, t.TunnelCIDR, t.ListenPort, t.EndpointIP, t.Keepalive))
		if t.NeedWANInbound {
			rep.Actions = append(rep.Actions, fmt.Sprintf("  + WAN In: allow UDP %d on %s (%s)", t.ListenPort, t.LocalWANName, t.LocalWANID))
		}
		if t.NeedOutboundPin {
			rep.Actions = append(rep.Actions, fmt.Sprintf("  + Floating Pin: UDP %d -> gateway %s + Anti-Leak on %v", t.ListenPort, t.LocalWANGateway, t.OtherWANNames))
		}
		if t.NeedSNATRouteTo {
			rep.Actions = append(rep.Actions, fmt.Sprintf("  + SNAT route-to (static-port): %v -> %sip for UDP %d", t.OtherWANNames, t.LocalWANID, t.ListenPort))
		}
		rep.Actions = append(rep.Actions, fmt.Sprintf("  + SNAT simetrico + Gateway %s (%s) + Tunnel In reply-to", t.GatewayName, t.RemoteTunnelIP))
	}
	rep.Actions = append(rep.Actions, fmt.Sprintf("Gateway Group: %s (%d membros)", plan.GatewayGroup, len(plan.Tunnels)))
	if plan.EnableSelfRoute {
		rep.Actions = append(rep.Actions, fmt.Sprintf("Acesso local (self) -> %s via %s + Anti-Leak", plan.RemoteSite.LANCIDR, plan.GatewayGroup))
	}

	if dryRun {
		return rep, nil
	}

	// Backup prévio obrigatório antes de qualquer escrita
	ts := time.Now().Format("20060102_150405")
	bakPath := fmt.Sprintf("%s.bak_wgmesh_%s", DefaultConfigXML, ts)
	rawCfg, err := os.ReadFile(DefaultConfigXML)
	if err != nil {
		return nil, fmt.Errorf("backup config.xml: %w", err)
	}
	if err := os.WriteFile(bakPath, rawCfg, 0o600); err != nil {
		return nil, fmt.Errorf("gravar backup %s: %w", bakPath, err)
	}
	rep.BackupPath = bakPath

	planFile := fmt.Sprintf("/tmp/_wgmesh_plan_%s.json", ts)
	planJSON, _ := json.Marshal(plan)
	if err := os.WriteFile(planFile, planJSON, 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(planFile)
	defer os.Remove(planFile + ".ctx")
	defer os.Remove(planFile + ".step3")

	// Executa os passos PHP MVC em processos separados (evita cache de ModelRelationField)
	out1, err := exec.Command("php", "-r", phpStep1CategoriesAndPeers(planFile)).CombinedOutput()
	if err != nil {
		return rep, fmt.Errorf("PHP step 1 (Categories/Peers) falhou: %v\n%s", err, string(out1))
	}

	out2, err := exec.Command("php", "-r", phpStep2ServersRulesAndGateways(planFile)).CombinedOutput()
	if err != nil {
		rep.PHPOutput = strings.TrimSpace(string(out1) + "\n" + string(out2))
		return rep, fmt.Errorf("PHP step 2 (Servers/WAN/Pinning/SNAT) falhou: %v\n%s", err, string(out2))
	}

	out3, err := exec.Command("php", "-r", phpStep3InterfacesAndGateways(planFile)).CombinedOutput()
	if err != nil {
		rep.PHPOutput = strings.TrimSpace(string(out1) + "\n" + string(out2) + "\n" + string(out3))
		return rep, fmt.Errorf("PHP step 3 (Interfaces/Gateways/Group) falhou: %v\n%s", err, string(out3))
	}

	out4, err := exec.Command("php", "-r", phpStep4TunnelRules(planFile)).CombinedOutput()
	rep.PHPOutput = strings.TrimSpace(strings.Join([]string{
		strings.TrimSpace(string(out1)),
		strings.TrimSpace(string(out2)),
		strings.TrimSpace(string(out3)),
		strings.TrimSpace(string(out4)),
	}, "\n"))
	if err != nil {
		return rep, fmt.Errorf("PHP step 4 (Tunnel SNAT/reply-to/self) falhou: %v\n%s", err, string(out4))
	}

	_, _ = exec.Command("configctl", "wireguard", "restart").CombinedOutput()
	_, _ = exec.Command("configctl", "interface", "reconfigure", "all").CombinedOutput()
	relOut, _ := exec.Command("configctl", "filter", "reload").CombinedOutput()
	rep.FilterReloadOut = strings.TrimSpace(string(relOut))
	return rep, nil
}

// GetLiveStatus lê `wg show all dump` e retorna o estado de cada túnel WireGuard.
func GetLiveStatus() ([]TunnelLiveStatus, error) {
	out, err := exec.Command("wg", "show", "all", "dump").Output()
	if err != nil {
		return nil, fmt.Errorf("wg show falhou: %w", err)
	}
	now := time.Now().Unix()
	var list []TunnelLiveStatus
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		cols := strings.Split(line, "\t")
		// Linhas de peer têm 9 colunas: iface, pubkey, psk, endpoint, allowedips, latest_handshake, rx, tx, keepalive
		if len(cols) < 9 {
			continue
		}
		hs, _ := strconv.ParseInt(cols[5], 10, 64)
		rx, _ := strconv.ParseInt(cols[6], 10, 64)
		tx, _ := strconv.ParseInt(cols[7], 10, 64)
		age := int64(-1)
		up := false
		if hs > 0 {
			age = now - hs
			up = age < 180
		}
		list = append(list, TunnelLiveStatus{
			Interface:       cols[0],
			PublicKey:       cols[1],
			Endpoint:        cols[3],
			LatestHandshake: hs,
			HandshakeAgeSec: age,
			RxBytes:         rx,
			TxBytes:         tx,
			Up:              up,
		})
	}
	return list, nil
}

func phpStep1CategoriesAndPeers(planFile string) string {
	return fmt.Sprintf(`
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$plan = json_decode(file_get_contents(%q), true);

// MODO ESTRITAMENTE ADITIVO: nunca remove nem altera registros existentes.

// 1. Garantir Categorias
$catMdl = new \OPNsense\Firewall\Category();
$cats = [];
foreach ($catMdl->categories->category->iterateItems() as $u => $c) {
    $cats[(string)$c->name] = $u;
}
$wantedCats = [
    [$plan['site_category'], '1e88e5'],
    ['SNAT - TUNEIS WG', '00897b'],
    ['SNAT - ROUTE-TO WAN', 'fb8c00'],
    ['FLOATING - PINNING WAN', '43a047'],
    ['FLOATING - ANTI-LEAK', 'e53935'],
];
$catChanged = false;
foreach ($wantedCats as $wc) {
    if (!isset($cats[$wc[0]])) {
        $n = $catMdl->categories->category->Add();
        $n->name = $wc[0];
        $n->auto = '0';
        $n->color = $wc[1];
        $cats[$wc[0]] = $n->getAttributes()['uuid'];
        $catChanged = true;
    }
}
if ($catChanged) {
    $val = $catMdl->performValidation();
    if (count($val) > 0) { fwrite(STDERR, "CAT VAL ERR\n"); exit(1); }
    $catMdl->serializeToConfig();
}

// 2. Garantir Peers WireGuard (somente adiciona se nome e pubkey ainda não existirem)
$cliMdl = new \OPNsense\WireGuard\Client();
$existingPeers = [];
$existingPubs = [];
foreach ($cliMdl->clients->client->iterateItems() as $u => $c) {
    $existingPeers[(string)$c->name] = $u;
    $existingPubs[(string)$c->pubkey] = $u;
}
$peerMap = [];
foreach ($plan['tunnels'] as $t) {
    $pname = 'PEER_' . $t['name'];
    if (isset($existingPeers[$pname])) {
        $peerMap[$t['name']] = $existingPeers[$pname];
        continue;
    }
    if (isset($existingPubs[$t['remote_public_key']])) {
        $peerMap[$t['name']] = $existingPubs[$t['remote_public_key']];
        continue;
    }
    $p = $cliMdl->clients->client->Add();
    $p->enabled = '1';
    $p->name = $pname;
    $p->pubkey = $t['remote_public_key'];
    if (!empty($t['preshared_key'])) { $p->psk = $t['preshared_key']; }
    $p->tunneladdress = '0.0.0.0/0';
    if (!empty($t['endpoint_ip'])) {
        $p->serveraddress = $t['endpoint_ip'];
        $p->serverport = (string)$t['endpoint_port'];
    }
    if (!empty($t['keepalive'])) {
        $p->keepalive = (string)$t['keepalive'];
    }
    $peerMap[$t['name']] = $p->getAttributes()['uuid'];
}
$val = $cliMdl->performValidation();
if (count($val) > 0) {
    foreach ($val as $m) { fwrite(STDERR, "PEER VAL ERR: " . $m->getMessage() . "\n"); }
    exit(1);
}
$cliMdl->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
file_put_contents(%q . '.ctx', json_encode(['cats' => $cats, 'peers' => $peerMap]));
echo "STEP1_OK peers=" . count($peerMap) . "\n";
`, planFile, planFile)
}

func phpStep2ServersRulesAndGateways(planFile string) string {
	return fmt.Sprintf(`
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$plan = json_decode(file_get_contents(%q), true);
$ctx  = json_decode(file_get_contents(%q . '.ctx'), true);
$cats = $ctx['cats'];
$peers = $ctx['peers'];

// MODO ESTRITAMENTE ADITIVO: bloqueia colisão de nome, porta UDP ou tunnel_address.
$srvMdl = new \OPNsense\WireGuard\Server();
$existingSrvs = [];
$usedPorts = [];
$usedCIDRs = [];
foreach ($srvMdl->servers->server->iterateItems() as $u => $s) {
    $nm = (string)$s->name;
    $existingSrvs[$nm] = $u;
    if ((string)$s->port !== '') $usedPorts[(string)$s->port] = $nm;
    if ((string)$s->tunneladdress !== '') $usedCIDRs[(string)$s->tunneladdress] = $nm;
}
$addedSrvs = 0; $skippedSrvs = 0;
foreach ($plan['tunnels'] as $t) {
    $portStr = (string)$t['listen_port'];
    if (isset($existingSrvs[$t['name']])) { $skippedSrvs++; continue; }
    if (isset($usedPorts[$portStr])) {
        fwrite(STDERR, "COLISAO DE PORTA: UDP {$portStr} ja esta em uso pela instancia existente '{$usedPorts[$portStr]}'. Nenhuma alteracao aplicada.\n");
        exit(1);
    }
    if (isset($usedCIDRs[$t['tunnel_cidr']])) {
        fwrite(STDERR, "COLISAO DE SUB-REDE: {$t['tunnel_cidr']} ja esta em uso pela instancia existente '{$usedCIDRs[$t['tunnel_cidr']]}'. Nenhuma alteracao aplicada.\n");
        exit(1);
    }
    $s = $srvMdl->servers->server->Add();
    $s->enabled = '1';
    $s->name = $t['name'];
    $s->privkey = $t['local_private_key'];
    $s->pubkey = $t['local_public_key'];
    $s->port = $portStr;
    $s->tunneladdress = $t['tunnel_cidr'];
    $s->disableroutes = '1';
    if (isset($peers[$t['name']])) {
        $s->peers = $peers[$t['name']];
    }
    $usedPorts[$portStr] = $t['name'];
    $usedCIDRs[$t['tunnel_cidr']] = $t['name'];
    $addedSrvs++;
}
$val = $srvMdl->performValidation();
if (count($val) > 0) {
    foreach ($val as $m) { fwrite(STDERR, "SRV VAL ERR: " . $m->getMessage() . "\n"); }
    exit(1);
}
$srvMdl->serializeToConfig();

// 2. Criar Regras WAN In, Floating Pinning, Anti-Leak e SNAT route-to (static-port) — somente aditivo
$fltMdl = new \OPNsense\Firewall\Filter();
$existingDesc = [];
foreach ($fltMdl->rules->rule->iterateItems() as $u => $r) {
    $existingDesc[(string)$r->description] = $u;
}
$existingSnat = [];
foreach ($fltMdl->snatrules->rule->iterateItems() as $u => $r) {
    $existingSnat[(string)$r->description] = $u;
}

$siteCat = $cats[$plan['site_category']] ?? '';
$catPin  = $cats['FLOATING - PINNING WAN'] ?? '';
$catLeak = $cats['FLOATING - ANTI-LEAK'] ?? '';
$catSnat = $cats['SNAT - ROUTE-TO WAN'] ?? '';
$allWans = [];
foreach ($plan['local_site']['wans'] as $w) {
    if (!empty($w['id'])) $allWans[] = $w['id'];
}
$allWansCsv = implode(',', $allWans);
$tag = $plan['remote_site']['code'];

$addedRules = 0; $addedSnat = 0;
foreach ($plan['tunnels'] as $t) {
    $port = (string)$t['listen_port'];
    if (!empty($t['need_wan_inbound']) && !empty($t['local_wan_id'])) {
        $d = "[{$tag}] Entrada WireGuard {$t['name']} (UDP {$port}) na WAN {$t['local_wan_name']}";
        if (!isset($existingDesc[$d])) {
            $r = $fltMdl->rules->rule->Add();
            $r->enabled = '1'; $r->action = 'pass'; $r->quick = '1';
            $r->interface = $t['local_wan_id']; $r->direction = 'in';
            $r->ipprotocol = 'inet'; $r->protocol = 'UDP';
            $r->source_net = 'any'; $r->destination_net = $t['local_wan_id'] . 'ip';
            $r->destination_port = $port;
            if ($siteCat !== '') $r->categories = $siteCat;
            $r->description = $d;
            $addedRules++;
        }
    }
    if (!empty($t['need_outbound_pin']) && !empty($t['endpoint_ip']) && !empty($t['local_wan_gateway'])) {
        $dPin = "[{$tag}] Pinning {$t['name']} (UDP {$port}): Forca trafego WireGuard para {$t['remote_site_name']} sair via gateway {$t['local_wan_gateway']}";
        if (!isset($existingDesc[$dPin])) {
            $r = $fltMdl->rules->rule->Add();
            $r->enabled = '1'; $r->action = 'pass'; $r->quick = '1';
            $r->interface = $allWansCsv; $r->direction = 'out';
            $r->ipprotocol = 'inet'; $r->protocol = 'UDP';
            $r->source_net = '(self)'; $r->destination_net = $t['endpoint_ip'];
            $r->destination_port = $port; $r->gateway = $t['local_wan_gateway'];
            $r->categories = trim("{$siteCat},{$catPin}", ',');
            $r->description = $dPin;
            $addedRules++;
        }
        $otherCsv = implode(',', $t['other_wan_ids'] ?? []);
        $otherNames = implode('/', $t['other_wan_names'] ?? []);
        if ($otherCsv !== '') {
            $dLeak = "[{$tag}] Anti-Leak {$t['name']} (UDP {$port}): Bloqueia saida por {$otherNames} caso a WAN {$t['local_wan_name']} caia";
            if (!isset($existingDesc[$dLeak])) {
                $r = $fltMdl->rules->rule->Add();
                $r->enabled = '1'; $r->action = 'block'; $r->quick = '1';
                $r->interface = $otherCsv; $r->direction = 'out';
                $r->ipprotocol = 'inet'; $r->protocol = 'UDP';
                $r->source_net = '(self)'; $r->destination_net = $t['endpoint_ip'];
                $r->destination_port = $port;
                $r->categories = trim("{$siteCat},{$catLeak}", ',');
                $r->description = $dLeak;
                $addedRules++;
            }
        }
    }
    if (!empty($t['need_snat_route_to']) && !empty($t['endpoint_ip']) && !empty($t['local_wan_id'])) {
        $otherIds = $t['other_wan_ids'] ?? [];
        $otherNames = $t['other_wan_names'] ?? [];
        foreach ($otherIds as $idx => $oid) {
            $oname = $otherNames[$idx] ?? $oid;
            $dSnat = "[{$tag}] {$t['name']} (UDP {$port}): Corrige IP de origem de {$oname} para {$t['local_wan_name']} ao redirecionar handshake via route-to (static-port)";
            if (!isset($existingSnat[$dSnat])) {
                $s = $fltMdl->snatrules->rule->Add();
                $s->enabled = '1'; $s->interface = $oid;
                $s->ipprotocol = 'inet'; $s->protocol = 'UDP';
                $s->source_net = '(self)'; $s->destination_net = $t['endpoint_ip'];
                $s->destination_port = $port; $s->target = $t['local_wan_id'] . 'ip';
                $s->staticnatport = '1';
                $s->categories = trim("{$siteCat},{$catSnat}", ',');
                $s->description = $dSnat;
                $addedSnat++;
            }
        }
    }
}

$val2 = $fltMdl->performValidation();
if (count($val2) > 0) {
    foreach ($val2 as $m) { fwrite(STDERR, "FLT VAL ERR [" . $m->getField() . "]: " . $m->getMessage() . "\n"); }
    exit(1);
}
$fltMdl->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
echo "STEP2_OK servers_added=$addedSrvs servers_skipped=$skippedSrvs rules_added=$addedRules snat_added=$addedSnat\n";
`, planFile, planFile)
}

// phpStep3InterfacesAndGateways atribui as interfaces wgX -> optN, cria os Gateways (GW_WG_*)
// e cria o Gateway Group do site — tudo em modo estritamente aditivo.
func phpStep3InterfacesAndGateways(planFile string) string {
	return fmt.Sprintf(`
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$plan = json_decode(file_get_contents(%q), true);

// 1. Mapear nome da instância WireGuard -> device wg<instance>
$srvMdl = new \OPNsense\WireGuard\Server();
$wgDevByName = [];
foreach ($srvMdl->servers->server->iterateItems() as $u => $s) {
    $inst = (string)$s->instance;
    if ($inst !== '') {
        $wgDevByName[(string)$s->name] = 'wg' . $inst;
    }
}

// 2. Atribuir interfaces wgX em <interfaces><optN> (sem sobrescrever interfaces existentes)
$cfgObj = \OPNsense\Core\Config::getInstance()->object();
$existingByDev = [];
$maxOpt = 0;
foreach ($cfgObj->interfaces->children() as $tag => $node) {
    $dev = (string)$node->if;
    if ($dev !== '') $existingByDev[$dev] = $tag;
    if (preg_match('/^opt(\d+)$/', $tag, $m)) {
        $n = (int)$m[1];
        if ($n > $maxOpt) $maxOpt = $n;
    }
}

$wgOptMap = [];
$addedIfs = 0;
foreach ($plan['tunnels'] as $t) {
    $name = $t['name'];
    if (!isset($wgDevByName[$name])) continue;
    $dev = $wgDevByName[$name];
    if (isset($existingByDev[$dev])) {
        $wgOptMap[$name] = $existingByDev[$dev];
        continue;
    }
    $maxOpt++;
    $optTag = 'opt' . $maxOpt;
    $ifNode = $cfgObj->interfaces->addChild($optTag);
    $ifNode->addChild('if', $dev);
    $ifNode->addChild('descr', $name);
    $ifNode->addChild('enable', '1');
    $existingByDev[$dev] = $optTag;
    $wgOptMap[$name] = $optTag;
    $addedIfs++;
}
if ($addedIfs > 0) {
    \OPNsense\Core\Config::getInstance()->save();
}

// 3. Criar Gateways MVC (\OPNsense\Routing\Gateways) — somente aditivo
$gwMdl = new \OPNsense\Routing\Gateways();
$existingGws = [];
foreach ($gwMdl->gateway_item->iterateItems() as $u => $g) {
    $existingGws[(string)$g->name] = $u;
}
$addedGws = 0;
$groupMembers = [];
$tier = 1;
foreach ($plan['tunnels'] as $t) {
    $name = $t['name'];
    $gwName = $t['gateway_name'];
    if (!isset($wgOptMap[$name]) || $gwName === '' || empty($t['remote_tunnel_ip'])) continue;
    $groupMembers[] = $gwName . '|' . min($tier, 5);
    $tier++;
    if (isset($existingGws[$gwName])) continue;
    $g = $gwMdl->gateway_item->Add();
    $g->disabled = '0';
    $g->name = $gwName;
    $g->descr = 'Gateway WireGuard ' . $name;
    $g->interface = $wgOptMap[$name];
    $g->ipprotocol = 'inet';
    $g->gateway = $t['remote_tunnel_ip'];
    $g->monitor_disable = '0';
    $g->monitor = $t['remote_tunnel_ip'];
    $g->fargw = '1';
    $g->priority = '255';
    $g->weight = '1';
    $addedGws++;
}
if ($addedGws > 0) {
    $val = $gwMdl->performValidation();
    if (count($val) > 0) {
        foreach ($val as $m) { fwrite(STDERR, "GW VAL ERR [" . $m->getField() . "]: " . $m->getMessage() . "\n"); }
        exit(1);
    }
    $gwMdl->serializeToConfig();
}

// 4. Criar Gateway Group em <gateways><gateway_group> — somente aditivo
$cfgObj = \OPNsense\Core\Config::getInstance()->object();
if (!isset($cfgObj->gateways)) {
    $cfgObj->addChild('gateways');
}
$grpExists = false;
$grpName = (string)($plan['gateway_group'] ?? '');
foreach ($cfgObj->gateways->gateway_group as $gg) {
    if ((string)$gg->name === $grpName) {
        $grpExists = true;
        break;
    }
}
$addedGrp = 0;
if ($grpName !== '' && !$grpExists && count($groupMembers) > 0) {
    $gg = $cfgObj->gateways->addChild('gateway_group');
    $gg->addChild('name', $grpName);
    foreach ($groupMembers as $mem) {
        $gg->addChild('item', $mem);
    }
    $gg->addChild('trigger', 'down');
    $gg->addChild('descr', 'Grupo WireGuard Multi-WAN para ' . ($plan['remote_site']['name'] ?? $grpName));
    $addedGrp = 1;
}
\OPNsense\Core\Config::getInstance()->save();

file_put_contents(%q . '.step3', json_encode(['wg_opt_map' => $wgOptMap]));
echo "STEP3_OK interfaces_added=$addedIfs gateways_added=$addedGws group_added=$addedGrp\n";
`, planFile, planFile)
}

// phpStep4TunnelRules cria SNAT simétrico nos túneis, regras de entrada com reply-to
// e acesso local (self) + Anti-Leak — tudo em modo estritamente aditivo.
func phpStep4TunnelRules(planFile string) string {
	return fmt.Sprintf(`
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$plan  = json_decode(file_get_contents(%q), true);
$ctx   = json_decode(file_get_contents(%q . '.ctx'), true);
$step3 = json_decode(file_get_contents(%q . '.step3'), true);
$cats  = $ctx['cats'] ?? [];
$wgOptMap = $step3['wg_opt_map'] ?? [];

$fltMdl = new \OPNsense\Firewall\Filter();
$existingDesc = [];
foreach ($fltMdl->rules->rule->iterateItems() as $u => $r) {
    $existingDesc[(string)$r->description] = $u;
}
$existingSnat = [];
foreach ($fltMdl->snatrules->rule->iterateItems() as $u => $r) {
    $existingSnat[(string)$r->description] = $u;
}

$siteCat   = $cats[$plan['site_category']] ?? '';
$catSnatWg = $cats['SNAT - TUNEIS WG'] ?? '';
$catPin    = $cats['FLOATING - PINNING WAN'] ?? '';
$catLeak   = $cats['FLOATING - ANTI-LEAK'] ?? '';
$tag       = $plan['remote_site']['code'] ?? 'SITE';

$allWans = [];
foreach ($plan['local_site']['wans'] as $w) {
    if (!empty($w['id'])) $allWans[] = $w['id'];
}
$allWansCsv = implode(',', $allWans);

$addedRules = 0;
$addedSnat = 0;

foreach ($plan['tunnels'] as $t) {
    $name = $t['name'];
    if (!isset($wgOptMap[$name])) continue;
    $optId = $wgOptMap[$name];
    $gwName = $t['gateway_name'] ?? '';

    // 1. SNAT Simétrico no túnel (evita assimetria de retorno)
    $dSnat = "[{$tag}] SNAT Simetrico no tunel {$name}";
    if (!isset($existingSnat[$dSnat])) {
        $s = $fltMdl->snatrules->rule->Add();
        $s->enabled = '1';
        $s->interface = $optId;
        $s->ipprotocol = 'inet';
        $s->protocol = 'any';
        $s->source_net = 'any';
        $s->destination_net = 'any';
        $s->target = $optId . 'ip';
        $s->categories = trim("{$siteCat},{$catSnatWg}", ',');
        $s->description = $dSnat;
        $addedSnat++;
    }

    // 2. Regra de entrada no túnel com reply-to apontando para o próprio gateway do túnel
    if ($gwName !== '') {
        $dIn = "[{$tag}] Entrada tunel {$name} com reply-to {$gwName}";
        if (!isset($existingDesc[$dIn])) {
            $r = $fltMdl->rules->rule->Add();
            $r->enabled = '1';
            $r->action = 'pass';
            $r->quick = '1';
            $r->interface = $optId;
            $r->direction = 'in';
            $r->ipprotocol = 'inet';
            $r->protocol = 'any';
            $r->source_net = 'any';
            $r->destination_net = 'any';
            $r->replyto = $gwName;
            if ($siteCat !== '') $r->categories = $siteCat;
            $r->description = $dIn;
            $addedRules++;
        }
    }
}

// 3. Acesso local (self) -> LAN remota via Gateway Group + Anti-Leak nas WANs
$remoteLan = trim((string)($plan['remote_site']['lan_cidr'] ?? ''));
$grpName   = trim((string)($plan['gateway_group'] ?? ''));
if (!empty($plan['enable_self_route']) && $remoteLan !== '' && $grpName !== '' && $allWansCsv !== '') {
    $dSelf = "[{$tag}] Acesso local (self) para {$remoteLan} via {$grpName}";
    if (!isset($existingDesc[$dSelf])) {
        $r = $fltMdl->rules->rule->Add();
        $r->enabled = '1';
        $r->action = 'pass';
        $r->quick = '1';
        $r->interface = $allWansCsv;
        $r->direction = 'out';
        $r->ipprotocol = 'inet';
        $r->protocol = 'any';
        $r->source_net = '(self)';
        $r->destination_net = $remoteLan;
        $r->gateway = $grpName;
        $r->categories = trim("{$siteCat},{$catPin}", ',');
        $r->description = $dSelf;
        $addedRules++;
    }

    $dSelfLeak = "[{$tag}] Anti-Leak (self): bloqueia vazamento para {$remoteLan} pelas WANs";
    if (!isset($existingDesc[$dSelfLeak])) {
        $r = $fltMdl->rules->rule->Add();
        $r->enabled = '1';
        $r->action = 'block';
        $r->quick = '1';
        $r->interface = $allWansCsv;
        $r->direction = 'out';
        $r->ipprotocol = 'inet';
        $r->protocol = 'any';
        $r->source_net = '(self)';
        $r->destination_net = $remoteLan;
        $r->categories = trim("{$siteCat},{$catLeak}", ',');
        $r->description = $dSelfLeak;
        $addedRules++;
    }
}

$val = $fltMdl->performValidation();
if (count($val) > 0) {
    foreach ($val as $m) { fwrite(STDERR, "STEP4 FLT VAL ERR [" . $m->getField() . "]: " . $m->getMessage() . "\n"); }
    exit(1);
}
$fltMdl->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
echo "STEP4_OK tunnel_rules_added=$addedRules tunnel_snat_added=$addedSnat\n";
`, planFile, planFile, planFile)
}

func backupConfigXML(suffix string) (string, error) {
	ts := time.Now().Format("20060102_150405")
	bakPath := fmt.Sprintf("%s.bak_wgmesh_%s_%s", DefaultConfigXML, suffix, ts)
	rawCfg, err := os.ReadFile(DefaultConfigXML)
	if err != nil {
		return "", fmt.Errorf("backup config.xml: %w", err)
	}
	if err := os.WriteFile(bakPath, rawCfg, 0o600); err != nil {
		return "", fmt.Errorf("gravar backup %s: %w", bakPath, err)
	}
	return bakPath, nil
}

// UpdateTunnel edita uma instância WireGuard e seu Peer vinculado, propagando alterações de
// IP público do Endpoint e Porta UDP automaticamente para as regras de Firewall e SNAT vinculadas.
func UpdateTunnel(req TunnelUpdateRequest) (*TunnelMutateReport, error) {
	if strings.TrimSpace(req.ServerUUID) == "" {
		return nil, fmt.Errorf("server_uuid obrigatorio")
	}
	bakPath, err := backupConfigXML("upd")
	if err != nil {
		return nil, err
	}
	tmp := fmt.Sprintf("/tmp/_wgmesh_upd_%d.json", time.Now().UnixNano())
	b, _ := json.Marshal(req)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(tmp)

	out, err := exec.Command("php", "-r", phpUpdateTunnel(tmp)).CombinedOutput()
	rep := &TunnelMutateReport{
		Action:     "update",
		BackupPath: bakPath,
		PHPOutput:  strings.TrimSpace(string(out)),
	}
	if err != nil {
		return rep, fmt.Errorf("atualizar tunel falhou: %v\n%s", err, string(out))
	}

	_, _ = exec.Command("configctl", "wireguard", "restart").CombinedOutput()
	relOut, _ := exec.Command("configctl", "filter", "reload").CombinedOutput()
	rep.FilterReloadOut = strings.TrimSpace(string(relOut))
	return rep, nil
}

// DeleteTunnel remove uma instância WireGuard, seus peers exclusivos, regras de Firewall,
// regras de SNAT, gateway e atribuição de interface optN vinculados (com backup prévio).
func DeleteTunnel(serverUUID string) (*TunnelMutateReport, error) {
	if strings.TrimSpace(serverUUID) == "" {
		return nil, fmt.Errorf("server_uuid obrigatorio")
	}
	bakPath, err := backupConfigXML("del")
	if err != nil {
		return nil, err
	}
	out, err := exec.Command("php", "-r", phpDeleteTunnel(serverUUID)).CombinedOutput()
	rep := &TunnelMutateReport{
		Action:     "delete",
		BackupPath: bakPath,
		PHPOutput:  strings.TrimSpace(string(out)),
	}
	if err != nil {
		return rep, fmt.Errorf("deletar tunel falhou: %v\n%s", err, string(out))
	}

	_, _ = exec.Command("configctl", "wireguard", "restart").CombinedOutput()
	relOut, _ := exec.Command("configctl", "filter", "reload").CombinedOutput()
	rep.FilterReloadOut = strings.TrimSpace(string(relOut))
	return rep, nil
}

func phpUpdateTunnel(reqFile string) string {
	return fmt.Sprintf(`
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$req = json_decode(file_get_contents(%q), true);
$srvUUID = (string)($req['server_uuid'] ?? '');

$srvMdl = new \OPNsense\WireGuard\Server();
$srv = $srvMdl->getNodeByReference('servers.server.' . $srvUUID);
if ($srv === null) {
    fwrite(STDERR, "Instancia WireGuard nao encontrada: {$srvUUID}\n");
    exit(1);
}

$oldPort = trim((string)$srv->port);
$oldName = trim((string)$srv->name);
$newName = trim((string)($req['name'] ?? $oldName));
$newPort = trim((string)($req['port'] ?? $oldPort));
$newCIDR = trim((string)($req['tunnel_address'] ?? (string)$srv->tunneladdress));

// Validar colisão de porta com OUTRAS instâncias
if ($newPort !== '' && $newPort !== $oldPort) {
    foreach ($srvMdl->servers->server->iterateItems() as $u => $other) {
        if ($u !== $srvUUID && trim((string)$other->port) === $newPort) {
            fwrite(STDERR, "COLISAO DE PORTA: UDP {$newPort} ja esta em uso por '" . (string)$other->name . "'\n");
            exit(1);
        }
    }
}

$srv->name = $newName;
$srv->enabled = !empty($req['enabled']) ? '1' : '0';
$srv->port = $newPort;
$srv->tunneladdress = $newCIDR;
$srv->disableroutes = !empty($req['disable_routes']) ? '1' : '0';

$valSrv = $srvMdl->performValidation();
if (count($valSrv) > 0) {
    foreach ($valSrv as $m) { fwrite(STDERR, "SRV VAL ERR: " . $m->getMessage() . "\n"); }
    exit(1);
}
$srvMdl->serializeToConfig();

// Atualizar Peer principal (se informado)
$oldEpIP = '';
$oldEpPort = '';
$newEpIP = trim((string)($req['endpoint_ip'] ?? ''));
$newEpPort = trim((string)($req['endpoint_port'] ?? ''));
$peerUUID = trim((string)($req['peer_uuid'] ?? ''));
$peerUpdated = 0;

if ($peerUUID !== '') {
    $cliMdl = new \OPNsense\WireGuard\Client();
    $peer = $cliMdl->getNodeByReference('clients.client.' . $peerUUID);
    if ($peer !== null) {
        $oldEpIP = trim((string)$peer->serveraddress);
        $oldEpPort = trim((string)$peer->serverport);
        if (!empty($req['peer_name'])) $peer->name = trim((string)$req['peer_name']);
        $peer->enabled = !empty($req['peer_enabled']) ? '1' : '0';
        if (!empty($req['peer_pubkey'])) $peer->pubkey = trim((string)$req['peer_pubkey']);
        if (isset($req['peer_psk']) && $req['peer_psk'] !== '') {
            $peer->psk = ($req['peer_psk'] === '__CLEAR__') ? '' : trim((string)$req['peer_psk']);
        }
        $peer->serveraddress = $newEpIP;
        $peer->serverport = $newEpPort;
        $peer->keepalive = trim((string)($req['keepalive'] ?? ''));

        $valCli = $cliMdl->performValidation();
        if (count($valCli) > 0) {
            foreach ($valCli as $m) { fwrite(STDERR, "PEER VAL ERR: " . $m->getMessage() . "\n"); }
            exit(1);
        }
        $cliMdl->serializeToConfig();
        $peerUpdated = 1;
    }
}

// Propagar alterações de Porta UDP / IP Público do Endpoint para Regras de Firewall e SNAT
$rulesUpdated = 0;
$snatUpdated = 0;
$sync = !isset($req['sync_rules']) || !empty($req['sync_rules']);
$portChanged = ($oldPort !== '' && $newPort !== '' && $oldPort !== $newPort);
$epIPChanged = ($oldEpIP !== '' && $newEpIP !== '' && $oldEpIP !== $newEpIP);
$epPortChanged = ($oldEpPort !== '' && $newEpPort !== '' && $oldEpPort !== $newEpPort);

if ($sync && ($portChanged || $epIPChanged || $epPortChanged)) {
    $fltMdl = new \OPNsense\Firewall\Filter();
    $oldPorts = array_filter(array_unique([$oldPort, $oldEpPort]));
    $targetOutPort = ($newEpPort !== '') ? $newEpPort : $newPort;

    foreach ($fltMdl->rules->rule->iterateItems() as $u => $r) {
        if (strtoupper((string)$r->protocol) !== 'UDP') continue;
        $dst = trim((string)$r->destination_net);
        $dport = trim((string)$r->destination_port);
        $dir = trim((string)$r->direction);
        $changed = false;

        // Regras de saída (Pinning / Anti-Leak) vinculadas ao IP público + porta do peer
        if ($oldEpIP !== '' && $dst === $oldEpIP && in_array($dport, $oldPorts, true)) {
            if ($epIPChanged) { $r->destination_net = $newEpIP; $changed = true; }
            if ($targetOutPort !== '' && $dport !== $targetOutPort) { $r->destination_port = $targetOutPort; $changed = true; }
        }
        // Regra de entrada WAN na porta de escuta da instância
        elseif ($dir === 'in' && $portChanged && $dport === $oldPort) {
            $r->destination_port = $newPort;
            $changed = true;
        }

        if ($changed) {
            $desc = (string)$r->description;
            if ($portChanged && $oldPort !== '') {
                $desc = str_replace("UDP {$oldPort}", "UDP {$newPort}", $desc);
            }
            if ($oldName !== '' && $newName !== '' && $oldName !== $newName) {
                $desc = str_replace($oldName, $newName, $desc);
            }
            $r->description = $desc;
            $rulesUpdated++;
        }
    }

    foreach ($fltMdl->snatrules->rule->iterateItems() as $u => $s) {
        if (strtoupper((string)$s->protocol) !== 'UDP') continue;
        $dst = trim((string)$s->destination_net);
        $dport = trim((string)$s->destination_port);
        if ($oldEpIP !== '' && $dst === $oldEpIP && in_array($dport, $oldPorts, true)) {
            if ($epIPChanged) $s->destination_net = $newEpIP;
            if ($targetOutPort !== '' && $dport !== $targetOutPort) $s->destination_port = $targetOutPort;
            $desc = (string)$s->description;
            if ($portChanged && $oldPort !== '') {
                $desc = str_replace("UDP {$oldPort}", "UDP {$newPort}", $desc);
            }
            if ($oldName !== '' && $newName !== '' && $oldName !== $newName) {
                $desc = str_replace($oldName, $newName, $desc);
            }
            $s->description = $desc;
            $snatUpdated++;
        }
    }

    if ($rulesUpdated > 0 || $snatUpdated > 0) {
        $valFlt = $fltMdl->performValidation();
        if (count($valFlt) > 0) {
            foreach ($valFlt as $m) { fwrite(STDERR, "FLT SYNC ERR: " . $m->getMessage() . "\n"); }
            exit(1);
        }
        $fltMdl->serializeToConfig();
    }
}

\OPNsense\Core\Config::getInstance()->save();
echo "UPDATE_OK server={$newName} peer_updated={$peerUpdated} rules_synced={$rulesUpdated} snat_synced={$snatUpdated}\n";
`, reqFile)
}

func phpDeleteTunnel(serverUUID string) string {
	return fmt.Sprintf(`
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$srvUUID = %q;

$srvMdl = new \OPNsense\WireGuard\Server();
$srv = $srvMdl->getNodeByReference('servers.server.' . $srvUUID);
if ($srv === null) {
    fwrite(STDERR, "Instancia WireGuard nao encontrada: {$srvUUID}\n");
    exit(1);
}

$srvName = trim((string)$srv->name);
$srvPort = trim((string)$srv->port);
$srvInst = trim((string)$srv->instance);
$wgDev   = ($srvInst !== '') ? ('wg' . $srvInst) : '';
$myPeers = array_filter(array_map('trim', explode(',', (string)$srv->peers)));

// Verificar quais peers NÃO são compartilhados com outras instâncias
$sharedPeers = [];
foreach ($srvMdl->servers->server->iterateItems() as $u => $other) {
    if ($u === $srvUUID) continue;
    foreach (explode(',', (string)$other->peers) as $pu) {
        $pu = trim($pu);
        if ($pu !== '') $sharedPeers[$pu] = true;
    }
}
$peersToDel = [];
foreach ($myPeers as $pu) {
    if (!isset($sharedPeers[$pu])) $peersToDel[] = $pu;
}

// Coletar Endpoints (IP + porta) dos peers que pertencem a este túnel
$cliMdl = new \OPNsense\WireGuard\Client();
$epIPs = [];
$epPorts = [];
if ($srvPort !== '') $epPorts[$srvPort] = true;
foreach ($myPeers as $pu) {
    $p = $cliMdl->getNodeByReference('clients.client.' . $pu);
    if ($p !== null) {
        $ip = trim((string)$p->serveraddress);
        $pt = trim((string)$p->serverport);
        if ($ip !== '') $epIPs[$ip] = true;
        if ($pt !== '') $epPorts[$pt] = true;
    }
}

// Descobrir interface optN atribuída ao wgX
$cfgObj = \OPNsense\Core\Config::getInstance()->object();
$optTag = '';
if ($wgDev !== '' && isset($cfgObj->interfaces)) {
    foreach ($cfgObj->interfaces->children() as $tag => $node) {
        if (trim((string)$node->if) === $wgDev) {
            $optTag = (string)$tag;
            break;
        }
    }
}

// 1. Remover regras de Firewall e SNAT vinculadas a este túnel
$fltMdl = new \OPNsense\Firewall\Filter();
$rulesDel = [];
foreach ($fltMdl->rules->rule->iterateItems() as $u => $r) {
    $iface = trim((string)$r->interface);
    $proto = strtoupper(trim((string)$r->protocol));
    $dst   = trim((string)$r->destination_net);
    $dport = trim((string)$r->destination_port);
    $dir   = trim((string)$r->direction);

    $match = false;
    if ($optTag !== '' && $iface === $optTag) {
        $match = true;
    } elseif ($proto === 'UDP' && isset($epIPs[$dst]) && isset($epPorts[$dport])) {
        $match = true;
    } elseif ($proto === 'UDP' && $dir === 'in' && $srvPort !== '' && $dport === $srvPort) {
        $match = true;
    }
    if ($match) $rulesDel[] = $u;
}
foreach ($rulesDel as $u) {
    $fltMdl->rules->rule->del($u);
}

$snatDel = [];
foreach ($fltMdl->snatrules->rule->iterateItems() as $u => $s) {
    $iface = trim((string)$s->interface);
    $proto = strtoupper(trim((string)$s->protocol));
    $dst   = trim((string)$s->destination_net);
    $dport = trim((string)$s->destination_port);

    $match = false;
    if ($optTag !== '' && $iface === $optTag) {
        $match = true;
    } elseif ($proto === 'UDP' && isset($epIPs[$dst]) && isset($epPorts[$dport])) {
        $match = true;
    }
    if ($match) $snatDel[] = $u;
}
foreach ($snatDel as $u) {
    $fltMdl->snatrules->rule->del($u);
}
if (count($rulesDel) > 0 || count($snatDel) > 0) {
    $fltMdl->serializeToConfig();
}

// 2. Remover Gateway vinculado à interface optN do túnel
$gwDeleted = [];
if ($optTag !== '') {
    $gwMdl = new \OPNsense\Routing\Gateways();
    $gwUUIDs = [];
    foreach ($gwMdl->gateway_item->iterateItems() as $u => $g) {
        if (trim((string)$g->interface) === $optTag) {
            $gwUUIDs[] = $u;
            $gwDeleted[] = trim((string)$g->name);
        }
    }
    foreach ($gwUUIDs as $u) {
        $gwMdl->gateway_item->del($u);
    }
    if (count($gwUUIDs) > 0) {
        $gwMdl->serializeToConfig();
    }
}

// 3. Remover a instância WireGuard e os peers exclusivos
$srvMdl->servers->server->del($srvUUID);
$srvMdl->serializeToConfig();

foreach ($peersToDel as $pu) {
    $cliMdl->clients->client->del($pu);
}
if (count($peersToDel) > 0) {
    $cliMdl->serializeToConfig();
}

// 4. Remover gateway dos Gateway Groups e remover atribuição de interface optN
$cfgObj = \OPNsense\Core\Config::getInstance()->object();
if (count($gwDeleted) > 0 && isset($cfgObj->gateways->gateway_group)) {
    foreach ($cfgObj->gateways->gateway_group as $gg) {
        $toRemove = [];
        $idx = 0;
        foreach ($gg->item as $it) {
            $parts = explode('|', (string)$it);
            if (in_array($parts[0], $gwDeleted, true)) {
                $toRemove[] = $idx;
            }
            $idx++;
        }
        for ($i = count($toRemove) - 1; $i >= 0; $i--) {
            unset($gg->item[$toRemove[$i]]);
        }
    }
}
$ifRemoved = 0;
if ($optTag !== '' && isset($cfgObj->interfaces->$optTag)) {
    unset($cfgObj->interfaces->$optTag);
    $ifRemoved = 1;
}

\OPNsense\Core\Config::getInstance()->save();
echo "DELETE_OK server={$srvName} peers_del=" . count($peersToDel) . " rules_del=" . count($rulesDel) . " snat_del=" . count($snatDel) . " gw_del=" . count($gwDeleted) . " if_del={$ifRemoved}\n";
`, serverUUID)
}
