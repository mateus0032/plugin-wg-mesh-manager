package planner

import "testing"

func TestBuildMeshPlanStarlinkOnlyBranch(t *testing.T) {
	req := PlanRequest{
		LocalSite: SiteSpec{
			Name:    "Matriz",
			Code:    "MTZ",
			LANCIDR: "192.168.0.0/24",
			WANs: []WANSpec{
				{ID: "opt1", Code: "TOP", Name: "TOPFIBRA", GatewayName: "TOPFIBRA_PPPOE", PublicIP: "131.108.128.121"},
				{ID: "opt4", Code: "ALL", Name: "ALLREDE", GatewayName: "ALLREDE_PPPOE", PublicIP: "179.125.46.38"},
				{ID: "opt2", Code: "STAR", Name: "STARLINK", GatewayName: "STARLINK_DHCP", IsCGNAT: true},
			},
		},
		RemoteSite: SiteSpec{
			Name:    "Filial Nova",
			Code:    "FNV",
			LANCIDR: "192.168.30.0/24",
			WANs: []WANSpec{
				{ID: "", Code: "STAR", Name: "STARLINK", GatewayName: "STARLINK_DHCP", IsCGNAT: true},
			},
		},
		Pairs: []PairSelection{
			{LocalWANCode: "TOP", RemoteWANCode: "STAR"},
			{LocalWANCode: "ALL", RemoteWANCode: "STAR"},
			{LocalWANCode: "STAR", RemoteWANCode: "STAR"}, // Deve ser bloqueado (CGNAT x CGNAT)
		},
		BasePort:        51530,
		TunnelPrefix:    "10.250",
		SiteBlock:       40,
		EnableSelfRoute: true,
		EnableProbeLink: true,
	}

	mp, err := BuildMeshPlan(req)
	if err != nil {
		t.Fatalf("BuildMeshPlan falhou: %v", err)
	}
	if len(mp.Warnings) != 1 {
		t.Fatalf("esperado 1 aviso para CGNATxCGNAT, obtido %v", mp.Warnings)
	}
	if len(mp.LocalPlan.Tunnels) != 2 || len(mp.RemotePlan.Tunnels) != 2 {
		t.Fatalf("esperados 2 tuneis validos, obtido local=%d remote=%d", len(mp.LocalPlan.Tunnels), len(mp.RemotePlan.Tunnels))
	}

	// Na Matriz (IP fixo): precisa WAN inbound e NAO tem EndpointIP (filial e CGNAT)
	lt := mp.LocalPlan.Tunnels[0]
	if !lt.NeedWANInbound || lt.EndpointIP != "" {
		t.Fatalf("tunel Matriz incorreto: %+v", lt)
	}
	// Na Filial (Starlink CGNAT): NAO abre porta WAN, inicia para IP fixo da Matriz com Keepalive=25
	rt := mp.RemotePlan.Tunnels[0]
	if rt.NeedWANInbound || rt.EndpointIP != "131.108.128.121" || rt.Keepalive != 25 {
		t.Fatalf("tunel Filial Starlink incorreto: %+v", rt)
	}
	// Chaves espelhadas corretamente
	if lt.LocalPublicKey != rt.RemotePublicKey || rt.LocalPublicKey != lt.RemotePublicKey || lt.PresharedKey != rt.PresharedKey {
		t.Fatalf("chaves nao espelhadas entre Matriz e Filial")
	}

	// Testar remap de WAN local na filial ao importar .wgmesh
	mp.RemotePlan.RemapLocalWANs(map[string]WANSpec{
		"STAR": {ID: "opt3", Name: "STARLINK_FILIAL", GatewayName: "STARLINK_GW"},
	})
	if mp.RemotePlan.Tunnels[0].LocalWANID != "opt3" || mp.RemotePlan.Tunnels[0].LocalWANGateway != "STARLINK_GW" {
		t.Fatalf("RemapLocalWANs falhou: %+v", mp.RemotePlan.Tunnels[0])
	}
}
