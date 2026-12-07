package opnsense

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverLocalFullInventory(t *testing.T) {
	sampleXML := `<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw-matriz</hostname></system>
  <interfaces>
    <lan><descr>LAN</descr><if>igb0</if><ipaddr>192.168.0.111</ipaddr><subnet>24</subnet><enable>1</enable></lan>
    <opt2><descr>Clientes</descr><if>igb3</if><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet><enable>1</enable></opt2>
    <wan><descr>VIVO</descr><if>igb1</if><ipaddr>pppoe</ipaddr><enable>1</enable></wan>
    <opt1><descr>STARLINK</descr><if>igb2</if><ipaddr>dhcp</ipaddr><enable>1</enable></opt1>
    <opt10><descr>WG_JRA_VIVO</descr><if>wg1</if><enable>1</enable></opt10>
  </interfaces>
  <gateways>
    <gateway_group>
      <name>WG_JRA_GROUP</name>
      <item>GW_WG_JRA_VIVO|1</item>
      <item>GW_WG_JRA_STAR|2</item>
      <trigger>down</trigger>
      <descr>Grupo Filial JRA</descr>
    </gateway_group>
  </gateways>
  <OPNsense>
    <Gateways>
      <gateway_item><interface>wan</interface><name>GW_VIVO</name><gateway>dynamic</gateway><monitor>8.8.8.8</monitor><ipprotocol>inet</ipprotocol></gateway_item>
      <gateway_item><interface>opt1</interface><name>GW_STARLINK</name><gateway>dynamic</gateway><monitor>1.1.1.1</monitor><ipprotocol>inet</ipprotocol></gateway_item>
      <gateway_item><interface>opt10</interface><name>GW_WG_JRA_VIVO</name><gateway>10.250.10.2</gateway><monitor>10.250.10.2</monitor><ipprotocol>inet</ipprotocol></gateway_item>
    </Gateways>
    <wireguard>
      <server>
        <servers>
          <server uuid="srv-1">
            <enabled>1</enabled>
            <name>WG_JRA_VIVO</name>
            <pubkey>PUB_SRV_1</pubkey>
            <port>51510</port>
            <tunneladdress>10.250.10.1/30</tunneladdress>
            <peers>peer-1</peers>
            <disableroutes>1</disableroutes>
          </server>
        </servers>
      </server>
      <client>
        <clients>
          <client uuid="peer-1">
            <enabled>1</enabled>
            <name>PEER_JRA_VIVO</name>
            <pubkey>PUB_PEER_1</pubkey>
            <psk>SECRET_PSK</psk>
            <tunneladdress>0.0.0.0/0</tunneladdress>
            <serveraddress>200.1.2.3</serveraddress>
            <serverport>51510</serverport>
            <keepalive>25</keepalive>
          </client>
        </clients>
      </client>
    </wireguard>
    <Firewall>
      <Category>
        <categories>
          <category uuid="cat-1"><name>FLOATING - PINNING WAN</name><color>43a047</color></category>
          <category uuid="cat-2"><name>SNAT - ROUTE-TO WAN</name><color>fb8c00</color></category>
        </categories>
      </Category>
      <Filter>
        <rules>
          <rule uuid="rule-1">
            <enabled>1</enabled>
            <action>pass</action>
            <interface>wan,opt1</interface>
            <direction>out</direction>
            <protocol>UDP</protocol>
            <source_net>(self)</source_net>
            <destination_net>200.1.2.3</destination_net>
            <destination_port>51510</destination_port>
            <gateway>GW_VIVO</gateway>
            <categories>cat-1</categories>
            <description>[JRA] Pinning WG_JRA_VIVO</description>
          </rule>
          <rule uuid="rule-2">
            <enabled>1</enabled>
            <action>pass</action>
            <interface>lan</interface>
            <direction>in</direction>
            <protocol>UDP</protocol>
            <source_net>lannet</source_net>
            <destination_net>any</destination_net>
            <destination_port>53</destination_port>
            <description>DNS PADRAO</description>
          </rule>
        </rules>
        <snatrules>
          <rule uuid="snat-1">
            <enabled>1</enabled>
            <interface>opt1</interface>
            <protocol>UDP</protocol>
            <source_net>(self)</source_net>
            <destination_net>200.1.2.3</destination_net>
            <destination_port>51510</destination_port>
            <target>wanip</target>
            <staticnatport>1</staticnatport>
            <categories>cat-2</categories>
            <description>[JRA] SNAT route-to static-port</description>
          </rule>
        </snatrules>
      </Filter>
    </Firewall>
  </OPNsense>
</opnsense>`

	tmp := filepath.Join(t.TempDir(), "config.xml")
	if err := os.WriteFile(tmp, []byte(sampleXML), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := DiscoverLocal(tmp)
	if err != nil {
		t.Fatalf("DiscoverLocal erro: %v", err)
	}
	if st.Hostname != "fw-matriz" {
		t.Fatalf("hostname esperado fw-matriz, obtido %s", st.Hostname)
	}
	if st.LANCIDR != "192.168.0.0/24" {
		t.Fatalf("LANCIDR esperado 192.168.0.0/24, obtido %s", st.LANCIDR)
	}
	if len(st.Interfaces) != 5 {
		t.Fatalf("esperado 5 interfaces, obtido %d", len(st.Interfaces))
	}
	for _, inf := range st.Interfaces {
		if (inf.ID == "lan" || inf.ID == "opt2") && inf.VPNRelated {
			t.Fatalf("interface %s nao deveria ser VPNRelated", inf.Descr)
		}
		if (inf.ID == "wan" || inf.ID == "opt1" || inf.ID == "opt10") && !inf.VPNRelated {
			t.Fatalf("interface %s deveria ser VPNRelated", inf.Descr)
		}
	}
	if len(st.WGServers) != 1 || len(st.WGServers[0].PeerNames) != 1 || st.WGServers[0].PeerNames[0] != "PEER_JRA_VIVO" {
		t.Fatalf("WGServers inesperado: %+v", st.WGServers)
	}
	if len(st.WGPeers) != 1 || !st.WGPeers[0].HasPSK || st.WGPeers[0].Endpoint != "200.1.2.3:51510" {
		t.Fatalf("WGPeers inesperado: %+v", st.WGPeers)
	}
	if len(st.Gateways) != 3 {
		t.Fatalf("esperado 3 gateways, obtido %d", len(st.Gateways))
	}
	if len(st.GatewayGroups) != 1 || len(st.GatewayGroups[0].Members) != 2 {
		t.Fatalf("GatewayGroups inesperado: %+v", st.GatewayGroups)
	}
	if len(st.FilterRules) != 2 || !st.FilterRules[0].VPNRelated || st.FilterRules[1].VPNRelated {
		t.Fatalf("FilterRules VPNRelated inesperado: %+v", st.FilterRules)
	}
	if len(st.FilterRules[0].Categories) != 1 || st.FilterRules[0].Categories[0] != "FLOATING - PINNING WAN" {
		t.Fatalf("FilterRules categories inesperado: %+v", st.FilterRules)
	}
	if st.FilterRules[0].Interface != "VIVO, STARLINK" {
		t.Fatalf("esperado interface amigavel 'VIVO, STARLINK', obtido %q", st.FilterRules[0].Interface)
	}
	if len(st.SNATRules) != 1 || !st.SNATRules[0].StaticPort || st.SNATRules[0].Categories[0] != "SNAT - ROUTE-TO WAN" {
		t.Fatalf("SNATRules inesperado: %+v", st.SNATRules)
	}
	if st.SNATRules[0].Interface != "STARLINK" || st.SNATRules[0].Target != "VIVO (IP)" {
		t.Fatalf("SNAT amigavel inesperado: iface=%q target=%q", st.SNATRules[0].Interface, st.SNATRules[0].Target)
	}
}
