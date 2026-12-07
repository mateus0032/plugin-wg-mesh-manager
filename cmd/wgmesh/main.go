// wgmesh — CLI & Engine do WireGuard Mesh Manager (Orquestrador Multi-WAN).
// Chamado pela WebGUI MVC do OPNsense (via configd) ou diretamente via SSH.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mateus0032/plugin-wg-mesh-manager/internal/bundle"
	"github.com/mateus0032/plugin-wg-mesh-manager/internal/opnsense"
	"github.com/mateus0032/plugin-wg-mesh-manager/internal/planner"
	"github.com/mateus0032/plugin-wg-mesh-manager/internal/remoteapi"
)

const Version = "1.0.0-wgmesh-go"

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

var jsonErrMode bool

func fail(msg string, args ...any) {
	formatted := fmt.Sprintf(msg, args...)
	if jsonErrMode {
		b, _ := json.Marshal(map[string]string{"wgmesh_error": formatted})
		fmt.Println(string(b))
		os.Exit(0)
	}
	fmt.Fprintf(os.Stderr, "ERROR: %s\n", formatted)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("wgmesh %s — WireGuard Mesh Manager\n", Version)
		fmt.Println("Subcomandos: discover | plan | apply | export-bundle | inspect-bundle | import-bundle | push-remote | status | version")
		os.Exit(0)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	if sub == "-json-err" && len(args) >= 1 {
		jsonErrMode = true
		sub = args[0]
		args = args[1:]
	}

	switch sub {
	case "version":
		fmt.Println(Version)

	case "discover":
		fs := flag.NewFlagSet("discover", flag.ExitOnError)
		cfg := fs.String("config", opnsense.DefaultConfigXML, "Caminho do config.xml")
		_ = fs.Parse(args)
		st, err := opnsense.DiscoverLocal(*cfg)
		if err != nil {
			fail("%v", err)
		}
		printJSON(st)

	case "plan":
		fs := flag.NewFlagSet("plan", flag.ExitOnError)
		inFile := fs.String("in", "", "Arquivo JSON de PlanRequest")
		outFile := fs.String("out", "", "Arquivo JSON de saida (opcional, stdout se vazio)")
		_ = fs.Parse(args)
		if *inFile == "" {
			fail("informe -in <request.json>")
		}
		raw, err := os.ReadFile(*inFile)
		if err != nil {
			fail("ler %s: %v", *inFile, err)
		}
		var req planner.PlanRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			fail("parse request: %v", err)
		}
		mp, err := planner.BuildMeshPlan(req)
		if err != nil {
			fail("%v", err)
		}
		if *outFile != "" {
			b, _ := json.MarshalIndent(mp, "", "  ")
			if err := os.WriteFile(*outFile, b, 0o600); err != nil {
				fail("gravar %s: %v", *outFile, err)
			}
			fmt.Printf("Plano salvo em %s (%d tuneis)\n", *outFile, len(mp.LocalPlan.Tunnels))
		} else {
			printJSON(mp)
		}

	case "apply":
		fs := flag.NewFlagSet("apply", flag.ExitOnError)
		inFile := fs.String("in", "", "Arquivo JSON de SitePlan")
		dryRun := fs.Bool("dry-run", false, "Apenas simular sem gravar")
		_ = fs.Parse(args)
		if *inFile == "" {
			fail("informe -in <site_plan.json>")
		}
		raw, err := os.ReadFile(*inFile)
		if err != nil {
			fail("ler %s: %v", *inFile, err)
		}
		var sp planner.SitePlan
		if err := json.Unmarshal(raw, &sp); err != nil {
			fail("parse SitePlan: %v", err)
		}
		rep, err := opnsense.ApplySitePlan(sp, *dryRun)
		if err != nil {
			fail("%v", err)
		}
		printJSON(rep)

	case "export-bundle":
		fs := flag.NewFlagSet("export-bundle", flag.ExitOnError)
		inFile := fs.String("in", "", "Arquivo JSON de SitePlan (RemotePlan) ou MeshPlan")
		outFile := fs.String("out", "", "Arquivo .wgmesh de saida")
		pass := fs.String("pass", "", "Senha temporaria para criptografar o bundle")
		ttlHours := fs.Int("ttl-hours", 24, "Validade do bundle em horas (0 = sem expiracao)")
		_ = fs.Parse(args)
		if *inFile == "" || *outFile == "" || *pass == "" {
			fail("uso: export-bundle -in <plan.json> -out <site.wgmesh> -pass <senha>")
		}
		raw, err := os.ReadFile(*inFile)
		if err != nil {
			fail("ler %s: %v", *inFile, err)
		}
		var sp planner.SitePlan
		// Aceita tanto MeshPlan (extrai remote_plan) quanto SitePlan direto
		var mp planner.MeshPlan
		if err := json.Unmarshal(raw, &mp); err == nil && len(mp.RemotePlan.Tunnels) > 0 {
			sp = mp.RemotePlan
		} else if err := json.Unmarshal(raw, &sp); err != nil || len(sp.Tunnels) == 0 {
			fail("arquivo %s nao contem um SitePlan/MeshPlan valido", *inFile)
		}
		sealed, err := bundle.Seal(sp, *pass, sp.RemoteSite.Name, sp.LocalSite.Name, time.Duration(*ttlHours)*time.Hour)
		if err != nil {
			fail("%v", err)
		}
		if err := os.WriteFile(*outFile, sealed, 0o600); err != nil {
			fail("gravar %s: %v", *outFile, err)
		}
		fmt.Printf("Bundle criptografado gerado em %s (%d tuneis)\n", *outFile, len(sp.Tunnels))

	case "inspect-bundle":
		fs := flag.NewFlagSet("inspect-bundle", flag.ExitOnError)
		inFile := fs.String("in", "", "Arquivo .wgmesh")
		pass := fs.String("pass", "", "Senha do bundle")
		_ = fs.Parse(args)
		raw, err := os.ReadFile(*inFile)
		if err != nil {
			fail("ler %s: %v", *inFile, err)
		}
		var sp planner.SitePlan
		env, err := bundle.Open(raw, *pass, &sp)
		if err != nil {
			fail("%v", err)
		}
		printJSON(map[string]any{"envelope": env, "plan": sp})

	case "import-bundle":
		fs := flag.NewFlagSet("import-bundle", flag.ExitOnError)
		inFile := fs.String("in", "", "Arquivo .wgmesh")
		pass := fs.String("pass", "", "Senha do bundle")
		wanMapFile := fs.String("wanmap", "", "JSON opcional mapeando codigo WAN -> WANSpec local")
		dryRun := fs.Bool("dry-run", false, "Simular sem aplicar")
		_ = fs.Parse(args)
		raw, err := os.ReadFile(*inFile)
		if err != nil {
			fail("ler %s: %v", *inFile, err)
		}
		var sp planner.SitePlan
		if _, err := bundle.Open(raw, *pass, &sp); err != nil {
			fail("%v", err)
		}
		if *wanMapFile != "" {
			wmRaw, err := os.ReadFile(*wanMapFile)
			if err != nil {
				fail("ler wanmap: %v", err)
			}
			var wm map[string]planner.WANSpec
			if err := json.Unmarshal(wmRaw, &wm); err != nil {
				fail("parse wanmap: %v", err)
			}
			// Normaliza chaves para maiúsculas
			norm := make(map[string]planner.WANSpec, len(wm))
			for k, v := range wm {
				norm[strings.ToUpper(strings.TrimSpace(k))] = v
			}
			sp.RemapLocalWANs(norm)
		}
		rep, err := opnsense.ApplySitePlan(sp, *dryRun)
		if err != nil {
			fail("%v", err)
		}
		printJSON(rep)

	case "discover-remote":
		fs := flag.NewFlagSet("discover-remote", flag.ExitOnError)
		reqFile := fs.String("req", "", "Arquivo JSON com {url, key, secret, insecure}")
		url := fs.String("url", "", "URL HTTPS do OPNsense remoto")
		key := fs.String("key", "", "API Key")
		secret := fs.String("secret", "", "API Secret")
		sourceIP := fs.String("source-ip", "", "IP local de origem (LAN/WAN/WG)")
		insecure := fs.Bool("insecure", true, "Ignorar certificado autoassinado")
		_ = fs.Parse(args)
		u, k, s, src, ins := *url, *key, *secret, *sourceIP, *insecure
		if *reqFile != "" {
			raw, err := os.ReadFile(*reqFile)
			if err != nil {
				fail("ler %s: %v", *reqFile, err)
			}
			var payload struct {
				URL      string `json:"url"`
				Key      string `json:"key"`
				Secret   string `json:"secret"`
				SourceIP string `json:"source_ip"`
				Insecure *bool  `json:"insecure"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				fail("parse req: %v", err)
			}
			u, k, s, src = payload.URL, payload.Key, payload.Secret, payload.SourceIP
			if payload.Insecure != nil {
				ins = *payload.Insecure
			}
		}
		if u == "" || k == "" || s == "" {
			fail("uso: discover-remote -req <req.json> ou -url <https://...> -key <k> -secret <s>")
		}
		cli := remoteapi.NewClient(u, k, s, ins, src)
		st, err := cli.Discover()
		if err != nil {
			fail("%v", err)
		}
		printJSON(st)

	case "push-remote":
		fs := flag.NewFlagSet("push-remote", flag.ExitOnError)
		reqFile := fs.String("req", "", "Arquivo JSON com {url, key, secret, insecure, dry_run, plan}")
		url := fs.String("url", "", "URL HTTPS do OPNsense remoto (ex: https://131.108.129.39:8443)")
		key := fs.String("key", "", "API Key")
		secret := fs.String("secret", "", "API Secret")
		sourceIP := fs.String("source-ip", "", "IP local de origem (LAN/WAN/WG)")
		inFile := fs.String("in", "", "Arquivo JSON de SitePlan (RemotePlan)")
		insecure := fs.Bool("insecure", true, "Ignorar certificado autoassinado")
		dryRun := fs.Bool("dry-run", false, "Simular no destino")
		_ = fs.Parse(args)
		u, k, s, src, ins, dr := *url, *key, *secret, *sourceIP, *insecure, *dryRun
		var sp planner.SitePlan
		if *reqFile != "" {
			raw, err := os.ReadFile(*reqFile)
			if err != nil {
				fail("ler %s: %v", *reqFile, err)
			}
			var payload struct {
				URL      string           `json:"url"`
				Key      string           `json:"key"`
				Secret   string           `json:"secret"`
				SourceIP string           `json:"source_ip"`
				Insecure *bool            `json:"insecure"`
				DryRun   bool             `json:"dry_run"`
				Plan     planner.SitePlan `json:"plan"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				fail("parse req: %v", err)
			}
			u, k, s, src, sp = payload.URL, payload.Key, payload.Secret, payload.SourceIP, payload.Plan
			if payload.Insecure != nil {
				ins = *payload.Insecure
			}
			if payload.DryRun {
				dr = true
			}
		} else {
			if u == "" || k == "" || s == "" || *inFile == "" {
				fail("uso: push-remote -req <req.json> ou -url <https://...> -key <k> -secret <s> -in <plan.json>")
			}
			raw, err := os.ReadFile(*inFile)
			if err != nil {
				fail("ler %s: %v", *inFile, err)
			}
			if err := json.Unmarshal(raw, &sp); err != nil {
				fail("parse SitePlan: %v", err)
			}
		}
		if u == "" || k == "" || s == "" {
			fail("informe url, key e secret do OPNsense remoto")
		}
		cli := remoteapi.NewClient(u, k, s, ins, src)
		rep, err := cli.ApplyRemote(sp, dr)
		if err != nil {
			fail("%v", err)
		}
		printJSON(rep)

	case "status":
		st, err := opnsense.GetLiveStatus()
		if err != nil {
			fail("%v", err)
		}
		printJSON(st)

	case "update-tunnel":
		fs := flag.NewFlagSet("update-tunnel", flag.ExitOnError)
		reqFile := fs.String("req", "", "Arquivo JSON de TunnelUpdateRequest")
		_ = fs.Parse(args)
		if *reqFile == "" {
			fail("uso: update-tunnel -req <update.json>")
		}
		raw, err := os.ReadFile(*reqFile)
		if err != nil {
			fail("ler %s: %v", *reqFile, err)
		}
		var req opnsense.TunnelUpdateRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			fail("parse TunnelUpdateRequest: %v", err)
		}
		rep, err := opnsense.UpdateTunnel(req)
		if err != nil {
			fail("%v", err)
		}
		printJSON(rep)

	case "delete-tunnel":
		fs := flag.NewFlagSet("delete-tunnel", flag.ExitOnError)
		uuid := fs.String("uuid", "", "UUID da instancia WireGuard")
		_ = fs.Parse(args)
		if *uuid == "" {
			fail("uso: delete-tunnel -uuid <server_uuid>")
		}
		rep, err := opnsense.DeleteTunnel(*uuid)
		if err != nil {
			fail("%v", err)
		}
		printJSON(rep)

	default:
		fail("subcomando desconhecido: %s", sub)
	}
}
