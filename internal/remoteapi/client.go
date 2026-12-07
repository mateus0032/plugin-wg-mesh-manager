// Package remoteapi implementa o cliente HTTPS do Modo 1 (Conexão Direta via API OPNsense)
// para descobrir WANs remotas e aplicar o RemotePlan automaticamente no firewall destino.
package remoteapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/mateus0032/plugin-wg-mesh-manager/internal/opnsense"
	"github.com/mateus0032/plugin-wg-mesh-manager/internal/planner"
)

// mtuSafeConn fatia qualquer escrita TCP em blocos de até 1200 bytes com TCP_NODELAY
// para nunca atingir EMSGSIZE ("message too long") em redirecionamentos pf route-to -> wgX (MTU 1420).
type mtuSafeConn struct {
	net.Conn
}

func (c *mtuSafeConn) Write(p []byte) (int, error) {
	const maxChunk = 1200
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxChunk {
			n = maxChunk
		}
		written, err := c.Conn.Write(p[:n])
		total += written
		if err != nil {
			return total, err
		}
		p = p[written:]
	}
	return total, nil
}

// Client comunica-se com a API REST do plugin WireGuard Mesh Manager em um OPNsense remoto.
type Client struct {
	BaseURL string
	APIKey  string
	Secret  string
	HTTP    *http.Client
}

// NewClient cria um cliente HTTPS com Basic Auth (API Key / Secret do OPNsense),
// opcionalmente fazendo bind no IP de origem (LAN/WAN/WG) e limitando TCP_MAXSEG a 1360
// para evitar EMSGSIZE ("message too long") ao trafegar sobre túneis WireGuard.
func NewClient(baseURL, apiKey, secret string, insecureSkipVerify bool, sourceIP ...string) *Client {
	dialer := &net.Dialer{
		Timeout:   20 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1360)
			})
			return nil
		},
	}
	if len(sourceIP) > 0 {
		if ip := net.ParseIP(strings.TrimSpace(sourceIP[0])); ip != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		Secret:  secret,
		HTTP: &http.Client{
			Timeout: 45 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, err := dialer.DialContext(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
					return &mtuSafeConn{Conn: conn}, nil
				},
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: insecureSkipVerify,
					// Evita X25519MLKEM768 (>1500B) no ClientHello que estoura MTU 1420 em pf route-to -> wgX
					CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
				},
			},
		},
	}
}

func (c *Client) doJSON(method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.APIKey, c.Secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("conexao API %s: %w", c.BaseURL+path, err)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("Plugin WireGuard Mesh Manager nao encontrado no OPNsense remoto (HTTP 404 em %s). Instale o plugin no firewall remoto para habilitar a descoberta e configuracao via API", path)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Acesso negado no OPNsense remoto (HTTP %d em %s). Verifique a API Key/Secret e a permissao 'VPN: WireGuard Mesh Manager' do usuario", resp.StatusCode, path)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d em %s: %s", resp.StatusCode, path, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decodificar resposta %s: %w", path, err)
		}
	}
	return nil
}

// Discover consulta WANs, LAN e próxima porta/bloco livres do firewall remoto.
func (c *Client) Discover() (*opnsense.DiscoveredState, error) {
	var resp struct {
		Success bool                      `json:"success"`
		Data    *opnsense.DiscoveredState `json:"data"`
		Error   string                    `json:"error"`
	}
	if err := c.doJSON(http.MethodGet, "/api/wgmesh/service/discover", nil, &resp); err != nil {
		return nil, err
	}
	if !resp.Success {
		return nil, fmt.Errorf("discover remoto falhou: %s", resp.Error)
	}
	return resp.Data, nil
}

// ApplyRemote envia o RemotePlan para ser aplicado no firewall remoto (ou simulado com dryRun).
func (c *Client) ApplyRemote(plan planner.SitePlan, dryRun bool) (*opnsense.ApplyReport, error) {
	payload := map[string]any{
		"plan":    plan,
		"dry_run": dryRun,
	}
	var resp struct {
		Success bool                  `json:"success"`
		Report  *opnsense.ApplyReport `json:"report"`
		Error   string                `json:"error"`
	}
	if err := c.doJSON(http.MethodPost, "/api/wgmesh/service/apply", payload, &resp); err != nil {
		return nil, err
	}
	if !resp.Success {
		return resp.Report, fmt.Errorf("apply remoto falhou: %s", resp.Error)
	}
	return resp.Report, nil
}
