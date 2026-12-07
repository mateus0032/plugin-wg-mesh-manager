<style>
  .wgmesh-wrap { padding: 18px 24px; max-width: 100%; overflow-x: hidden; box-sizing: border-box; }
  .wgmesh-card { background: #fff; border: 1px solid #ddd; border-radius: 8px; padding: 22px 26px; margin-bottom: 18px; box-shadow: 0 2px 6px rgba(0,0,0,0.05); max-width: 100%; overflow: hidden; }
  .wgmesh-card h3 { margin-top: 0; margin-bottom: 14px; font-weight: 600; font-size: 16px; }
  .wgmesh-scroll { width: 100%; max-width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; display: block; }
  .wgmesh-scroll > table { width: max-content; min-width: 100%; margin-bottom: 0; font-size: 13px; }
  .wgmesh-scroll td, .wgmesh-scroll th { vertical-align: middle !important; padding: 8px 12px !important; white-space: nowrap !important; word-break: normal !important; }
  .wgmesh-scroll code { white-space: nowrap; font-size: 12px; }
  .wgmesh-actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }
  .wgmesh-pre { background: #11161c; color: #7ee787; padding: 14px 16px; border-radius: 6px; max-height: 360px; overflow: auto; font-size: 12.5px; }
  .wgmesh-kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .wgmesh-kpi { background: #f8f9fa; border: 1px solid #e2e6ea; border-radius: 6px; padding: 12px 14px; text-align: center; }
  .wgmesh-kpi .num { font-size: 22px; font-weight: 700; color: #1e88e5; line-height: 1.2; }
  .wgmesh-kpi .lbl { font-size: 11.5px; color: #555; margin-top: 2px; }
  .wgmesh-safe-banner { background: #e8f5e9; border: 1px solid #a5d6a7; color: #1b5e20; border-radius: 6px; padding: 12px 16px; margin-bottom: 12px; font-size: 13px; }
  .wgmesh-mss-banner { background: #fff8e1; border: 1px solid #ffe082; color: #6d4c00; border-radius: 6px; padding: 11px 16px; margin-bottom: 16px; font-size: 12.5px; }
  .wgmesh-status-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }
  .wgmesh-live-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; background: #2e7d32; margin-right: 6px; animation: wgmesh-pulse 2s infinite; }
  #modal-edit-tunnel .modal-header { padding: 16px 26px !important; }
  #modal-edit-tunnel .modal-body { padding: 22px 28px !important; max-height: 72vh; overflow-y: auto; box-sizing: border-box; }
  #modal-edit-tunnel .modal-footer { padding: 14px 26px !important; }
  #modal-edit-tunnel .row { margin-left: -10px !important; margin-right: -10px !important; }
  #modal-edit-tunnel [class*="col-"] { padding-left: 10px !important; padding-right: 10px !important; }
  #modal-edit-tunnel .form-control { width: 100% !important; box-sizing: border-box; }
  #modal-edit-tunnel .checkbox { margin-top: 4px; margin-bottom: 10px; }
  @keyframes wgmesh-pulse { 0% { opacity: 1; } 50% { opacity: 0.35; } 100% { opacity: 1; } }
  @media (max-width: 767px) {
    .wgmesh-wrap { padding: 10px 8px; }
    .wgmesh-card { padding: 14px 16px; }
    #modal-edit-tunnel .modal-header,
    #modal-edit-tunnel .modal-body,
    #modal-edit-tunnel .modal-footer { padding: 14px 16px !important; }
    .wgmesh-actions .btn { flex: 1 1 auto; }
  }
</style>

<div class="wgmesh-wrap">
  <div class="wgmesh-safe-banner">
    <i class="fa fa-shield"></i>
    <strong>{{ lang._('Gerenciamento Seguro com Backup Automático:') }}</strong>
    {{ lang._('Novas malhas são criadas em modo aditivo (bloqueando colisões de porta UDP e /30). Ao editar ou deletar uma instância existente, as regras de Firewall e SNAT vinculadas são sincronizadas automaticamente após backup do config.xml.') }}
  </div>

  <div class="wgmesh-mss-banner">
    <i class="fa fa-exclamation-triangle"></i>
    <strong>{{ lang._('Recomendação obrigatória (em AMBOS os firewalls — Matriz e Filial):') }}</strong>
    {{ lang._('Configure uma regra de MSS Clamping em') }}
    <strong>Firewall → Settings → Normalization</strong>
    {{ lang._('(Interface:') }} <code>WireGuard (Group)</code>, <strong>Max MSS:</strong> <code>1360</code>{{ lang._(') para evitar erros de MTU ("message too long" / travamentos HTTPS e TCP) nos túneis WireGuard.') }}
  </div>

  <ul class="nav nav-tabs" role="tablist" id="wgmesh-tabs">
    <li class="active"><a href="#tab-existing" role="tab" data-toggle="tab"><i class="fa fa-lock"></i> {{ lang._('Instâncias WireGuard') }}</a></li>
    <li><a href="#tab-create" role="tab" data-toggle="tab"><i class="fa fa-sitemap"></i> {{ lang._('Criar Túneis (Multi-WAN)') }}</a></li>
    <li><a href="#tab-import" role="tab" data-toggle="tab"><i class="fa fa-upload"></i> {{ lang._('Importar .wgmesh (Filial)') }}</a></li>
    <li><a href="#tab-status" role="tab" data-toggle="tab"><i class="fa fa-heartbeat"></i> {{ lang._('Status') }}</a></li>
  </ul>

  <div class="tab-content" style="margin-top: 16px;">
    <!-- ABA 1: INSTÂNCIAS WIREGUARD EXISTENTES (EDITAR / DELETAR) -->
    <div class="tab-pane active" id="tab-existing">
      <div class="wgmesh-kpis">
        <div class="wgmesh-kpi"><div class="num" id="kpi-wg-srv">0</div><div class="lbl">Instâncias WireGuard</div></div>
        <div class="wgmesh-kpi"><div class="num" id="kpi-wg-on">0</div><div class="lbl">Ativas</div></div>
        <div class="wgmesh-kpi"><div class="num" id="kpi-wg-peer">0</div><div class="lbl">Peers Vinculados</div></div>
      </div>

      <div class="wgmesh-card">
        <div class="row" style="margin-bottom: 14px;">
          <div class="col-sm-8 form-group" style="margin-bottom:0;">
            <input type="text" id="inv-search" class="form-control" placeholder="Filtrar instâncias por nome, wgX, porta UDP, /30, peer ou endpoint..." />
          </div>
          <div class="col-sm-4 text-right">
            <button class="btn btn-default" id="btn-refresh-inv"><i class="fa fa-refresh"></i> {{ lang._('Recarregar') }}</button>
          </div>
        </div>

        <div id="mutate-alert" class="alert" style="display:none; margin-bottom:14px;"></div>

        <div class="wgmesh-scroll">
          <table class="table table-striped table-condensed inv-table" id="inv-wg-servers">
            <thead>
              <tr>
                <th>Status</th>
                <th>Device</th>
                <th>Nome</th>
                <th>Porta UDP</th>
                <th>Tunnel Address</th>
                <th>Peer / Endpoint</th>
                <th>Keepalive</th>
                <th style="width:150px; text-align:right;">Ações</th>
              </tr>
            </thead>
            <tbody></tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- ABA 2: CRIAR TÚNEIS (FLUXO SIMPLIFICADO) -->
    <div class="tab-pane" id="tab-create">
      <!-- PASSO 1: MODO DE CONEXÃO COM A FILIAL -->
      <div class="wgmesh-card">
        <h3><i class="fa fa-plug"></i> {{ lang._('1. Filial de Destino e Modo de Conexão') }}</h3>
        <div class="btn-group" data-toggle="buttons" style="margin-bottom:16px;">
          <label class="btn btn-default active" id="mode-btn-api">
            <input type="radio" name="conn-mode" value="api" checked />
            <i class="fa fa-cloud-upload"></i> {{ lang._('Conectar direto na Filial via API (IP Fixo)') }}
          </label>
          <label class="btn btn-default" id="mode-btn-bundle">
            <input type="radio" name="conn-mode" value="bundle" />
            <i class="fa fa-file-code-o"></i> {{ lang._('Gerar arquivo .wgmesh (Filial Starlink / CGNAT)') }}
          </label>
        </div>

        <!-- MODO API -->
        <div id="box-mode-api" style="background:#f8f9fa; border:1px solid #e2e6ea; border-radius:6px; padding:14px 16px; margin-bottom:14px;">
          <p class="text-muted" style="font-size:12px; margin-top:0; margin-bottom:10px;">
            <i class="fa fa-info-circle"></i>
            {{ lang._('Pré-requisito: o plugin WireGuard Mesh Manager também precisa estar instalado no OPNsense da filial para habilitar a descoberta e configuração automática via API.') }}
          </p>
          <div class="row">
            <div class="col-sm-3 form-group">
              <label>{{ lang._('URL HTTPS da Filial') }}</label>
              <input type="text" id="remote-api-url" class="form-control" placeholder="https://192.168.20.1:10443" />
            </div>
            <div class="col-sm-3 form-group">
              <label>{{ lang._('Sair pela Interface (LAN / LINK)') }}</label>
              <select id="remote-api-source-ip" class="form-control">
                <option value="">Automático (Rota padrão)</option>
              </select>
            </div>
            <div class="col-sm-2 form-group">
              <label>{{ lang._('API Key') }}</label>
              <input type="text" id="remote-api-key" class="form-control" placeholder="API Key" />
            </div>
            <div class="col-sm-2 form-group">
              <label>{{ lang._('API Secret') }}</label>
              <input type="password" id="remote-api-secret" class="form-control" placeholder="API Secret" />
            </div>
            <div class="col-sm-2 form-group">
              <label>&nbsp;</label>
              <button class="btn btn-primary btn-block" id="btn-discover-remote"><i class="fa fa-refresh"></i> {{ lang._('Conectar') }}</button>
            </div>
          </div>
          <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px;">
            <label style="font-weight:normal; margin:0; font-size:12.5px;">
              <input type="checkbox" id="remote-api-insecure" checked /> {{ lang._('Ignorar certificado SSL autoassinado') }}
            </label>
            <span id="remote-api-status" style="font-size:12.5px;"></span>
          </div>
        </div>

        <!-- IDENTIFICAÇÃO SIMPLES DA FILIAL -->
        <div class="row">
          <div class="col-sm-5 form-group">
            <label>{{ lang._('Nome da Filial') }}</label>
            <input type="text" id="remote-name" class="form-control" placeholder="Ex: Filial 3" />
          </div>
          <div class="col-sm-4 form-group">
            <label>{{ lang._('Rede LAN da Filial (opcional, para acesso local)') }}</label>
            <input type="text" id="remote-lan" class="form-control" placeholder="Ex: 192.168.30.0/24" />
          </div>
          <div class="col-sm-3 form-group" id="box-bundle-pass" style="display:none;">
            <label>{{ lang._('Senha do arquivo .wgmesh') }}</label>
            <input type="password" id="bundle-pass" class="form-control" placeholder="Mínimo 6 caracteres" />
          </div>
        </div>
      </div>

      <!-- PASSO 2: VINCULAR INTERFACES (1 OU MAIS TÚNEIS) -->
      <div class="wgmesh-card">
        <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; margin-bottom:12px;">
          <h3 style="margin:0;"><i class="fa fa-exchange"></i> {{ lang._('2. Vincular Interfaces (1 linha = 1 Túnel WireGuard)') }}</h3>
          <button class="btn btn-primary btn-sm" id="btn-add-tunnel-row"><i class="fa fa-plus"></i> {{ lang._('Adicionar Túnel') }}</button>
        </div>
        <p class="text-muted" style="font-size:12.5px; margin-bottom:12px;">
          {{ lang._('Escolha a interface deste firewall e a interface correspondente na Filial. Você pode adicionar vários túneis de uma vez — portas UDP, IPs /30, chaves, Pinning, Anti-Leak, SNAT e Gateways serão gerados automaticamente.') }}
        </p>

        <div class="wgmesh-scroll">
          <table class="table table-striped table-condensed" id="tunnel-pairs-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Interface Local (Este Firewall)</th>
                <th>IP Público Local</th>
                <th style="text-align:center;"></th>
                <th>Interface na Filial (Remota)</th>
                <th>Tipo / IP Público da Filial</th>
                <th>Porta UDP</th>
                <th>Direção / Validação</th>
                <th></th>
              </tr>
            </thead>
            <tbody></tbody>
          </table>
        </div>
        <div id="wizard-dup-warning" class="alert alert-warning" style="display:none; margin-top:12px; margin-bottom:0; font-size:12.5px;"></div>

        <div style="margin-top:12px;">
          <a href="#wgmesh-advanced-box" data-toggle="collapse" style="font-size:12.5px;">
            <i class="fa fa-sliders"></i> {{ lang._('Opções avançadas (preenchidas automaticamente)') }}
          </a>
          <div id="wgmesh-advanced-box" class="collapse" style="margin-top:10px; padding:12px 14px; background:#f8f9fa; border:1px solid #e2e6ea; border-radius:6px;">
            <div class="row">
              <div class="col-sm-3 form-group">
                <label>{{ lang._('Nome Local') }}</label>
                <input type="text" id="local-name" class="form-control input-sm" value="Matriz" />
              </div>
              <div class="col-sm-3 form-group">
                <label>{{ lang._('LAN Local') }}</label>
                <input type="text" id="local-lan" class="form-control input-sm" />
              </div>
              <div class="col-sm-3 form-group">
                <label>{{ lang._('Porta Base UDP (auto)') }}</label>
                <input type="number" id="base-port" class="form-control input-sm" value="51530" />
              </div>
              <div class="col-sm-3 form-group">
                <label>{{ lang._('Bloco /30 10.250.X.0 (auto)') }}</label>
                <input type="number" id="site-block" class="form-control input-sm" value="40" />
              </div>
            </div>
          </div>
        </div>

        <div class="wgmesh-actions" style="margin-top:18px;">
          <button class="btn btn-info" id="btn-sim-wizard"><i class="fa fa-eye"></i> {{ lang._('Simular (Dry-Run)') }}</button>
          <button class="btn btn-success" id="btn-run-api-both"><i class="fa fa-rocket"></i> {{ lang._('Criar Túneis na Matriz + Filial (API)') }}</button>
          <button class="btn btn-warning" id="btn-run-bundle-flow" style="display:none;"><i class="fa fa-download"></i> {{ lang._('Aplicar Aqui e Baixar .wgmesh da Filial') }}</button>
        </div>
      </div>

      <div class="wgmesh-card" id="plan-preview-card" style="display:none;">
        <h3><i class="fa fa-list"></i> {{ lang._('Resultado / Simulação') }}</h3>
        <pre class="wgmesh-pre" id="plan-preview-out"></pre>
      </div>
    </div>

    <!-- ABA 3: IMPORTAR BUNDLE (.wgmesh) -->
    <div class="tab-pane" id="tab-import">
      <div class="wgmesh-card">
        <h3><i class="fa fa-upload"></i> {{ lang._('Importar Arquivo .wgmesh (Filial Starlink / Offline)') }}</h3>
        <div class="form-group">
          <label>{{ lang._('Selecione o arquivo .wgmesh gerado na Matriz') }}</label>
          <input type="file" id="import-file" accept=".wgmesh,.json" class="form-control" />
        </div>
        <div class="form-group">
          <label>{{ lang._('Senha temporária do bundle') }}</label>
          <input type="password" id="import-pass" class="form-control" />
        </div>
        <div class="wgmesh-actions">
          <button class="btn btn-primary" id="btn-inspect-bundle"><i class="fa fa-search"></i> {{ lang._('1. Descriptografar e Visualizar') }}</button>
          <button class="btn btn-info" id="btn-import-dry" disabled><i class="fa fa-eye"></i> {{ lang._('2. Simular (Dry-Run) na Filial') }}</button>
          <button class="btn btn-success" id="btn-import-apply" disabled><i class="fa fa-check"></i> {{ lang._('3. Aplicar na Filial (Aditivo)') }}</button>
        </div>
        <div id="import-wan-map-box" style="display:none; margin-top:16px;">
          <label>{{ lang._('Mapeamento de WANs: associe cada WAN do arquivo .wgmesh à interface local deste OPNsense') }}</label>
          <div class="wgmesh-scroll">
            <table class="table table-striped table-condensed" id="import-wan-map-table">
              <thead>
                <tr><th>WAN no Bundle (.wgmesh)</th><th>Interface / Gateway Local neste OPNsense</th></tr>
              </thead>
              <tbody></tbody>
            </table>
          </div>
        </div>
        <pre class="wgmesh-pre" id="import-preview" style="margin-top:14px; display:none;"></pre>
      </div>
    </div>

    <!-- ABA 4: STATUS AO VIVO (AUTO-REFRESH 2s) -->
    <div class="tab-pane" id="tab-status">
      <div class="wgmesh-card">
        <div class="wgmesh-status-bar">
          <h3 style="margin:0;"><i class="fa fa-heartbeat"></i> {{ lang._('Status dos Túneis WireGuard') }}</h3>
          <div>
            <label style="font-weight:normal; margin-right:12px; cursor:pointer;">
              <span class="wgmesh-live-dot" id="status-live-dot"></span>
              <input type="checkbox" id="status-auto-refresh" checked /> {{ lang._('Atualizar a cada 2s') }}
            </label>
            <span class="text-muted" id="status-last-update" style="font-size:12px; margin-right:10px;"></span>
            <button class="btn btn-default btn-sm" id="btn-refresh-status"><i class="fa fa-refresh"></i> {{ lang._('Atualizar') }}</button>
          </div>
        </div>
        <div class="wgmesh-scroll">
          <table class="table table-striped table-condensed" id="wg-status-table">
            <thead>
              <tr><th>Status</th><th>Túnel / Interface</th><th>Endpoint</th><th>Último Handshake</th><th>RX</th><th>TX</th></tr>
            </thead>
            <tbody></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</div>

<!-- MODAL: EDITAR INSTÂNCIA WIREGUARD + PEER -->
<div class="modal fade" id="modal-edit-tunnel" tabindex="-1" role="dialog">
  <div class="modal-dialog modal-lg" role="document">
    <div class="modal-content">
      <div class="modal-header">
        <button type="button" class="close" data-dismiss="modal"><span>&times;</span></button>
        <h4 class="modal-title"><i class="fa fa-pencil"></i> {{ lang._('Editar Instância WireGuard & Peer') }}</h4>
      </div>
      <div class="modal-body">
        <input type="hidden" id="edit-srv-uuid" />
        <input type="hidden" id="edit-peer-uuid" />

        <h4 style="margin-top:0; font-size:14px; font-weight:600; border-bottom:1px solid #eee; padding-bottom:6px;">
          <i class="fa fa-server"></i> {{ lang._('Instância Local') }}
        </h4>
        <div class="row">
          <div class="col-sm-5 form-group">
            <label>{{ lang._('Nome da Instância') }}</label>
            <input type="text" id="edit-srv-name" class="form-control" />
          </div>
          <div class="col-sm-3 form-group">
            <label>{{ lang._('Porta UDP') }}</label>
            <input type="number" id="edit-srv-port" class="form-control" />
          </div>
          <div class="col-sm-4 form-group">
            <label>{{ lang._('Tunnel Address (/30)') }}</label>
            <input type="text" id="edit-srv-cidr" class="form-control" />
          </div>
        </div>
        <div class="row">
          <div class="col-sm-4 form-group">
            <label><input type="checkbox" id="edit-srv-enabled" /> {{ lang._('Instância Habilitada') }}</label>
          </div>
          <div class="col-sm-4 form-group">
            <label><input type="checkbox" id="edit-srv-disableroutes" /> {{ lang._('Disable Routes') }}</label>
          </div>
        </div>

        <div id="edit-peer-section">
          <h4 style="margin-top:10px; font-size:14px; font-weight:600; border-bottom:1px solid #eee; padding-bottom:6px;">
            <i class="fa fa-exchange"></i> {{ lang._('Peer Vinculado') }}
          </h4>
          <div class="row">
            <div class="col-sm-4 form-group">
              <label>{{ lang._('Nome do Peer') }}</label>
              <input type="text" id="edit-peer-name" class="form-control" />
            </div>
            <div class="col-sm-4 form-group">
              <label>{{ lang._('Endpoint IP Público') }}</label>
              <input type="text" id="edit-peer-ip" class="form-control" placeholder="vazio se CGNAT/responder" />
            </div>
            <div class="col-sm-2 form-group">
              <label>{{ lang._('Porta') }}</label>
              <input type="number" id="edit-peer-port" class="form-control" />
            </div>
            <div class="col-sm-2 form-group">
              <label>{{ lang._('Keepalive') }}</label>
              <input type="number" id="edit-peer-keepalive" class="form-control" />
            </div>
          </div>
          <div class="row">
            <div class="col-sm-6 form-group">
              <label>{{ lang._('Public Key do Peer') }}</label>
              <input type="text" id="edit-peer-pubkey" class="form-control" />
            </div>
            <div class="col-sm-6 form-group">
              <label>{{ lang._('Nova Preshared Key (deixe vazio para manter a atual)') }}</label>
              <input type="text" id="edit-peer-psk" class="form-control" placeholder="vazio = manter atual" />
            </div>
          </div>
          <div class="checkbox" style="margin-top:0;">
            <label><input type="checkbox" id="edit-peer-enabled" /> {{ lang._('Peer Habilitado') }}</label>
          </div>
        </div>

        <div class="alert alert-info" style="margin-top:12px; margin-bottom:0; padding:10px 12px; font-size:12.5px;">
          <label style="margin:0; font-weight:600; cursor:pointer;">
            <input type="checkbox" id="edit-sync-rules" checked />
            {{ lang._('Sincronizar automaticamente alterações de IP Público e Porta UDP nas regras de Firewall e SNAT vinculadas') }}
          </label>
        </div>
      </div>
      <div class="modal-footer">
        <button type="button" class="btn btn-default" data-dismiss="modal">{{ lang._('Cancelar') }}</button>
        <button type="button" class="btn btn-primary" id="btn-save-tunnel"><i class="fa fa-save"></i> {{ lang._('Salvar Alterações') }}</button>
      </div>
    </div>
  </div>
</div>

<script>
$(function () {
  let g_discovered = null;
  let g_remoteDiscovered = null;
  let g_meshPlan = null;
  let g_importRaw = '';
  let g_wgNameByDev = {};
  let g_statusTimer = null;
  let g_statusBusy = false;

  function makeCode(name, fallback) {
    let clean = String(name || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (clean.length >= 3) return clean.substring(0, 6);
    return fallback || 'SITE';
  }

  function esc(v) {
    return $('<div>').text(v == null ? '' : String(v)).html();
  }

  function formatBytes(bytes) {
    let b = Number(bytes) || 0;
    if (b < 1024) return b + ' B';
    const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
    let u = -1;
    do {
      b /= 1024;
      u++;
    } while (b >= 1024 && u < units.length - 1);
    return b.toFixed(2) + ' ' + units[u];
  }

  function formatHandshake(sec) {
    if (sec == null || sec < 0) return '<span class="text-muted">Nunca</span>';
    let s = Math.floor(sec);
    if (s < 60) return s + 's';
    let m = Math.floor(s / 60);
    let remS = s % 60;
    if (m < 60) return m + 'm ' + String(remS).padStart(2, '0') + 's';
    let h = Math.floor(m / 60);
    let remM = m % 60;
    if (h < 24) return h + 'h ' + String(remM).padStart(2, '0') + 'm ' + String(remS).padStart(2, '0') + 's';
    let d = Math.floor(h / 24);
    let remH = h % 24;
    return d + 'd ' + String(remH).padStart(2, '0') + 'h ' + String(remM).padStart(2, '0') + 'm';
  }

  function showMutateAlert(ok, msg) {
    let el = $('#mutate-alert');
    el.removeClass('alert-success alert-danger').addClass(ok ? 'alert-success' : 'alert-danger').html(esc(msg)).show();
  }

  function postJSON(url, payload, cb) {
    $.ajax({
      url: url,
      method: 'POST',
      contentType: 'application/json',
      data: JSON.stringify(payload),
      success: cb,
      error: function (xhr) { alert('Erro: ' + (xhr.responseText || xhr.statusText)); }
    });
  }

  function renderInventory(d) {
    const wgSrvs = d.wg_servers || [];
    g_wgNameByDev = {};
    let activeCount = 0;
    let totalPeers = 0;

    let tb = $('#inv-wg-servers tbody').empty();
    wgSrvs.forEach(function (s, idx) {
      if (s.enabled) activeCount++;
      let peers = s.peers || [];
      totalPeers += peers.length;
      let dev = s.instance !== '' && s.instance != null ? ('wg' + s.instance) : '-';
      if (dev !== '-') g_wgNameByDev[dev] = s.name;

      let st = s.enabled ? '<span class="label label-success">ON</span>' : '<span class="label label-default">OFF</span>';
      let peerHtml = '-';
      let kaHtml = '-';
      if (peers.length > 0) {
        peerHtml = peers.map(function (p) {
          let ep = p.endpoint ? ' <code>' + esc(p.endpoint) + '</code>' : ' <span class="text-muted">(responder/CGNAT)</span>';
          return '<div><strong>' + esc(p.name) + '</strong>' + ep + '</div>';
        }).join('');
        kaHtml = peers.map(function (p) { return p.keepalive ? esc(p.keepalive) + 's' : '-'; }).join(', ');
      } else if ((s.peer_names || []).length > 0) {
        peerHtml = esc(s.peer_names.join(', '));
      }

      tb.append(
        '<tr>' +
        '<td class="wgmesh-nowrap">' + st + '</td>' +
        '<td class="wgmesh-nowrap"><code>' + esc(dev) + '</code></td>' +
        '<td><strong>' + esc(s.name) + '</strong></td>' +
        '<td class="wgmesh-nowrap"><code>' + esc(s.port) + '</code></td>' +
        '<td class="wgmesh-nowrap"><code>' + esc(s.tunnel_address) + '</code></td>' +
        '<td>' + peerHtml + '</td>' +
        '<td class="wgmesh-nowrap">' + kaHtml + '</td>' +
        '<td class="wgmesh-nowrap" style="text-align:right;">' +
          '<button class="btn btn-xs btn-primary btn-edit-wg" data-idx="' + idx + '" title="Editar Instância e Peer"><i class="fa fa-pencil"></i> Editar</button> ' +
          '<button class="btn btn-xs btn-danger btn-del-wg" data-idx="' + idx + '" title="Deletar Instância e Regras Vinculadas"><i class="fa fa-trash"></i> Deletar</button>' +
        '</td>' +
        '</tr>'
      );
    });

    $('#kpi-wg-srv').text(wgSrvs.length);
    $('#kpi-wg-on').text(activeCount);
    $('#kpi-wg-peer').text(totalPeers);
  }

  function loadDiscover() {
    $.getJSON('/api/wgmesh/service/discover', function (res) {
      if (!res || !res.success) return;
      g_discovered = res.data;
      renderInventory(g_discovered);
      if (g_discovered.hostname) $('#local-name').val(g_discovered.hostname);
      if (g_discovered.lan_cidr) $('#local-lan').val(g_discovered.lan_cidr);
      if (g_discovered.next_free_port) $('#base-port').val(g_discovered.next_free_port);
      if (g_discovered.next_free_site_block) $('#site-block').val(g_discovered.next_free_site_block);
      populateApiSourceInterfaces(g_discovered);
      if ($('#tunnel-pairs-table tbody tr').length === 0) {
        addTunnelRow();
      } else {
        refreshLocalWanSelects();
      }
    });
  }

  function loadStatus() {
    if (g_statusBusy) return;
    g_statusBusy = true;
    $.getJSON('/api/wgmesh/service/status', function (res) {
      let tb = $('#wg-status-table tbody').empty();
      (res.data || []).forEach(function (t) {
        let badge = t.up ? '<span class="label label-success">UP</span>' : '<span class="label label-danger">DOWN</span>';
        let label = g_wgNameByDev[t.interface]
          ? '<strong>' + esc(g_wgNameByDev[t.interface]) + '</strong> <code style="margin-left:4px;">' + esc(t.interface) + '</code>'
          : '<strong>' + esc(t.interface) + '</strong>';
        tb.append(
          '<tr>' +
          '<td>' + badge + '</td>' +
          '<td>' + label + '</td>' +
          '<td><code>' + esc(t.endpoint || '-') + '</code></td>' +
          '<td>' + formatHandshake(t.handshake_age_sec) + '</td>' +
          '<td><code>' + esc(formatBytes(t.rx_bytes)) + '</code></td>' +
          '<td><code>' + esc(formatBytes(t.tx_bytes)) + '</code></td>' +
          '</tr>'
        );
      });
      let now = new Date();
      $('#status-last-update').text('Atualizado às ' + now.toLocaleTimeString());
    }).always(function () {
      g_statusBusy = false;
    });
  }

  function startStatusAutoRefresh() {
    if (g_statusTimer) clearInterval(g_statusTimer);
    g_statusTimer = setInterval(function () {
      if ($('#status-auto-refresh').is(':checked') && $('#tab-status').hasClass('active')) {
        loadStatus();
      }
    }, 2000);
  }

  // Abrir modal de edição de túnel
  $(document).on('click', '.btn-edit-wg', function () {
    let idx = parseInt($(this).data('idx'), 10);
    let srv = (g_discovered && g_discovered.wg_servers) ? g_discovered.wg_servers[idx] : null;
    if (!srv) return;

    $('#edit-srv-uuid').val(srv.uuid);
    $('#edit-srv-name').val(srv.name);
    $('#edit-srv-port').val(srv.port);
    $('#edit-srv-cidr').val(srv.tunnel_address);
    $('#edit-srv-enabled').prop('checked', !!srv.enabled);
    $('#edit-srv-disableroutes').prop('checked', !!srv.disable_routes);
    $('#edit-sync-rules').prop('checked', true);

    let peer = (srv.peers && srv.peers.length > 0) ? srv.peers[0] : null;
    if (peer) {
      $('#edit-peer-section').show();
      $('#edit-peer-uuid').val(peer.uuid);
      $('#edit-peer-name').val(peer.name);
      $('#edit-peer-enabled').prop('checked', !!peer.enabled);
      $('#edit-peer-pubkey').val(peer.public_key || '');
      $('#edit-peer-psk').val('');
      $('#edit-peer-keepalive').val(peer.keepalive || '');
      let epParts = (peer.endpoint || '').split(':');
      $('#edit-peer-ip').val(epParts[0] || '');
      $('#edit-peer-port').val(epParts[1] || '');
    } else {
      $('#edit-peer-section').hide();
      $('#edit-peer-uuid').val('');
    }
    $('#modal-edit-tunnel').modal('show');
  });

  $('#btn-save-tunnel').click(function () {
    let payload = {
      server_uuid: $('#edit-srv-uuid').val(),
      name: $('#edit-srv-name').val().trim(),
      enabled: $('#edit-srv-enabled').is(':checked'),
      port: String($('#edit-srv-port').val()).trim(),
      tunnel_address: $('#edit-srv-cidr').val().trim(),
      disable_routes: $('#edit-srv-disableroutes').is(':checked'),
      peer_uuid: $('#edit-peer-uuid').val(),
      peer_name: $('#edit-peer-name').val().trim(),
      peer_enabled: $('#edit-peer-enabled').is(':checked'),
      peer_pubkey: $('#edit-peer-pubkey').val().trim(),
      peer_psk: $('#edit-peer-psk').val().trim(),
      endpoint_ip: $('#edit-peer-ip').val().trim(),
      endpoint_port: String($('#edit-peer-port').val()).trim(),
      keepalive: String($('#edit-peer-keepalive').val()).trim(),
      sync_rules: $('#edit-sync-rules').is(':checked')
    };

    let btn = $(this).prop('disabled', true);
    postJSON('/api/wgmesh/service/updateTunnel', payload, function (res) {
      btn.prop('disabled', false);
      if (!res.success) {
        alert('Erro ao atualizar túnel: ' + res.error);
        return;
      }
      $('#modal-edit-tunnel').modal('hide');
      showMutateAlert(true, 'Túnel atualizado com sucesso! ' + (res.report.php_output || '') + ' (Backup: ' + (res.report.backup_path || '') + ')');
      loadDiscover();
      loadStatus();
    });
  });

  // Deletar túnel + peer exclusivo + regras Firewall/SNAT + gateway + interface optN
  $(document).on('click', '.btn-del-wg', function () {
    let idx = parseInt($(this).data('idx'), 10);
    let srv = (g_discovered && g_discovered.wg_servers) ? g_discovered.wg_servers[idx] : null;
    if (!srv) return;

    let msg = 'Deletar a instância WireGuard "' + srv.name + '" (UDP ' + srv.port + ')?\n\n' +
      'Isso também removerá automaticamente:\n' +
      '- O(s) Peer(s) exclusivos desta instância\n' +
      '- Regras de Firewall e SNAT vinculadas a esta porta/endpoint/interface\n' +
      '- Gateway e atribuição de interface wg' + (srv.instance || 'X') + '\n\n' +
      'Um backup automático do config.xml será salvo antes da exclusão.';
    if (!confirm(msg)) return;

    postJSON('/api/wgmesh/service/deleteTunnel', { server_uuid: srv.uuid }, function (res) {
      if (!res.success) {
        showMutateAlert(false, 'Erro ao deletar túnel: ' + res.error);
        return;
      }
      showMutateAlert(true, 'Túnel "' + srv.name + '" removido! ' + (res.report.php_output || '') + ' (Backup: ' + (res.report.backup_path || '') + ')');
      loadDiscover();
      loadStatus();
    });
  });

  $('#inv-search').on('input', function () {
    let q = $(this).val().toLowerCase().trim();
    $('.inv-table tbody tr').each(function () {
      let txt = $(this).text().toLowerCase();
      $(this).toggle(!q || txt.indexOf(q) !== -1);
    });
  });

  $('#btn-refresh-inv').click(loadDiscover);

  // ===== WIZARD SIMPLIFICADO DE CRIAÇÃO DE TÚNEIS =====
  function getConnMode() {
    return $('input[name="conn-mode"]:checked').val() || 'api';
  }

  function updateConnModeUI() {
    let mode = getConnMode();
    if (mode === 'api') {
      $('#box-mode-api').show();
      $('#box-bundle-pass').hide();
      $('#btn-run-api-both').show();
      $('#btn-run-bundle-flow').hide();
    } else {
      $('#box-mode-api').hide();
      $('#box-bundle-pass').show();
      $('#btn-run-api-both').hide();
      $('#btn-run-bundle-flow').show();
    }
    rebuildTunnelRowsForMode();
  }

  $('input[name="conn-mode"]').on('change', updateConnModeUI);

  function buildLocalWanOptions(selectedIdx) {
    let wans = (g_discovered && g_discovered.wans) ? g_discovered.wans : [];
    if (wans.length === 0) return '<option value="">Nenhuma WAN detectada</option>';
    return wans.map(function (w, i) {
      let tag = w.is_cgnat ? 'CGNAT' : (w.public_ip ? ('IP: ' + w.public_ip) : 'IP Público');
      let lbl = w.name + ' (' + w.id + ' — ' + tag + ')';
      return '<option value="' + i + '"' + (i === selectedIdx ? ' selected' : '') + '>' + esc(lbl) + '</option>';
    }).join('');
  }

  function buildRemoteWanOptions(selectedIdx) {
    let wans = (g_remoteDiscovered && g_remoteDiscovered.wans) ? g_remoteDiscovered.wans : [];
    if (wans.length === 0) return '';
    return wans.map(function (w, i) {
      let tag = w.is_cgnat ? 'CGNAT' : (w.public_ip ? ('IP: ' + w.public_ip) : 'IP Público');
      let lbl = w.name + ' (' + w.id + ' — ' + tag + ')';
      return '<option value="' + i + '"' + (i === selectedIdx ? ' selected' : '') + '>' + esc(lbl) + '</option>';
    }).join('');
  }

  function renumberTunnelRows() {
    $('#tunnel-pairs-table tbody tr').each(function (i) {
      $(this).find('.tp-num').text(i + 1);
    });
  }

  function syncLocalRowUI($tr) {
    let wans = (g_discovered && g_discovered.wans) ? g_discovered.wans : [];
    let idx = parseInt($tr.find('.tp-local-sel').val(), 10);
    let w = (!isNaN(idx) && wans[idx]) ? wans[idx] : null;
    let $ip = $tr.find('.tp-local-ip');
    if (w && w.is_cgnat) {
      $ip.val('').prop('disabled', true).attr('placeholder', 'CGNAT (sem IP público)');
    } else {
      $ip.prop('disabled', false).attr('placeholder', 'IP Público Local');
      if (w && w.public_ip) $ip.val(w.public_ip);
    }
  }

  function syncRemoteApiRowUI($tr) {
    let wans = (g_remoteDiscovered && g_remoteDiscovered.wans) ? g_remoteDiscovered.wans : [];
    let idx = parseInt($tr.find('.tp-rem-sel').val(), 10);
    let w = (!isNaN(idx) && wans[idx]) ? wans[idx] : null;
    let $ip = $tr.find('.tp-rem-ip');
    if (w && w.is_cgnat) {
      $ip.val('').prop('disabled', true).attr('placeholder', 'CGNAT (sem IP público)');
    } else {
      $ip.prop('disabled', false).attr('placeholder', 'IP Público da Filial');
      if (w && w.public_ip) $ip.val(w.public_ip);
    }
  }

  function getUsedPortsMap() {
    let used = {};
    if (g_discovered && g_discovered.wg_servers) {
      g_discovered.wg_servers.forEach(function (s) {
        if (s.port) used[String(s.port)] = 'Local: ' + s.name;
      });
    }
    if (g_remoteDiscovered && g_remoteDiscovered.wg_servers) {
      g_remoteDiscovered.wg_servers.forEach(function (s) {
        if (s.port && !used[String(s.port)]) used[String(s.port)] = 'Filial: ' + s.name;
      });
    }
    return used;
  }

  function nextFreePortForWizard() {
    let used = getUsedPortsMap();
    $('#tunnel-pairs-table tbody tr .tp-port').each(function () {
      let v = String($(this).val() || '').trim();
      if (v) used[v] = 'Linha atual';
    });
    let p = parseInt($('#base-port').val(), 10) || 51530;
    while (used[String(p)]) p++;
    return p;
  }

  function buildPinningMap(discoveredObj) {
    let map = {};
    if (!discoveredObj || !discoveredObj.filter_rules) return map;
    discoveredObj.filter_rules.forEach(function (r) {
      if (r.action === 'pass' && r.direction === 'out' && r.gateway && r.destination && r.dest_port) {
        map[r.destination + ':' + r.dest_port] = String(r.gateway).toUpperCase();
      }
    });
    return map;
  }

  function wanMatchesRuleOrName(wan, pinGw, srvName) {
    if (!wan) return false;
    let wGw = String(wan.gateway_name || '').toUpperCase();
    if (pinGw && wGw && pinGw === wGw) return true;
    let uName = String(srvName || '').toUpperCase();
    let wCode = String(wan.code || '').toUpperCase();
    let wShort = String(wan.name || '').toUpperCase().replace(/[^A-Z0-9]/g, '').substring(0, 4);
    if (wCode.length >= 2 && uName.indexOf(wCode) !== -1) return true;
    if (wShort.length >= 2 && uName.indexOf(wShort) !== -1) return true;
    return false;
  }

  function findExistingTunnelForPair(lw, lIP, rw, rIP) {
    let localPins = buildPinningMap(g_discovered);
    let remotePins = buildPinningMap(g_remoteDiscovered);

    // Caso 1: Lado remoto tem IP público -> procura túnel local apontando para rIP saindo pela WAN local lw
    if (rIP && g_discovered && g_discovered.wg_servers) {
      for (let i = 0; i < g_discovered.wg_servers.length; i++) {
        let s = g_discovered.wg_servers[i];
        let peers = s.peers || [];
        for (let j = 0; j < peers.length; j++) {
          let ep = String(peers[j].endpoint || '');
          if (ep.indexOf(rIP + ':') === 0) {
            let pinGw = localPins[ep] || localPins[rIP + ':' + s.port] || '';
            if (wanMatchesRuleOrName(lw, pinGw, s.name)) {
              return { side: 'Local', name: s.name, port: s.port };
            }
          }
        }
      }
    }

    // Caso 2: Lado local tem IP público e Filial conectada via API -> procura túnel na Filial apontando para lIP saindo pela WAN remota rw
    if (lIP && g_remoteDiscovered && g_remoteDiscovered.wg_servers) {
      for (let i = 0; i < g_remoteDiscovered.wg_servers.length; i++) {
        let rs = g_remoteDiscovered.wg_servers[i];
        let peers = rs.peers || [];
        for (let j = 0; j < peers.length; j++) {
          let ep = String(peers[j].endpoint || '');
          if (ep.indexOf(lIP + ':') === 0) {
            let pinGw = remotePins[ep] || remotePins[lIP + ':' + rs.port] || '';
            if (wanMatchesRuleOrName(rw, pinGw, rs.name)) {
              return { side: 'Filial', name: rs.name, port: rs.port };
            }
          }
        }
      }
    }
    return null;
  }

  function validateWizardRows() {
    let used = getUsedPortsMap();
    let seenRowPorts = {};
    let warnings = [];
    let hasBlockingErr = false;
    let localWans = (g_discovered && g_discovered.wans) ? g_discovered.wans : [];
    let hasRemoteApiWans = (getConnMode() === 'api' && g_remoteDiscovered && (g_remoteDiscovered.wans || []).length > 0);
    let localCode = makeCode($('#local-name').val() || (g_discovered && g_discovered.hostname) || 'MTZ', 'MTZ');
    let remoteCode = makeCode($('#remote-name').val() || '', 'FIL');

    let existingNames = {};
    if (g_discovered && g_discovered.wg_servers) {
      g_discovered.wg_servers.forEach(function (s) {
        existingNames[String(s.name || '').toUpperCase()] = s.name;
      });
    }

    $('#tunnel-pairs-table tbody tr').each(function (i) {
      let $tr = $(this);
      let lIdx = parseInt($tr.find('.tp-local-sel').val(), 10);
      let lw = (!isNaN(lIdx) && localWans[lIdx]) ? localWans[lIdx] : null;
      let lCGNAT = lw ? !!lw.is_cgnat : false;
      let lIP = $tr.find('.tp-local-ip').val().trim();

      let rCGNAT = false;
      let rCode = '';
      let rw = null;
      let rIP = $tr.find('.tp-rem-ip').val().trim();
      if (hasRemoteApiWans) {
        let rIdx = parseInt($tr.find('.tp-rem-sel').val(), 10);
        rw = (!isNaN(rIdx) && g_remoteDiscovered.wans[rIdx]) ? g_remoteDiscovered.wans[rIdx] : null;
        rCGNAT = rw ? !!rw.is_cgnat : false;
        rCode = rw ? rw.code : '';
      } else {
        rCGNAT = ($tr.find('.tp-rem-type').val() === 'cgnat');
        let rName = $tr.find('.tp-rem-name').val().trim();
        rCode = makeCode(rName, 'WAN' + (i + 1));
        rw = { code: rCode, name: rName, gateway_name: '' };
      }

      let $port = $tr.find('.tp-port');
      let $badge = $tr.find('.tp-role-badge');
      let portStr = String($port.val() || '').trim();

      if (lCGNAT && rCGNAT) {
        $tr.addClass('danger');
        $port.val('').prop('disabled', true).attr('placeholder', 'Bloqueado');
        $badge.html('<span class="label label-danger">BLOQUEADO: CGNAT × CGNAT</span>');
        hasBlockingErr = true;
        return;
      }

      // Verifica se já existe túnel configurado exatamente para este par de interfaces (inclusive IP Público × CGNAT)
      let dup = findExistingTunnelForPair(lw, lIP, rw, rIP);
      if (dup) {
        $tr.addClass('danger');
        $port.prop('disabled', true);
        $badge.html('<span class="label label-danger">JÁ EXISTE: ' + esc(dup.name) + ' (UDP ' + esc(dup.port) + ')</span>');
        warnings.push('Linha ' + (i + 1) + ': já existe um túnel ativo para este par de WANs (' + dup.name + ' na porta UDP ' + dup.port + ' — detectado em ' + dup.side + '). Remova esta linha para não duplicar.');
        hasBlockingErr = true;
        return;
      }

      $tr.removeClass('danger');
      $port.prop('disabled', false).attr('placeholder', '51530');
      if (!portStr) {
        portStr = String(nextFreePortForWizard());
        $port.val(portStr);
      }

      let roleHtml = '';
      if (lCGNAT && !rCGNAT) {
        roleHtml = '<span class="label label-info">Local inicia (Peer) → Filial</span>';
      } else if (!lCGNAT && rCGNAT) {
        roleHtml = '<span class="label label-success">Filial inicia (Peer) → Local</span>';
      } else {
        roleHtml = '<span class="label label-primary">Bidirecional (IP × IP)</span>';
      }

      if (used[portStr]) {
        $tr.addClass('danger');
        roleHtml += ' <span class="label label-danger">Porta em uso (' + esc(used[portStr]) + ')</span>';
        warnings.push('Linha ' + (i + 1) + ': a porta UDP ' + portStr + ' já está configurada em "' + used[portStr] + '". Escolha outra porta livre.');
        hasBlockingErr = true;
      } else if (seenRowPorts[portStr]) {
        $tr.addClass('danger');
        roleHtml += ' <span class="label label-danger">Porta duplicada na lista</span>';
        warnings.push('Linha ' + (i + 1) + ': a porta UDP ' + portStr + ' está repetida em outra linha.');
        hasBlockingErr = true;
      }
      seenRowPorts[portStr] = true;

      if (lw && remoteCode && rCode) {
        let candName = ('WG_' + localCode + '_' + lw.code + '_' + remoteCode + '_' + rCode).toUpperCase();
        if (existingNames[candName]) {
          $tr.addClass('danger');
          roleHtml += ' <span class="label label-danger">Nome já existe!</span>';
          warnings.push('Linha ' + (i + 1) + ': já existe uma instância chamada "' + existingNames[candName] + '" neste firewall.');
          hasBlockingErr = true;
        }
      }
      $badge.html(roleHtml);
    });

    let $warnBox = $('#wizard-dup-warning');
    if (warnings.length > 0) {
      $warnBox.html('<i class="fa fa-exclamation-triangle"></i> <strong>Atenção — configurações existentes detectadas:</strong><br>' + warnings.map(esc).join('<br>')).show();
    } else {
      $warnBox.hide();
    }
    return !hasBlockingErr;
  }

  function addTunnelRow() {
    let rowIdx = $('#tunnel-pairs-table tbody tr').length;
    let hasRemoteApiWans = (getConnMode() === 'api' && g_remoteDiscovered && (g_remoteDiscovered.wans || []).length > 0);
    let localOpts = buildLocalWanOptions(0);
    let freePort = nextFreePortForWizard();

    let remoteCol1 = '';
    let remoteCol2 = '';
    if (hasRemoteApiWans) {
      let rIdx = rowIdx % g_remoteDiscovered.wans.length;
      remoteCol1 = '<select class="form-control input-sm tp-rem-sel" style="min-width:210px;">' + buildRemoteWanOptions(rIdx) + '</select>';
      remoteCol2 = '<input type="text" class="form-control input-sm tp-rem-ip" style="min-width:150px;" placeholder="IP Público da Filial" />';
    } else {
      let defName = rowIdx === 0 ? 'STARLINK' : ('WAN' + (rowIdx + 1));
      remoteCol1 = '<input type="text" class="form-control input-sm tp-rem-name" style="min-width:140px;" value="' + esc(defName) + '" placeholder="Ex: STARLINK / ALLREDE" />';
      remoteCol2 =
        '<div style="display:flex; gap:6px; align-items:center;">' +
          '<select class="form-control input-sm tp-rem-type" style="width:130px;">' +
            '<option value="cgnat"' + (rowIdx === 0 ? ' selected' : '') + '>CGNAT / Starlink</option>' +
            '<option value="public"' + (rowIdx > 0 ? ' selected' : '') + '>IP Público</option>' +
          '</select>' +
          '<input type="text" class="form-control input-sm tp-rem-ip" style="width:145px;" placeholder="' + (rowIdx === 0 ? 'CGNAT' : 'Ex: 200.x.x.x') + '"' + (rowIdx === 0 ? ' disabled' : '') + ' />' +
        '</div>';
    }

    let $tr = $(
      '<tr>' +
      '<td class="tp-num" style="font-weight:600;"></td>' +
      '<td><select class="form-control input-sm tp-local-sel" style="min-width:210px;">' + localOpts + '</select></td>' +
      '<td><input type="text" class="form-control input-sm tp-local-ip" style="min-width:150px;" placeholder="IP Público Local" /></td>' +
      '<td style="text-align:center;"><i class="fa fa-long-arrow-right text-primary"></i></td>' +
      '<td>' + remoteCol1 + '</td>' +
      '<td>' + remoteCol2 + '</td>' +
      '<td><input type="number" class="form-control input-sm tp-port" style="width:92px;" value="' + freePort + '" /></td>' +
      '<td class="tp-role-badge"></td>' +
      '<td><button class="btn btn-xs btn-danger btn-rem-tunnel-row" title="Remover túnel"><i class="fa fa-trash"></i></button></td>' +
      '</tr>'
    );
    $('#tunnel-pairs-table tbody').append($tr);
    renumberTunnelRows();
    syncLocalRowUI($tr);
    if (hasRemoteApiWans) syncRemoteApiRowUI($tr);
    validateWizardRows();
  }

  function refreshLocalWanSelects() {
    $('#tunnel-pairs-table tbody tr').each(function () {
      let cur = parseInt($(this).find('.tp-local-sel').val(), 10) || 0;
      $(this).find('.tp-local-sel').html(buildLocalWanOptions(cur));
      syncLocalRowUI($(this));
    });
  }

  function rebuildTunnelRowsForMode() {
    $('#tunnel-pairs-table tbody').empty();
    addTunnelRow();
  }

  $('#btn-add-tunnel-row').click(addTunnelRow);
  $(document).on('click', '.btn-rem-tunnel-row', function () {
    $(this).closest('tr').remove();
    if ($('#tunnel-pairs-table tbody tr').length === 0) addTunnelRow();
    renumberTunnelRows();
    validateWizardRows();
  });
  $(document).on('change', '.tp-local-sel', function () {
    syncLocalRowUI($(this).closest('tr'));
    validateWizardRows();
  });
  $(document).on('change', '.tp-rem-sel', function () {
    syncRemoteApiRowUI($(this).closest('tr'));
    validateWizardRows();
  });
  $(document).on('change', '.tp-rem-type', function () {
    let $tr = $(this).closest('tr');
    let isCGNAT = $(this).val() === 'cgnat';
    $tr.find('.tp-rem-ip').prop('disabled', isCGNAT).attr('placeholder', isCGNAT ? 'CGNAT' : 'Ex: 200.x.x.x');
    if (isCGNAT) $tr.find('.tp-rem-ip').val('');
    validateWizardRows();
  });
  $(document).on('input', '.tp-port, .tp-local-ip, .tp-rem-name, .tp-rem-ip, #remote-name', validateWizardRows);

  function populateApiSourceInterfaces(d) {
    let $sel = $('#remote-api-source-ip');
    let prev = $sel.val();
    $sel.empty().append('<option value="">Automático (Rota padrão)</option>');
    let ifaces = (d && d.interfaces) ? d.interfaces : [];
    // Ordena: LAN primeiro, depois WANs (Links), depois Túneis WG
    let order = { 'LAN': 1, 'WAN': 2, 'WireGuard': 3, 'Other': 4 };
    let sorted = ifaces.filter(function (i) { return !!i.live_ip; }).sort(function (a, b) {
      return (order[a.kind] || 9) - (order[b.kind] || 9);
    });
    sorted.forEach(function (inf) {
      let tag = inf.kind === 'WAN' ? 'LINK' : inf.kind;
      let lbl = '[' + tag + '] ' + inf.descr + ' — ' + inf.live_ip;
      $sel.append('<option value="' + esc(inf.live_ip) + '">' + esc(lbl) + '</option>');
    });
    if (prev) $sel.val(prev);
  }

  function getRemoteApiCreds() {
    return {
      url: $('#remote-api-url').val().trim(),
      key: $('#remote-api-key').val().trim(),
      secret: $('#remote-api-secret').val().trim(),
      source_ip: $('#remote-api-source-ip').val() || '',
      insecure: $('#remote-api-insecure').is(':checked')
    };
  }

  $('#btn-discover-remote').click(function () {
    let creds = getRemoteApiCreds();
    if (!creds.url || !creds.key || !creds.secret) {
      alert('Informe URL, API Key e API Secret do OPNsense da filial.');
      return;
    }
    let btn = $(this).prop('disabled', true);
    $('#remote-api-status').html('<span class="text-muted"><i class="fa fa-spinner fa-spin"></i> Conectando...</span>');
    postJSON('/api/wgmesh/service/discoverRemote', creds, function (res) {
      btn.prop('disabled', false);
      if (!res.success) {
        g_remoteDiscovered = null;
        $('#remote-api-status').html('<span class="text-danger"><i class="fa fa-times-circle"></i> ' + esc(res.error) + '</span>');
        return;
      }
      g_remoteDiscovered = res.data;
      let wCount = (g_remoteDiscovered.wans || []).length;
      $('#remote-api-status').html('<span class="text-success"><i class="fa fa-check-circle"></i> Conectado em <strong>' + esc(g_remoteDiscovered.hostname || creds.url) + '</strong> (' + wCount + ' WANs)</span>');
      if (g_remoteDiscovered.hostname && !$('#remote-name').val().trim()) $('#remote-name').val(g_remoteDiscovered.hostname);
      if (g_remoteDiscovered.lan_cidr) $('#remote-lan').val(g_remoteDiscovered.lan_cidr);
      rebuildTunnelRowsForMode();
    });
  });

  function buildPlanRequestFromWizard() {
    let localName = $('#local-name').val().trim() || (g_discovered && g_discovered.hostname) || 'Matriz';
    let remoteName = $('#remote-name').val().trim();
    if (!remoteName) {
      alert('Informe o Nome da Filial no Passo 1 (ex: Filial 3).');
      return null;
    }
    let localWansAll = (g_discovered && g_discovered.wans) ? g_discovered.wans : [];
    if (localWansAll.length === 0) {
      alert('Nenhuma interface WAN local detectada.');
      return null;
    }

    let localWanMap = {};
    let remoteWanMap = {};
    let pairs = [];
    let hasRemoteApiWans = (getConnMode() === 'api' && g_remoteDiscovered && (g_remoteDiscovered.wans || []).length > 0);
    let errMsg = '';

    $('#tunnel-pairs-table tbody tr').each(function (i) {
      let $tr = $(this);
      let lIdx = parseInt($tr.find('.tp-local-sel').val(), 10);
      let lwOrig = (!isNaN(lIdx) && localWansAll[lIdx]) ? localWansAll[lIdx] : null;
      if (!lwOrig) { errMsg = 'Linha ' + (i + 1) + ': selecione uma Interface Local.'; return false; }

      let lIP = $tr.find('.tp-local-ip').val().trim();
      let lCGNAT = !!lwOrig.is_cgnat;
      if (!lCGNAT && !lIP) { errMsg = 'Linha ' + (i + 1) + ': informe o IP Público da interface local "' + lwOrig.name + '".'; return false; }

      let lw = Object.assign({}, lwOrig, { public_ip: lCGNAT ? '' : lIP, is_cgnat: lCGNAT });
      localWanMap[lw.code] = lw;

      let rw = null;
      if (hasRemoteApiWans) {
        let rIdx = parseInt($tr.find('.tp-rem-sel').val(), 10);
        let rwOrig = (!isNaN(rIdx) && g_remoteDiscovered.wans[rIdx]) ? g_remoteDiscovered.wans[rIdx] : null;
        if (!rwOrig) { errMsg = 'Linha ' + (i + 1) + ': selecione uma Interface da Filial.'; return false; }
        let rIP = $tr.find('.tp-rem-ip').val().trim();
        let rCGNAT = !!rwOrig.is_cgnat;
        if (!rCGNAT && !rIP) { errMsg = 'Linha ' + (i + 1) + ': informe o IP Público da interface remota "' + rwOrig.name + '".'; return false; }
        rw = Object.assign({}, rwOrig, { public_ip: rCGNAT ? '' : rIP, is_cgnat: rCGNAT });
      } else {
        let rName = $tr.find('.tp-rem-name').val().trim();
        if (!rName) { errMsg = 'Linha ' + (i + 1) + ': informe o nome da interface da Filial (ex: STARLINK ou ALLREDE).'; return false; }
        let rCGNAT = ($tr.find('.tp-rem-type').val() === 'cgnat');
        let rIP = $tr.find('.tp-rem-ip').val().trim();
        if (!rCGNAT && !rIP) { errMsg = 'Linha ' + (i + 1) + ': informe o IP Público da interface remota "' + rName + '" (ou selecione CGNAT).'; return false; }
        rw = {
          code: makeCode(rName, 'WAN' + (i + 1)),
          name: rName,
          public_ip: rCGNAT ? '' : rIP,
          is_cgnat: rCGNAT
        };
      }
      if (lw.is_cgnat && rw.is_cgnat) {
        errMsg = 'Linha ' + (i + 1) + ': não é possível fechar túnel entre duas interfaces CGNAT (' + lw.name + ' × ' + rw.name + '). Remova esta linha ou escolha uma interface com IP Público.';
        return false;
      }
      let pNum = parseInt($tr.find('.tp-port').val(), 10) || 0;
      if (pNum <= 0) {
        errMsg = 'Linha ' + (i + 1) + ': informe uma Porta UDP válida.';
        return false;
      }
      remoteWanMap[rw.code] = rw;
      pairs.push({ local_wan_code: lw.code, remote_wan_code: rw.code, port: pNum });
    });

    if (errMsg) { alert(errMsg); return null; }
    if (!validateWizardRows()) {
      alert('Corrija os bloqueios destacados em vermelho (CGNAT × CGNAT ou porta UDP já em uso) antes de continuar.');
      return null;
    }
    if (pairs.length === 0) { alert('Adicione pelo menos 1 túnel.'); return null; }

    return {
      local_site: {
        name: localName,
        code: makeCode(localName, 'MTZ'),
        lan_cidr: $('#local-lan').val().trim(),
        wans: Object.values(localWanMap)
      },
      remote_site: {
        name: remoteName,
        code: makeCode(remoteName, 'FIL'),
        lan_cidr: $('#remote-lan').val().trim(),
        wans: Object.values(remoteWanMap)
      },
      pairs: pairs,
      base_port: parseInt($('#base-port').val(), 10) || 51530,
      tunnel_prefix: '10.250',
      site_block: parseInt($('#site-block').val(), 10) || 40,
      enable_self_route: true,
      enable_probelink: false
    };
  }

  function formatPlanSummary(mp) {
    let lines = ['=== PLANO GERADO AUTOMATICAMENTE (' + mp.local_plan.tunnels.length + ' TÚNEL/TÚNEIS) ==='];
    lines.push('Gateway Group Local:  ' + mp.local_plan.gateway_group);
    lines.push('Gateway Group Filial: ' + mp.remote_plan.gateway_group);
    lines.push('');
    mp.local_plan.tunnels.forEach(function (t, i) {
      let rt = mp.remote_plan.tunnels[i];
      lines.push('Túnel #' + (i + 1) + ': ' + t.name + '  <==>  ' + (rt ? rt.name : ''));
      lines.push('  • Porta UDP: ' + t.listen_port + ' | Sub-rede: ' + t.tunnel_cidr + ' <-> ' + (rt ? rt.tunnel_cidr : ''));
      lines.push('  • Local:  WAN ' + t.local_wan_name + (t.endpoint_ip ? (' -> Endpoint ' + t.endpoint_ip + ':' + t.endpoint_port + ' (Keepalive ' + t.keepalive + 's)') : ' (Aguarda conexão / Responder)'));
      if (rt) {
        lines.push('  • Filial: WAN ' + rt.local_wan_name + (rt.endpoint_ip ? (' -> Endpoint ' + rt.endpoint_ip + ':' + rt.endpoint_port + ' (Keepalive ' + rt.keepalive + 's)') : ' (Aguarda conexão / Responder)'));
      }
      lines.push('  • Automático: Chaves Curve25519 + PSK, WAN In, Pinning, Anti-Leak, SNAT route-to (static-port), SNAT Simétrico, Gateway ' + t.gateway_name + ' e reply-to');
    });
    return lines.join('\n');
  }

  $('#btn-sim-wizard').click(function () {
    let req = buildPlanRequestFromWizard();
    if (!req) return;
    $('#plan-preview-card').show();
    $('#plan-preview-out').text('Calculando plano Multi-WAN...');
    postJSON('/api/wgmesh/service/plan', req, function (res) {
      if (!res.success) {
        $('#plan-preview-out').text('ERRO: ' + res.error);
        return;
      }
      g_meshPlan = res.data;
      $('#plan-preview-out').text(formatPlanSummary(g_meshPlan));
    });
  });

  $('#btn-run-api-both').click(function () {
    let creds = getRemoteApiCreds();
    if (!creds.url || !creds.key || !creds.secret) {
      alert('Conecte-se à Filial via API no Passo 1 primeiro (ou mude para o modo Arquivo .wgmesh).');
      return;
    }
    let req = buildPlanRequestFromWizard();
    if (!req) return;
    if (!confirm('Criar ' + req.pairs.length + ' túnel(is) automaticamente AQUI e na Filial (' + creds.url + ')?\n\nModo 100% aditivo com backup automático do config.xml nos dois firewalls.')) return;

    $('#plan-preview-card').show();
    $('#plan-preview-out').text('1/3 Gerando chaves, portas UDP e sub-redes /30...');
    postJSON('/api/wgmesh/service/plan', req, function (planRes) {
      if (!planRes.success) { $('#plan-preview-out').text('ERRO AO PLANEJAR: ' + planRes.error); return; }
      g_meshPlan = planRes.data;
      let log = formatPlanSummary(g_meshPlan) + '\n\n2/3 Aplicando neste firewall...';
      $('#plan-preview-out').text(log);

      postJSON('/api/wgmesh/service/apply', { plan: g_meshPlan.local_plan, dry_run: false }, function (locRes) {
        if (!locRes.success) {
          $('#plan-preview-out').text(log + '\nERRO LOCAL: ' + locRes.error);
          return;
        }
        log += '\nOK LOCAL! ' + (locRes.report.php_output || '') + ' (Backup: ' + (locRes.report.backup_path || '') + ')\n\n3/3 Aplicando na Filial via API...';
        $('#plan-preview-out').text(log);

        postJSON('/api/wgmesh/service/pushRemote', Object.assign({}, creds, { plan: g_meshPlan.remote_plan, dry_run: false }), function (remRes) {
          if (!remRes.success) {
            $('#plan-preview-out').text(log + '\nERRO NA FILIAL: ' + remRes.error);
          } else {
            $('#plan-preview-out').text(log + '\nOK FILIAL! ' + (remRes.report.php_output || '') + ' (Backup: ' + (remRes.report.backup_path || '') + ')\n\n=== CONCLUÍDO NOS DOIS FIREWALLS! ===');
          }
          loadDiscover();
          loadStatus();
        });
      });
    });
  });

  $('#btn-run-bundle-flow').click(function () {
    let pass = $('#bundle-pass').val();
    if (!pass || pass.length < 6) {
      alert('Informe uma senha de pelo menos 6 caracteres para proteger o arquivo .wgmesh da Filial.');
      return;
    }
    let req = buildPlanRequestFromWizard();
    if (!req) return;
    if (!confirm('Aplicar ' + req.pairs.length + ' túnel(is) AQUI (modo aditivo com backup) e baixar o arquivo .wgmesh para importar na Filial?')) return;

    $('#plan-preview-card').show();
    $('#plan-preview-out').text('1/3 Gerando plano Multi-WAN...');
    postJSON('/api/wgmesh/service/plan', req, function (planRes) {
      if (!planRes.success) { $('#plan-preview-out').text('ERRO AO PLANEJAR: ' + planRes.error); return; }
      g_meshPlan = planRes.data;
      let log = formatPlanSummary(g_meshPlan) + '\n\n2/3 Aplicando neste firewall...';
      $('#plan-preview-out').text(log);

      postJSON('/api/wgmesh/service/apply', { plan: g_meshPlan.local_plan, dry_run: false }, function (locRes) {
        if (!locRes.success) {
          $('#plan-preview-out').text(log + '\nERRO LOCAL: ' + locRes.error);
          return;
        }
        log += '\nOK LOCAL! ' + (locRes.report.php_output || '') + ' (Backup: ' + (locRes.report.backup_path || '') + ')\n\n3/3 Gerando arquivo criptografado .wgmesh da Filial...';
        $('#plan-preview-out').text(log);

        postJSON('/api/wgmesh/service/exportBundle', { plan: g_meshPlan.remote_plan, password: pass }, function (expRes) {
          if (!expRes.success) {
            $('#plan-preview-out').text(log + '\nERRO AO EXPORTAR .wgmesh: ' + expRes.error);
            return;
          }
          let fname = makeCode($('#remote-name').val(), 'filial').toLowerCase() + '.wgmesh';
          let blob = new Blob([expRes.bundle], { type: 'application/json' });
          let a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = fname;
          a.click();
          $('#plan-preview-out').text(log + '\nOK! Arquivo "' + fname + '" baixado.\nAgora importe esse arquivo na aba "Importar .wgmesh (Filial)" do OPNsense remoto e vincule às interfaces reais dele.');
          loadDiscover();
          loadStatus();
        });
      });
    });
  });

  $('#import-file').change(function (e) {
    let f = e.target.files[0];
    if (!f) return;
    let r = new FileReader();
    r.onload = function () { g_importRaw = r.result; };
    r.readAsText(f);
  });

  function buildImportWanMap() {
    let wm = {};
    let localWans = (g_discovered && g_discovered.wans) ? g_discovered.wans : [];
    $('#import-wan-map-table tbody tr').each(function () {
      let bCode = $(this).data('bundle-code');
      let selIdx = parseInt($(this).find('.imp-wan-select').val(), 10);
      if (bCode && !isNaN(selIdx) && localWans[selIdx]) {
        wm[bCode] = localWans[selIdx];
      }
    });
    return wm;
  }

  $('#btn-inspect-bundle').click(function () {
    postJSON('/api/wgmesh/service/inspectBundle', { bundle: g_importRaw, password: $('#import-pass').val() }, function (res) {
      $('#import-preview').show().text(JSON.stringify(res, null, 2));
      $('#btn-import-dry, #btn-import-apply').prop('disabled', !res.success);
      if (!res.success) {
        $('#import-wan-map-box').hide();
        return;
      }
      let bundleWans = (res.data && res.data.plan && res.data.plan.local_site && res.data.plan.local_site.wans) ? res.data.plan.local_site.wans : [];
      let localWans = (g_discovered && g_discovered.wans) ? g_discovered.wans : [];
      let tb = $('#import-wan-map-table tbody').empty();
      if (bundleWans.length > 0 && localWans.length > 0) {
        bundleWans.forEach(function (bw) {
          let opts = '';
          let bestIdx = 0;
          localWans.forEach(function (lw, idx) {
            let bKey = (bw.code || bw.name || '').toUpperCase();
            let lKey = ((lw.code || '') + ' ' + (lw.name || '')).toUpperCase();
            if (bKey && lKey.indexOf(bKey) !== -1) bestIdx = idx;
          });
          localWans.forEach(function (lw, idx) {
            let label = lw.name + ' (' + lw.id + (lw.gateway_name ? ' / GW: ' + lw.gateway_name : '') + ')';
            opts += '<option value="' + idx + '"' + (idx === bestIdx ? ' selected' : '') + '>' + esc(label) + '</option>';
          });
          tb.append(
            '<tr data-bundle-code="' + esc(bw.code) + '">' +
            '<td><strong>' + esc(bw.name) + '</strong> (<code>' + esc(bw.code) + '</code>)' + (bw.is_cgnat ? ' <span class="label label-warning">CGNAT</span>' : '') + '</td>' +
            '<td><select class="form-control input-sm imp-wan-select">' + opts + '</select></td>' +
            '</tr>'
          );
        });
        $('#import-wan-map-box').show();
      } else {
        $('#import-wan-map-box').hide();
      }
    });
  });

  $('#btn-import-dry').click(function () {
    postJSON('/api/wgmesh/service/importBundle', { bundle: g_importRaw, password: $('#import-pass').val(), wan_map: buildImportWanMap(), dry_run: true }, function (res) {
      $('#import-preview').show().text(JSON.stringify(res, null, 2));
    });
  });

  $('#btn-import-apply').click(function () {
    if (!confirm('Aplicar SOMENTE ADITIVAMENTE este bundle .wgmesh neste firewall? Nenhuma configuração existente será removida.')) return;
    postJSON('/api/wgmesh/service/importBundle', { bundle: g_importRaw, password: $('#import-pass').val(), wan_map: buildImportWanMap(), dry_run: false }, function (res) {
      $('#import-preview').show().text(JSON.stringify(res, null, 2));
      loadDiscover();
      loadStatus();
    });
  });

  $('a[href="#tab-status"]').on('shown.bs.tab', function () {
    loadStatus();
  });
  $('#status-auto-refresh').on('change', function () {
    $('#status-live-dot').toggle($(this).is(':checked'));
  });
  $('#btn-refresh-status').click(loadStatus);

  loadDiscover();
  loadStatus();
  startStatusAutoRefresh();
});
</script>
