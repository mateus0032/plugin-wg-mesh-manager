<?php

namespace OPNsense\WGMesh\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    public function discoverAction()
    {
        $backend = new Backend();
        $out = trim($backend->configdRun('wgmesh discover'));
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao executar discover'];
        }
        return ['success' => true, 'data' => $data];
    }

    public function statusAction()
    {
        $backend = new Backend();
        $out = trim($backend->configdRun('wgmesh status'));
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['success' => true, 'data' => []];
        }
        return ['success' => true, 'data' => $data];
    }

    public function planAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        if (!is_array($body)) {
            return ['success' => false, 'error' => 'Payload JSON invalido'];
        }
        $tmp = tempnam('/tmp', 'wgmesh_req_');
        file_put_contents($tmp, json_encode($body));
        $backend = new Backend();
        $out = trim($backend->configdpRun('wgmesh plan', [$tmp]));
        @unlink($tmp);

        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao gerar plano'];
        }
        if (!empty($data['wgmesh_error'])) {
            return ['success' => false, 'error' => $data['wgmesh_error']];
        }
        return ['success' => true, 'data' => $data];
    }

    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        if (!is_array($body) || empty($body['plan'])) {
            return ['success' => false, 'error' => 'Informe o campo plan'];
        }
        $dryRun = !empty($body['dry_run']);
        $tmp = tempnam('/tmp', 'wgmesh_apply_');
        file_put_contents($tmp, json_encode($body['plan']));

        $backend = new Backend();
        $cmd = $dryRun ? 'wgmesh apply_dry' : 'wgmesh apply';
        $out = trim($backend->configdpRun($cmd, [$tmp]));
        @unlink($tmp);

        $rep = json_decode($out, true);
        if (!is_array($rep)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao aplicar plano'];
        }
        if (!empty($rep['wgmesh_error'])) {
            return ['success' => false, 'error' => $rep['wgmesh_error']];
        }
        return ['success' => true, 'report' => $rep];
    }

    public function exportBundleAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        $plan = $body['plan'] ?? null;
        $pass = (string)($body['password'] ?? '');
        if (!is_array($plan) || strlen($pass) < 6) {
            return ['success' => false, 'error' => 'Informe plan e senha (min. 6 caracteres)'];
        }

        $tmpIn = tempnam('/tmp', 'wgmesh_exp_in_');
        $tmpOut = tempnam('/tmp', 'wgmesh_exp_out_');
        file_put_contents($tmpIn, json_encode($plan));

        $backend = new Backend();
        $out = trim($backend->configdpRun('wgmesh export_bundle', [$tmpIn, $tmpOut, $pass]));
        $bundleContent = file_exists($tmpOut) ? file_get_contents($tmpOut) : '';
        @unlink($tmpIn);
        @unlink($tmpOut);

        if ($bundleContent === '') {
            return ['success' => false, 'error' => $out ?: 'Falha ao gerar bundle .wgmesh'];
        }
        return ['success' => true, 'bundle' => $bundleContent];
    }

    public function inspectBundleAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        $bundleRaw = (string)($body['bundle'] ?? '');
        $pass = (string)($body['password'] ?? '');
        if ($bundleRaw === '' || $pass === '') {
            return ['success' => false, 'error' => 'Informe o conteudo do arquivo .wgmesh e a senha'];
        }

        $tmp = tempnam('/tmp', 'wgmesh_ins_');
        file_put_contents($tmp, $bundleRaw);
        $backend = new Backend();
        $out = trim($backend->configdpRun('wgmesh inspect_bundle', [$tmp, $pass]));
        @unlink($tmp);

        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['success' => false, 'error' => $out ?: 'Senha incorreta ou bundle invalido'];
        }
        if (!empty($data['wgmesh_error'])) {
            return ['success' => false, 'error' => $data['wgmesh_error']];
        }
        return ['success' => true, 'data' => $data];
    }

    public function importBundleAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        $bundleRaw = (string)($body['bundle'] ?? '');
        $pass = (string)($body['password'] ?? '');
        $wanMap = $body['wan_map'] ?? [];
        $dryRun = !empty($body['dry_run']);
        if ($bundleRaw === '' || $pass === '') {
            return ['success' => false, 'error' => 'Informe o arquivo .wgmesh e a senha'];
        }

        $tmpIn = tempnam('/tmp', 'wgmesh_imp_');
        $tmpMap = tempnam('/tmp', 'wgmesh_map_');
        file_put_contents($tmpIn, $bundleRaw);
        file_put_contents($tmpMap, json_encode($wanMap));

        $backend = new Backend();
        $cmd = $dryRun ? 'wgmesh import_bundle_dry' : 'wgmesh import_bundle';
        $out = trim($backend->configdpRun($cmd, [$tmpIn, $pass, $tmpMap]));
        @unlink($tmpIn);
        @unlink($tmpMap);

        $rep = json_decode($out, true);
        if (!is_array($rep)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao importar bundle'];
        }
        if (!empty($rep['wgmesh_error'])) {
            return ['success' => false, 'error' => $rep['wgmesh_error']];
        }
        return ['success' => true, 'report' => $rep];
    }

    public function discoverRemoteAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        if (!is_array($body) || empty($body['url']) || empty($body['key']) || empty($body['secret'])) {
            return ['success' => false, 'error' => 'Informe url, key e secret do OPNsense remoto'];
        }

        $tmp = tempnam('/tmp', 'wgmesh_drem_');
        chmod($tmp, 0600);
        file_put_contents($tmp, json_encode([
            'url'       => (string)$body['url'],
            'key'       => (string)$body['key'],
            'secret'    => (string)$body['secret'],
            'source_ip' => (string)($body['source_ip'] ?? ''),
            'insecure'  => isset($body['insecure']) ? (bool)$body['insecure'] : true,
        ]));

        $backend = new Backend();
        $out = trim($backend->configdpRun('wgmesh discover_remote', [$tmp]));
        @unlink($tmp);

        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao conectar na API do OPNsense remoto'];
        }
        if (!empty($data['wgmesh_error'])) {
            return ['success' => false, 'error' => $data['wgmesh_error']];
        }
        return ['success' => true, 'data' => $data];
    }

    public function pushRemoteAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        if (!is_array($body) || empty($body['url']) || empty($body['key']) || empty($body['secret']) || empty($body['plan'])) {
            return ['success' => false, 'error' => 'Informe url, key, secret e plan'];
        }

        $tmp = tempnam('/tmp', 'wgmesh_prem_');
        chmod($tmp, 0600);
        file_put_contents($tmp, json_encode([
            'url'       => (string)$body['url'],
            'key'       => (string)$body['key'],
            'secret'    => (string)$body['secret'],
            'source_ip' => (string)($body['source_ip'] ?? ''),
            'insecure'  => isset($body['insecure']) ? (bool)$body['insecure'] : true,
            'dry_run'   => !empty($body['dry_run']),
            'plan'      => $body['plan'],
        ]));

        $backend = new Backend();
        $out = trim($backend->configdpRun('wgmesh push_remote', [$tmp]));
        @unlink($tmp);

        $rep = json_decode($out, true);
        if (!is_array($rep)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao enviar configuracao para o OPNsense remoto'];
        }
        if (!empty($rep['wgmesh_error'])) {
            return ['success' => false, 'error' => $rep['wgmesh_error']];
        }
        return ['success' => true, 'report' => $rep];
    }

    public function updateTunnelAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        if (!is_array($body) || empty($body['server_uuid'])) {
            return ['success' => false, 'error' => 'Informe server_uuid'];
        }

        $tmp = tempnam('/tmp', 'wgmesh_upd_');
        chmod($tmp, 0600);
        file_put_contents($tmp, json_encode($body));

        $backend = new Backend();
        $out = trim($backend->configdpRun('wgmesh update_tunnel', [$tmp]));
        @unlink($tmp);

        $rep = json_decode($out, true);
        if (!is_array($rep)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao atualizar tunel WireGuard'];
        }
        if (!empty($rep['wgmesh_error'])) {
            return ['success' => false, 'error' => $rep['wgmesh_error']];
        }
        return ['success' => true, 'report' => $rep];
    }

    public function deleteTunnelAction()
    {
        if (!$this->request->isPost()) {
            return ['success' => false, 'error' => 'Method not allowed'];
        }
        $body = $this->request->getJsonRawBody(true);
        $uuid = trim((string)($body['server_uuid'] ?? ''));
        if ($uuid === '' || !preg_match('/^[a-zA-Z0-9-]+$/', $uuid)) {
            return ['success' => false, 'error' => 'server_uuid invalido'];
        }

        $backend = new Backend();
        $out = trim($backend->configdpRun('wgmesh delete_tunnel', [$uuid]));

        $rep = json_decode($out, true);
        if (!is_array($rep)) {
            return ['success' => false, 'error' => $out ?: 'Falha ao deletar tunel WireGuard'];
        }
        if (!empty($rep['wgmesh_error'])) {
            return ['success' => false, 'error' => $rep['wgmesh_error']];
        }
        return ['success' => true, 'report' => $rep];
    }
}
