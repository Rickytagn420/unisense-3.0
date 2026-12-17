<?php

/*
 * Copyright (C) 2026 ox1d3x3
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Unisense\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Network map device labels: list, add, update and remove custom names, icons and
 * what a device is connected through (drawn as its parent on the map), how (cable, Wi-Fi)
 * and which of the firewall's ports its cable is in.
 * @package OPNsense\Unisense
 */
class NetworkmapController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'networkmap';
    protected static $internalModelClass = '\OPNsense\Unisense\NetworkMap';

    public function searchDeviceAction()
    {
        return $this->searchBase('devices.device', ['mac', 'name', 'icon', 'parent', 'link', 'port', 'color', 'room'], 'mac');
    }

    /**
     * Top live connections originating from one LAN IP
     */
    public function deviceFlowsAction()
    {
        $ip = trim((string)$this->request->getQuery('ip', 'string', ''));
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'conns' => [], 'error' => 'Invalid IP address'];
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense networkmap deviceflows', [$ip], false, 10)), true);
        return is_array($out) ? $out : ['ok' => false, 'conns' => []];
    }

    /**
     * Read-only OPNsense backup & ZFS snapshot summary
     */
    public function systemBackupAction()
    {
        $cfgMtime = @filemtime('/conf/config.xml') ?: 0;
        $backups = @glob('/conf/backup/config-*.xml') ?: [];
        rsort($backups);
        $latest = count($backups) ? basename($backups[0]) : '';
        $latestTs = count($backups) ? (@filemtime($backups[0]) ?: 0) : 0;
        $zfsCount = 0;
        if (is_executable('/sbin/bectl')) {
            $lines = @shell_exec('/sbin/bectl list -H 2>/dev/null');
            if (is_string($lines) && trim($lines) !== '') {
                $zfsCount = count(array_filter(explode("\n", trim($lines))));
            }
        }
        return [
            'ok' => true,
            'config_mtime' => $cfgMtime,
            'backup_count' => count($backups),
            'latest_backup' => $latest,
            'latest_backup_ts' => $latestTs,
            'zfs_be_count' => $zfsCount,
        ];
    }

    /**
     * Inline ICMP ping probe for a device IP
     */
    public function pingAction()
    {
        $ip = trim((string)($this->request->getQuery('ip', 'string', '') ?: $this->request->getPost('ip', 'string', '')));
        if ($ip === '' && $this->request->isPost()) {
            $body = json_decode($this->request->getRawBody(), true);
            $ip = trim((string)($body['ip'] ?? ''));
        }
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'error' => 'Invalid IP address'];
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense networkmap ping', [$ip], false, 15)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'Ping probe failed'];
    }

    /**
     * Send Wake-on-LAN magic packet to a device MAC
     */
    public function wolAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $body = json_decode($this->request->getRawBody(), true);
        if (!is_array($body)) {
            $body = $this->request->getPost();
        }
        $mac = strtolower(trim((string)($body['mac'] ?? '')));
        $ip = trim((string)($body['ip'] ?? ''));
        if (!preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $mac)) {
            return ['ok' => false, 'error' => 'Invalid MAC address'];
        }
        if ($ip !== '' && !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ip = '';
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense networkmap wol', [$mac, $ip], false, 10)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'Wake-on-LAN failed'];
    }

    /**
     * WireGuard & VPN telemetry
     */
    public function vpnStatusAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap vpn', false, 10)), true);
        return is_array($out) ? $out : ['ok' => false, 'wireguard' => ['interfaces' => [], 'peers' => []]];
    }

    /**
     * Tail OPNsense log stream safely (system, filter, resolver, dhcpd)
     */
    public function systemLogsAction()
    {
        $kind = strtolower(trim((string)$this->request->getQuery('kind', 'string', 'system')));
        if (!in_array($kind, ['system', 'filter', 'resolver', 'dhcpd'], true)) {
            return ['ok' => false, 'lines' => [], 'error' => 'Unknown log stream'];
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense networkmap logs', [$kind], false, 10)), true);
        return is_array($out) ? $out : ['ok' => false, 'lines' => []];
    }

    /**
     * Create a pre-change ZFS Boot Environment snapshot
     */
    public function createSnapshotAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $body = json_decode($this->request->getRawBody(), true);
        $name = preg_replace('/[^A-Za-z0-9._-]/', '-', trim((string)($body['name'] ?? '')));
        if ($name === '') {
            $name = 'unisense-' . date('Ymd-His');
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense networkmap snapshot', [$name], false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'Snapshot failed'];
    }

    /**
     * 1-step Port Forward creation into native OPNsense <nat><rule> + associated filter pass
     */
    public function portForwardAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $body = json_decode($this->request->getRawBody(), true);
        if (!is_array($body)) {
            return ['ok' => false, 'error' => 'Invalid JSON body'];
        }
        $proto = strtolower(trim((string)($body['protocol'] ?? 'tcp')));
        if (!in_array($proto, ['tcp', 'udp', 'tcp/udp'], true)) {
            return ['ok' => false, 'error' => 'Invalid protocol'];
        }
        $ext = (int)($body['ext_port'] ?? 0);
        $int = (int)($body['int_port'] ?? $ext);
        $target = trim((string)($body['target_ip'] ?? ''));
        $descr = substr(preg_replace('/[<>]/', '', trim((string)($body['descr'] ?? 'UniSense Port Forward'))), 0, 80);
        if ($ext < 1 || $ext > 65535 || $int < 1 || $int > 65535 || !filter_var($target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return ['ok' => false, 'error' => 'Invalid port or target IPv4 address'];
        }
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            if (class_exists('\OPNsense\Firewall\DNat')) {
                $dnat = new \OPNsense\Firewall\DNat();
                $rule = $dnat->rule->add();
                $rule->setNodes([
                    'interface' => 'wan',
                    'ipprotocol' => 'inet',
                    'protocol' => $proto,
                    'destination' => ['network' => 'wanip', 'port' => (string)$ext],
                    'target' => $target,
                    'local-port' => (string)$int,
                    'descr' => $descr ?: 'UniSense Port Forward',
                    'pass' => 'pass',
                ]);
                $errs = [];
                foreach ($dnat->performValidation() as $msg) {
                    $errs[] = $msg->getMessage();
                }
                if (count($errs)) {
                    $cnf->unlock();
                    return ['ok' => false, 'error' => implode(' ', $errs)];
                }
                $dnat->serializeToConfig(false, true);
            } else {
                $obj = $cnf->object();
                if (!isset($obj->nat)) {
                    $obj->addChild('nat');
                }
                $rule = $obj->nat->addChild('rule');
                $rule->addAttribute('uuid', sprintf(
                    '%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
                    mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff),
                    mt_rand(0, 0x0fff) | 0x4000, mt_rand(0, 0x3fff) | 0x8000,
                    mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff)
                ));
                $rule->addChild('interface', 'wan');
                $rule->addChild('ipprotocol', 'inet');
                $rule->addChild('protocol', $proto);
                $src = $rule->addChild('source');
                $src->addChild('any');
                $dst = $rule->addChild('destination');
                $dst->addChild('network', 'wanip');
                $dst->addChild('port', (string)$ext);
                $rule->addChild('target', $target);
                $rule->addChild('local-port', (string)$int);
                $rule->addChild('descr', $descr ?: 'UniSense Port Forward');
                $rule->addChild('pass', 'pass');
                $rule->addChild('associated-rule-id', 'pass');
            }
            $cnf->save(['description' => 'UniSense 1-step Port Forward: ' . $descr]);
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['ok' => false, 'error' => $e->getMessage()];
        }
        if (class_exists('\OPNsense\Firewall\DNat')) {
            (new Backend())->configdRun('template reload OPNsense/Filter', false, 15);
        }
        (new Backend())->configdRun('filter reload', false, 15);
        return ['ok' => true, 'ext_port' => $ext, 'target_ip' => $target, 'int_port' => $int];
    }

    /**
     * the firewall's physical ports, what runs over each, and who is behind which
     * (from the bridges' address tables)
     */
    public function portsAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap ports')), true);
        return is_array($out) ? $out : ['ports' => [], 'macs' => []];
    }

    /**
     * Internet data per device: the last 24 hours and all time, by MAC
     */
    public function usageAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap usage')), true);
        return is_array($out) ? $out : ['ok' => false, 'devices' => []];
    }

    /**
     * UniFi OS / UniFi Network topology and clients (cached briefly by configd)
     */
    public function unifiAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap unifi', false, 30)), true);
        return is_array($out) ? $out : ['ok' => false, 'enabled' => false, 'devices' => []];
    }

    private function readUnifiSettings($mdl)
    {
        $u = $mdl->unifi;
        return [
            'enabled' => (string)$u->enabled === '1',
            'url' => (string)$u->url,
            'site' => (string)$u->site ?: 'default',
            'auth_mode' => (string)$u->auth_mode ?: 'auto',
            'username' => (string)$u->username,
            'password' => (string)$u->password !== '',
            'api_key' => (string)$u->api_key !== '',
            'verify_tls' => (string)$u->verify_tls === '1',
            'block_wifi' => (string)$u->block_wifi === '1',
            'ap_alerts' => (string)$u->ap_alerts !== '0',
        ];
    }

    private function saveUnifiInput($input)
    {
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $mdl = $this->getModel();
            $u = $mdl->unifi;
            $set = [];
            if (array_key_exists('enabled', $input)) {
                $set['enabled'] = !empty($input['enabled']) && $input['enabled'] !== '0' && $input['enabled'] !== 'false' ? '1' : '0';
            }
            if (array_key_exists('verify_tls', $input)) {
                $set['verify_tls'] = !empty($input['verify_tls']) && $input['verify_tls'] !== '0' && $input['verify_tls'] !== 'false' ? '1' : '0';
            }
            if (array_key_exists('block_wifi', $input)) {
                $set['block_wifi'] = !empty($input['block_wifi']) && $input['block_wifi'] !== '0' && $input['block_wifi'] !== 'false' ? '1' : '0';
            }
            if (array_key_exists('ap_alerts', $input)) {
                $set['ap_alerts'] = !empty($input['ap_alerts']) && $input['ap_alerts'] !== '0' && $input['ap_alerts'] !== 'false' ? '1' : '0';
            }
            foreach (['url', 'site', 'auth_mode', 'username'] as $f) {
                if (array_key_exists($f, $input)) {
                    $set[$f] = trim((string)$input[$f]);
                }
            }
            if (isset($set['site']) && $set['site'] === '') {
                $set['site'] = 'default';
            }
            foreach (['password', 'api_key'] as $sec) {
                if (!empty($input['clear_' . $sec])) {
                    $set[$sec] = '';
                } elseif (array_key_exists($sec, $input) && is_string($input[$sec]) && $input[$sec] !== '') {
                    $set[$sec] = $input[$sec];
                }
            }
            $u->setNodes($set);
            $validations = [];
            foreach ($mdl->performValidation() as $msg) {
                $validations['networkmap.' . $msg->getField()] = $msg->getMessage();
            }
            if (count($validations)) {
                $cnf->unlock();
                return ['result' => 'failed', 'validations' => $validations];
            }
            $mdl->serializeToConfig(false, true);
            $cnf->save(['description' => 'UniSense Network Map: UniFi OS settings']);
            $saved = $this->readUnifiSettings($mdl);
            $cnf->unlock();
            return ['result' => 'saved', 'unifi' => $saved];
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['result' => 'failed', 'error' => $e->getMessage()];
        }
    }

    /**
     * Get or update UniFi OS integration settings (secrets never returned)
     */
    public function unifiSettingsAction()
    {
        if ($this->request->isPost()) {
            $body = json_decode($this->request->getRawBody(), true);
            $input = is_array($body) && isset($body['unifi']) && is_array($body['unifi']) ? $body['unifi'] : (is_array($body) ? $body : $this->request->getPost());
            if (!is_array($input)) {
                return ['result' => 'failed', 'error' => 'Invalid payload'];
            }
            return $this->saveUnifiInput($input);
        }
        return ['unifi' => $this->readUnifiSettings($this->getModel())];
    }

    /**
     * Save (if posted) and test UniFi discovery / authentication / fetch
     */
    public function unifiTestAction()
    {
        if ($this->request->isPost()) {
            $body = json_decode($this->request->getRawBody(), true);
            $input = is_array($body) && isset($body['unifi']) && is_array($body['unifi']) ? $body['unifi'] : (is_array($body) ? $body : null);
            if (is_array($input)) {
                $res = $this->saveUnifiInput($input);
                if (($res['result'] ?? '') !== 'saved') {
                    return array_merge(['ok' => false], $res);
                }
            }
        }
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap unifitest', false, 30)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'No response from configd'];
    }

    /**
     * Scan LAN hosts for UniFi OS or legacy UniFi Network instances
     */
    public function unifiDiscoverAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap unifidiscover', false, 30)), true);
        return is_array($out) ? $out : ['ok' => false, 'controllers' => []];
    }

    /**
     * List UniFi sites from the configured or discovered controller
     */
    public function unifiSitesAction()
    {
        if ($this->request->isPost()) {
            $body = json_decode($this->request->getRawBody(), true);
            $input = is_array($body) && isset($body['unifi']) && is_array($body['unifi']) ? $body['unifi'] : (is_array($body) ? $body : null);
            if (is_array($input)) {
                $res = $this->saveUnifiInput($input);
                if (($res['result'] ?? '') !== 'saved') {
                    return array_merge(['ok' => false, 'sites' => []], $res);
                }
            }
        }
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap unifisites', false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'sites' => []];
    }

    /**
     * Run a UniFi device or client control action (locate, unlocate, restart, reconnect)
     */
    public function unifiActionAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $body = json_decode($this->request->getRawBody(), true);
        if (!is_array($body)) {
            $body = $this->request->getPost();
        }
        $cmd = strtolower(trim((string)($body['action'] ?? '')));
        $mac = strtolower(trim((string)($body['mac'] ?? '')));
        if (!in_array($cmd, ['locate', 'unlocate', 'restart', 'rf_scan', 'upgrade', 'reconnect', 'block_sta', 'unblock_sta', 'authorize_guest', 'unauthorize_guest'], true)) {
            return ['ok' => false, 'error' => 'Unsupported action'];
        }
        if (!preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $mac)) {
            return ['ok' => false, 'error' => 'Invalid MAC address'];
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense networkmap unifiaction', [$cmd, $mac], false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'No response from configd'];
    }

    /**
     * Recent UniFi Wi-Fi / AP events
     */
    public function unifiEventsAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap unifievents', false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'events' => []];
    }

    /**
     * Editable UniFi SSIDs, AP radios/LEDs and site settings
     */
    public function unifiManageAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap unifimanage', false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'No response from configd'];
    }

    /**
     * Apply UniFi configuration change (SSID, AP, client alias, site settings, name sync)
     */
    public function unifiCmdAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $body = json_decode($this->request->getRawBody(), true);
        if (!is_array($body)) {
            return ['ok' => false, 'error' => 'Invalid JSON body'];
        }
        $op = strtolower(trim((string)($body['op'] ?? '')));
        $allowed = [
            'wlan_save', 'device_save', 'client_save', 'site_save', 'sync_names',
            'poe_cycle', 'port_set', 'usergroup_save', 'auto_optimize_channels',
            'rolling_upgrade', 'create_voucher', 'delete_voucher', 'backup_trigger',
        ];
        if (!in_array($op, $allowed, true)) {
            return ['ok' => false, 'error' => 'Unsupported operation'];
        }
        if ($op === 'sync_names' && !empty($body['from_opnsense'])) {
            $names = [];
            foreach ($this->getModel()->devices->device->iterateItems() as $d) {
                $mac = strtolower(trim((string)$d->mac));
                $name = trim((string)$d->name);
                if ($mac !== '' && $name !== '') {
                    $names[$mac] = $name;
                }
            }
            $body['names'] = $names;
        }
        $dir = getenv('UNISENSE_DB') ?: '/var/db/unisense';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $stage = $dir . '/unifi_cmd.json';
        if (@file_put_contents($stage, json_encode($body)) === false) {
            return ['ok' => false, 'error' => 'Cannot stage command'];
        }
        @chmod($stage, 0600);
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap unificmd', false, 25)), true);
        @unlink($stage);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'No response from configd'];
    }

    /**
     * UI Toolkit unified telemetry (Network Pulse, Wi-Fi Stalker, Threat Watch, House Arrest)
     */
    public function toolkitAction()
    {
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap toolkit', false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'No response from configd'];
    }

    /**
     * Apply UI Toolkit command (Stalker track, Webhooks, Threat filter, House Arrest, DNS Lock)
     */
    public function toolkitCmdAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $body = json_decode($this->request->getRawBody(), true);
        if (!is_array($body)) {
            return ['ok' => false, 'error' => 'Invalid JSON body'];
        }
        $op = strtolower(trim((string)($body['op'] ?? '')));
        $allowed = ['stalk_add', 'stalk_remove', 'stalk_clear', 'webhook_save', 'webhook_test', 'threat_filter_save', 'house_arrest', 'dns_lockdown'];
        if (!in_array($op, $allowed, true)) {
            return ['ok' => false, 'error' => 'Unsupported toolkit operation'];
        }
        $dir = getenv('UNISENSE_DB') ?: '/var/db/unisense';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $stage = $dir . '/toolkit_cmd.json';
        if (@file_put_contents($stage, json_encode($body)) === false) {
            return ['ok' => false, 'error' => 'Cannot stage toolkit command'];
        }
        @chmod($stage, 0600);
        $out = json_decode(trim((new Backend())->configdRun('unisense networkmap toolkitcmd', false, 25)), true);
        @unlink($stage);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'No response from configd'];
    }

    public function getDeviceAction($uuid = null)
    {
        return $this->getBase('device', 'devices.device', $uuid);
    }

    public function addDeviceAction()
    {
        return $this->addBase('device', 'devices.device');
    }

    public function setDeviceAction($uuid)
    {
        return $this->setBase('device', 'devices.device', $uuid);
    }

    public function delDeviceAction($uuid)
    {
        return $this->delBase('devices.device', $uuid);
    }
}
