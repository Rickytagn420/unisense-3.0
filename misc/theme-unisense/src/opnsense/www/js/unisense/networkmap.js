/*
 * UniSense for OPNsense — Lobby: Network Map
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * Builds a live topology (internet -> firewall -> networks -> devices) from
 * core APIs only:
 *   /api/interfaces/overview/interfaces_info   interfaces, addresses, gateways
 *   /api/routes/gateway/status                 gateway health
 *   /api/diagnostics/interface/get_arp         who is online (IPv4)
 *   /api/kea/leases4/search                    hostnames (Kea, optional)
 *   /api/dnsmasq/leases/search                 hostnames (Dnsmasq, optional)
 *   /api/dhcpv4/leases/search_lease            hostnames (ISC DHCP, optional)
 *   /api/diagnostics/traffic/top/<ifs>         live per-host traffic (optional)
 *   /api/unisense/networkmap/*                 custom device names and icons
 *
 * Optional sources are read with fetch() so a missing service or plugin never
 * triggers the GUI's global ajax error dialog. Every value from the network
 * (hostnames, labels, vendors) is HTML-escaped before it is rendered.
 */
(function () {
    'use strict';

    var root = document.getElementById('usn');
    if (!root) {
        return;
    }

    /* ------------------------------------------------------------ strings */
    var T = {};
    Object.keys(root.dataset).forEach(function (k) {
        if (k.indexOf('t') === 0 && k.length > 1) {
            var key = k.charAt(1).toLowerCase() + k.slice(2);
            T[key] = root.dataset[k];
        }
    });
    function t(key, fallback) {
        return T[key] || fallback;
    }

    /* -------------------------------------------------------------- icons */
    var ICONS = {
        laptop: 'fa-laptop',
        desktop: 'fa-desktop',
        mobile: 'fa-mobile-screen-button',
        tablet: 'fa-tablet-screen-button',
        tv: 'fa-tv',
        game: 'fa-gamepad',
        server: 'fa-server',
        nas: 'fa-hard-drive',
        printer: 'fa-print',
        camera: 'fa-video',
        ap: 'fa-wifi',
        switch: 'fa-network-wired',
        router: 'fa-route',
        iot: 'fa-lightbulb',
        speaker: 'fa-volume-high',
        watch: 'fa-clock',
        car: 'fa-car',
        other: 'fa-circle-question'
    };
    var ICON_LABELS = {
        laptop: 'Laptop', desktop: 'Desktop', mobile: 'Phone', tablet: 'Tablet', tv: 'TV / media',
        game: 'Console', server: 'Server', nas: 'NAS', printer: 'Printer', camera: 'Camera',
        ap: 'Access point', switch: 'Switch', router: 'Router', iot: 'Smart home', speaker: 'Speaker',
        watch: 'Wearable', car: 'Car', other: 'Other'
    };

    /* cable colours: yours, or its socket's */
    var CABLE_COLORS = { blue: '#3b82f6', purple: '#a855f7', teal: '#14b8a6', amber: '#f59e0b', pink: '#ec4899',
        green: '#22c55e', red: '#ef4444', slate: '#64748b' };
    var CABLE_NAMES = { blue: 'Blue', purple: 'Purple', teal: 'Teal', amber: 'Amber', pink: 'Pink', green: 'Green', red: 'Red', slate: 'Slate' };
    var AUTO_COLORS = ['blue', 'purple', 'teal', 'amber', 'pink', 'green', 'red'];   /* one per cable, in lane order */

    /* first match wins; tested against "hostname vendor" (lower case) */
    var GUESS = [
        [/iphone|android|pixel|galaxy|oneplus|redmi|xiaomi.*(phone|mi)|huawei-p|oppo|vivo|motorola|moto[- ]/, 'mobile'],
        [/ipad|tab[- ]?s\d|kindle|fire[- ]?tab|surface go/, 'tablet'],
        [/watch|fitbit|garmin/, 'watch'],
        [/macbook|laptop|thinkpad|notebook|xps|zenbook|surface/, 'laptop'],
        [/imac|mac[- ]?mini|mac[- ]?studio|desktop|-pc\b|\bpc\b|workstation/, 'desktop'],
        [/xbox|playstation|ps[45]\b|nintendo|switch-?oled|steamdeck|steam-deck|sony interactive/, 'game'],
        [/apple[- ]?tv|appletv|roku|chromecast|shield|firetv|fire[- ]?tv|bravia|webos|lg[- ]?tv|samsung[- ]?tv|tizen|\btv\b|hisense|tcl/, 'tv'],
        [/sonos|homepod|echo|alexa|nest[- ]?(mini|audio|hub)|bose|speaker/, 'speaker'],
        [/printer|laserjet|officejet|deskjet|epson|brother|canon|lexmark|kyocera|xerox|ricoh/, 'printer'],
        [/synology|qnap|\bnas\b|truenas|unraid|asustor|terramaster|zimaos|casaos/, 'nas'],
        [/cam\b|camera|hikvision|dahua|reolink|amcrest|axis comm|wyze|eufy|arlo|doorbell|nvr|frigate/, 'camera'],
        [/\bap\b|access[- ]?point|unifi|ubiquiti|aruba|ruckus|eap\d|deco|omada|mikrotik/, 'ap'],
        [/switch|netgear|tp-?link|d-?link|zyxel|cisco/, 'switch'],
        [/router|openwrt|gl-?inet|fritz|asus-?rt/, 'router'],
        [/espressif|tuya|shelly|sonoff|tasmota|hue|philips lighting|lifx|wiz|nest|ring|ecobee|smart|esp32|esp8266|home[- ]?assistant|zigbee|tado/, 'iot'],
        [/proxmox|esxi|vmware|server|srv|docker|kube|raspberry|pi-?hole|nuc/, 'server'],
        [/tesla|car\b/, 'car'],
        [/apple/, 'laptop']
    ];

    function guessIcon(dev) {
        var hay = ((dev.hostname || '') + ' ' + (dev.vendor || '')).toLowerCase();
        for (var i = 0; i < GUESS.length; i++) {
            if (GUESS[i][0].test(hay)) {
                return GUESS[i][1];
            }
        }
        return 'other';
    }

    /* ------------------------------------------------------------ helpers */
    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function normMac(m) {
        m = String(m || '').trim().toLowerCase().replace(/-/g, ':');
        return /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(m) ? m : '';
    }

    function ipSortKey(ip) {
        var p = String(ip || '').split('.');
        if (p.length !== 4) {
            return Number.MAX_SAFE_INTEGER;
        }
        return ((+p[0] * 256 + +p[1]) * 256 + +p[2]) * 256 + +p[3];
    }

    function fmtBits(bits) {
        bits = +bits || 0;
        var units = ['b/s', 'Kb/s', 'Mb/s', 'Gb/s'];
        var i = 0;
        while (bits >= 1000 && i < units.length - 1) {
            bits /= 1000;
            i++;
        }
        return (i === 0 ? Math.round(bits) : bits.toFixed(bits >= 100 ? 0 : 1)) + ' ' + units[i];
    }

    /* compact form for tiles: 42.5M, 820K */
    function fmtBitsShort(bits) {
        bits = +bits || 0;
        var units = ['', 'K', 'M', 'G'];
        var i = 0;
        while (bits >= 1000 && i < units.length - 1) {
            bits /= 1000;
            i++;
        }
        return (i === 0 ? Math.round(bits) : bits.toFixed(bits >= 100 ? 0 : 1)) + units[i];
    }

    /* bytes, short: 812K, 4.3M, 1.2G, 2.1T */
    function fmtBytesShort(b) {
        b = +b || 0;
        var units = ['B', 'K', 'M', 'G', 'T'];
        var i = 0;
        while (b >= 1000 && i < units.length - 1) {
            b /= 1000;
            i++;
        }
        return (i === 0 ? Math.round(b) : b.toFixed(b >= 10 ? 0 : 1)) + units[i];
    }

    /* bytes, long: 812 B, 4.3 MB, 1.2 GB */
    function fmtBytesLong(b) {
        return fmtBytesShort(b).replace(/^([\d.]+)([KMGT]?)B?$/, function (m, n, u) { return n + ' ' + u + 'B'; });
    }

    /*
     * Write markup only when it changed: periodic refreshes then cost nothing
     * when the network is unchanged, and hover/focus stay where they are.
     */
    function setHtml(el, html) {
        if (el && el.__usnHtml !== html) {
            el.innerHTML = html;
            el.__usnHtml = html;
            return true;
        }
        return false;
    }

    function rows(data) {
        if (!data) {
            return [];
        }
        if (Array.isArray(data)) {
            return data;
        }
        if (Array.isArray(data.rows)) {
            return data.rows;
        }
        if (Array.isArray(data.items)) {
            return data.items;
        }
        return [];
    }

    function fetchJson(url, timeoutMs) {
        var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, timeoutMs || 20000) : null;
        return fetch(url, {
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' },
            signal: ctrl ? ctrl.signal : undefined
        }).then(function (r) {
            if (!r.ok) {
                return null;
            }
            return r.json().catch(function () { return null; });
        }).catch(function () {
            return null;
        }).then(function (v) {
            if (timer) {
                clearTimeout(timer);
            }
            return v;
        });
    }

    function postJson(url, payload) {
        return new Promise(function (resolve) {
            $.ajax({
                url: url,
                type: 'POST',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: JSON.stringify(payload || {}),
                global: false,
                success: function (data) { resolve(data || {}); },
                error: function (xhr) { resolve((xhr && xhr.responseJSON) || { result: 'failed' }); }
            });
        });
    }

    /* -------------------------------------------------------------- state */
    var S = {
        interfaces: [],     // assigned, enabled interfaces
        gateways: [],
        devices: {},        // mac -> device
        labels: {},         // mac -> {uuid, name, icon}
        system: null,
        rates: {},          // ip -> {in, out}
        filter: 'all',
        query: '',
        showOffline: true,
        live: true,
        loaded: false,
        failed: false,
        updated: null,
        blocked: {},        // mac -> true: blocked completely (Profiles model, "blocked")
        canBlock: false,    // the block API answered (privilege, UniSense 1.10+)
        self: null,         // the MAC of the device this page runs on: never offered for blocking
        pending: {},        // mac -> true (on) / false (off) while a block or allow is being saved
        anim: {},           // mac -> {kind: 'cut' | 'join', t: ms}
        kids: {},           // mac -> [mac, ...] drawn under it (its subtree's traffic runs on its wire)
        collapsed: {},      // node id -> true: its connected devices folded away
        layout: null,
        mobile: false,      // the phone view (a vertical tree)
        group: true,        // devices of several networks in groups (false: one list)
        ports: [],          // the firewall's physical ports, in order: ETH0, ETH1...
        portMacs: {},       // mac -> port, learned by the bridges
        pop: null,          // the open popover: {kind: 'cable'|'port', key}
        inet: null,         // the Internet strip's data (false: not available here)
        netOnCard: false,
        view: null,         // {x, y, k}: where the map is panned and zoomed to
        viewReady: false,
        suppressClick: false,
        selected: null,     // the device whose panel is open
        panelTab: 'overview',
        panelMsg: '',
        rules: null,        // its profiles (Shield), null: not asked yet, false: not available
        unifi: null,        // UniFi OS / UniFi Network status + discovered devices
        unifiCfg: null,     // last loaded UniFi settings
        manageData: null,   // editable UniFi SSIDs, AP radios, site settings
        manageTab: 'ssids', // active tab in Manage UniFi modal
        onboardChecked: false,
        onboardDismissed: false,
        onboardFound: null,
        sigHist: {},        // mac -> [dBm, ...] recent Wi-Fi signal samples
        viewMode: 'map',    // 'map' | 'table'
        groupByAp: false,   // group topology by UniFi AP / Wired when UniFi is enabled
        groupByRoom: false, // group topology by Room / Location tag
        ssidFilter: '',     // active SSID pill filter when UniFi is enabled
        presetFilter: '',   // 'wifi' | '2g' | 'weak' | 'unknown'
        flowsCache: {},     // ip -> {ts, conns}
        confirmUpgrade: null,
        fpAutoFollow: false, // live auto-position floorplan pins from signal strength
        fpShowWired: true,   // include wired switches/clients in floorplan dock
        fpView: { x: 0, y: 0, k: 1 }, // floorplan pan/zoom transform
        toolkitTab: 'pulse', // 'pulse' | 'stalker' | 'threats' | 'arrest'
        toolkitData: null,
        toolkitDryRun: null,
        toolkitTargetMac: '',
        threatQuery: '',
        tableSort: { col: 'online', dir: 1 },
        confirmRestart: null
    };

    try {
        var pref = JSON.parse(window.localStorage.getItem('unisense.netmap') || '{}');
        if (typeof pref.showOffline === 'boolean') {
            S.showOffline = pref.showOffline;
        }
        if (typeof pref.live === 'boolean') {
            S.live = pref.live;
        }
        if (typeof pref.group === 'boolean') {
            S.group = pref.group;
        }
        if (pref.viewMode === 'table' || pref.viewMode === 'map' || pref.viewMode === 'floor') {
            S.viewMode = pref.viewMode;
        }
        if (typeof pref.groupByAp === 'boolean') {
            S.groupByAp = pref.groupByAp;
        }
        if (typeof pref.groupByRoom === 'boolean') {
            S.groupByRoom = pref.groupByRoom;
        }
        if (typeof pref.fpAutoFollow === 'boolean') {
            S.fpAutoFollow = pref.fpAutoFollow;
        }
        if (typeof pref.fpShowWired === 'boolean') {
            S.fpShowWired = pref.fpShowWired;
        }
        S.onboardDismissed = window.localStorage.getItem('unisense.unifi.onboard_dismiss') === '1';
        var view = JSON.parse(window.localStorage.getItem('unisense.netmap.view2') || 'null');
        if (view && isFinite(view.x) && isFinite(view.y) && isFinite(view.k) && view.k >= 0.3 && view.k <= 2) {
            S.view = { x: +view.x, y: +view.y, k: +view.k };
        }
        if (pref.collapsed && typeof pref.collapsed === 'object') {
            Object.keys(pref.collapsed).forEach(function (k) {
                if (pref.collapsed[k] === true) {
                    S.collapsed[k] = true;
                }
            });
        }
    } catch (e) { /* storage unavailable */ }

    function savePrefs() {
        try {
            window.localStorage.setItem('unisense.netmap', JSON.stringify({
                showOffline: S.showOffline, live: S.live, group: S.group,
                viewMode: S.viewMode, groupByAp: S.groupByAp, groupByRoom: S.groupByRoom,
                fpAutoFollow: S.fpAutoFollow, fpShowWired: S.fpShowWired, collapsed: S.collapsed
            }));
        } catch (e) { /* ignore */ }
    }

    function isUplink(ifc) {
        var lt = String(ifc.link_type || '').toLowerCase();
        return (Array.isArray(ifc.gateways) && ifc.gateways.length > 0) ||
            ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'].indexOf(lt) !== -1 ||
            ifc.identifier === 'wan';
    }

    /* optional DHCP services: only ask the ones present in this GUI's menu */
    function hasMenu(path) {
        return !!document.querySelector('#mainmenu a[href^="' + path + '"]');
    }

    /* --------------------------------------------------------------- load */
    function load() {
        return Promise.all([
            fetchJson('/api/interfaces/overview/interfaces_info'),
            fetchJson('/api/routes/gateway/status'),
            fetchJson('/api/diagnostics/interface/get_arp', 30000),
            hasMenu('/ui/kea/') ? fetchJson('/api/kea/leases4/search') : Promise.resolve(null),
            hasMenu('/ui/dnsmasq/') ? fetchJson('/api/dnsmasq/leases/search') : Promise.resolve(null),
            hasMenu('/ui/dhcpv4/leases') ? fetchJson('/api/dhcpv4/leases/search_lease') : Promise.resolve(null),
            fetchJson('/api/unisense/networkmap/search_device'),
            S.system ? Promise.resolve(S.system) : fetchJson('/api/diagnostics/system/system_information'),
            fetchJson('/api/unisense/profiles/blocked'),
            fetchJson('/api/unisense/networkmap/ports'),
            fetchJson('/api/unisense/networkmap/usage', 30000),
            fetchJson('/api/unisense/networkmap/unifi', 30000)
        ]).then(function (res) {
            loadDns();
            /* Internet data per device (24 hours, all time); kept when one poll fails */
            if (res[10] && res[10].ok && res[10].devices) {
                S.usage = res[10].devices;
                S.usageSince = res[10].since || 0;
            }
            var ifRows = rows(res[0]);
            if (!res[0] || (!ifRows.length && !rows(res[2]).length)) {
                S.failed = !S.loaded;
            } else {
                S.failed = false;
            }

            /* interfaces */
            var ifaces = [];
            var byDevice = {};
            ifRows.forEach(function (r) {
                if (!r || !r.identifier || r.enabled === false) {
                    return;
                }
                var ifc = {
                    id: String(r.identifier),
                    name: String(r.description || r.identifier).trim(),
                    device: String(r.device || r.ifname || ''),
                    status: String(r.status || ''),
                    addr4: String(r.addr4 || ''),
                    addr6: String(r.addr6 || ''),
                    mac: normMac(r.macaddr),
                    link_type: r.link_type,
                    gateways: Array.isArray(r.gateways) ? r.gateways : [],
                    identifier: String(r.identifier),
                    vlan: r.vlan_tag || null
                };
                /* loopback (lo0, 127.0.0.1) never has clients: leave it off the map */
                if (/^lo\d*$/.test(ifc.device) || /^127\./.test(ifc.addr4)) {
                    return;
                }
                ifc.uplink = isUplink(ifc);
                ifaces.push(ifc);
                if (ifc.device) {
                    byDevice[ifc.device] = ifc;
                }
            });
            S.interfaces = ifaces;
            S.gateways = rows(res[1]).filter(function (g) { return g && g.name; });

            var ownMacs = {};
            ifaces.forEach(function (i) {
                if (i.mac) {
                    ownMacs[i.mac] = true;
                }
            });

            /* devices: ARP = online */
            var devices = {};
            function devFor(mac) {
                if (!devices[mac]) {
                    devices[mac] = {
                        mac: mac, ips: [], hostname: '', vendor: '', ifname: '', ifid: '',
                        online: false, lease: false
                    };
                }
                return devices[mac];
            }
            function addIp(d, ip) {
                if (ip && d.ips.indexOf(ip) === -1) {
                    d.ips.push(ip);
                }
            }

            rows(res[2]).forEach(function (a) {
                var mac = normMac(a && a.mac);
                if (!mac || ownMacs[mac] || a.permanent === true || a.expired === true) {
                    return;
                }
                var d = devFor(mac);
                d.online = true;
                addIp(d, a.ip);
                d.hostname = d.hostname || String(a.hostname || '');
                d.vendor = d.vendor || String(a.manufacturer || '');
                if (a.intf && byDevice[a.intf]) {
                    d.ifid = byDevice[a.intf].id;
                }
                d.ifname = d.ifname || String(a.intf_description || a.intf || '');
            });

            /* leases: names, and devices that are currently offline */
            function applyLease(l, macKey, ipKey, hostKey, ifKey, ifDescrKey, vendorKey) {
                var mac = normMac(l && l[macKey]);
                if (!mac || ownMacs[mac]) {
                    return;
                }
                var known = !!devices[mac];
                var d = devFor(mac);
                d.lease = true;
                if (!known) {
                    addIp(d, l[ipKey]);
                }
                if (l[hostKey] && !d.hostname) {
                    d.hostname = String(l[hostKey]).replace(/\.$/, '');
                }
                if (vendorKey && l[vendorKey] && !d.vendor) {
                    d.vendor = String(l[vendorKey]);
                }
                if (!d.ifid) {
                    var dev = l[ifKey] && byDevice[l[ifKey]];
                    if (dev) {
                        d.ifid = dev.id;
                    } else if (l[ifDescrKey]) {
                        var hit = ifaces.filter(function (i) { return i.name === l[ifDescrKey]; })[0];
                        if (hit) {
                            d.ifid = hit.id;
                        }
                    }
                }
                d.ifname = d.ifname || String(l[ifDescrKey] || '');
            }
            rows(res[3]).forEach(function (l) { applyLease(l, 'hwaddr', 'address', 'hostname', 'if', 'if_descr', 'mac_info'); });
            rows(res[4]).forEach(function (l) { applyLease(l, 'hwaddr', 'address', 'hostname', 'if', 'if_descr', 'mac_info'); });
            rows(res[5]).forEach(function (l) { applyLease(l, 'mac', 'address', 'hostname', 'if', 'if_descr', 'man'); });

            /* merge UniFi OS / UniFi Network APs, switches, and wireless/wired clients */
            if (res[11] && typeof res[11] === 'object') {
                S.unifi = res[11];
                if (res[11].ok && res[11].enabled && res[11].devices && typeof res[11].devices === 'object') {
                    Object.keys(res[11].devices).forEach(function (rawMac) {
                        var mac = normMac(rawMac);
                        var u = res[11].devices[rawMac];
                        if (!mac || !u || ownMacs[mac]) {
                            return;
                        }
                        var existing = !!devices[mac];
                        if (!existing && u.known_only) {
                            return;
                        }
                        var d = devFor(mac);
                        d.unifi = u;
                        if (u.ip) {
                            addIp(d, u.ip);
                        }
                        if (u.hostname && !d.hostname) {
                            d.hostname = String(u.hostname);
                        }
                        if (u.vendor && !d.vendor) {
                            d.vendor = String(u.vendor);
                        }
                        if (u.online) {
                            d.online = true;
                        }
                        if (typeof u.signal === 'number' && u.signal < 0) {
                            var sh = S.sigHist[mac] || (S.sigHist[mac] = []);
                            sh.push(u.signal);
                            if (sh.length > 24) {
                                sh.shift();
                            }
                        }
                    });
                }
            } else {
                S.unifi = null;
            }

            /* assign by subnet when ARP/lease did not tell us the interface */
            Object.keys(devices).forEach(function (mac) {
                var d = devices[mac];
                if (!d.ifid && d.ips.length) {
                    var hit = ifaces.filter(function (i) { return inSubnet(d.ips[0], i.addr4); })[0];
                    if (hit) {
                        d.ifid = hit.id;
                    }
                }
                d.ips.sort(function (a, b) { return ipSortKey(a) - ipSortKey(b); });
            });
            S.devices = devices;

            /* labels */
            if (res[6]) {
                var labels = {};
                rows(res[6]).forEach(function (r) {
                    var mac = normMac(r && r.mac);
                    if (mac) {
                        labels[mac] = { uuid: r.uuid, name: String(r.name || ''), icon: String(r.icon || ''), parent: normMac(r.parent) || '',
                            link: String(r.link || ''), port: String(r.port || ''), color: String(r.color || ''), room: String(r.room || '') };
                    }
                });
                S.labels = labels;
            }

            if (res[7] && typeof res[7] === 'object') {
                S.system = res[7];
            }
            if (res[8] && Array.isArray(res[8].blocked)) {
                var blocked = {};
                res[8].blocked.forEach(function (m) {
                    m = normMac(m);
                    if (m) {
                        blocked[m] = true;
                    }
                });
                /* a block or allow still being saved wins over what the server knew a moment ago */
                Object.keys(S.pending).forEach(function (m) {
                    if (S.pending[m]) {
                        blocked[m] = true;
                    } else {
                        delete blocked[m];
                    }
                });
                S.blocked = blocked;
                S.self = normMac(res[8].self) || null;
                S.canBlock = true;
            }
            /* the firewall's own ports: what runs over each, and who was learned behind which */
            if (res[9] && Array.isArray(res[9].ports)) {
                S.ports = res[9].ports.filter(function (p) { return p && /^[a-z][a-z0-9_]*\d$/.test(String(p.name)); }).map(function (p, i) {
                    return { name: String(p.name), label: 'ETH' + i, up: !!p.up, speed: String(p.speed || ''),
                        carries: Array.isArray(p.carries) ? p.carries.map(String) : [String(p.name)] };
                });
                var pm = {};
                Object.keys(res[9].macs || {}).forEach(function (m) {
                    var k = normMac(m);
                    if (k) {
                        pm[k] = String(res[9].macs[m]);
                    }
                });
                S.portMacs = pm;
            }
            S.loaded = true;
            S.updated = new Date();
        });
    }

    function inSubnet(ip, cidr) {
        var m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(String(cidr || ''));
        if (!m || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
            return false;
        }
        var bits = +m[2];
        if (bits <= 0) {
            return true;
        }
        var mask = bits >= 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
        return ((ipSortKey(ip) & mask) >>> 0) === ((ipSortKey(m[1]) & mask) >>> 0);
    }

    /* ------------------------------------------------------- live traffic */
    var trafficTimer = null;
    var trafficBusy = false;

    function lanIds() {
        return S.interfaces.filter(function (i) { return !i.uplink && i.status === 'up'; })
            .map(function (i) { return i.id; });
    }

    function pollTraffic() {
        clearTimeout(trafficTimer);
        trafficTimer = null;
        if (!S.live || trafficBusy) {
            return;
        }
        var ids = lanIds();
        if (!ids.length || document.hidden) {
            trafficTimer = setTimeout(pollTraffic, 5000);
            return;
        }
        trafficBusy = true;
        fetchJson('/api/diagnostics/traffic/top/' + ids.map(encodeURIComponent).join(','), 30000).then(function (data) {
            var rates = {};
            if (data && typeof data === 'object') {
                Object.keys(data).forEach(function (intf) {
                    var recs = (data[intf] && data[intf].records) || [];
                    recs.forEach(function (r) {
                        if (r && r.address) {
                            var cur = rates[r.address] || { in: 0, out: 0 };
                            cur.in += +r.rate_bits_in || 0;
                            cur.out += +r.rate_bits_out || 0;
                            rates[r.address] = cur;
                        }
                    });
                });
            }
            S.rates = rates;
            updateRates();
            pulseLive();
        }).then(function () {
            trafficBusy = false;
            if (S.live) {
                trafficTimer = setTimeout(pollTraffic, 4000);
            }
        });
    }

    function pulseLive() {
        var dot = root.querySelector('.usn-live-dot');
        var reduce = false;
        try {
            reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        } catch (e) { /* ignore */ }
        if (dot && typeof dot.animate === 'function' && !reduce) {
            dot.animate([{ opacity: 0.2 }, { opacity: 1 }], { duration: 700, easing: 'ease-out' });
        }
    }

    function deviceRate(d) {
        var r = { in: 0, out: 0 };
        d.ips.forEach(function (ip) {
            var x = S.rates[ip];
            if (x) {
                r.in += x.in;
                r.out += x.out;
            }
        });
        return r;
    }

    function rateHtml(r, short) {
        if (!r || (!r.in && !r.out)) {
            return '';
        }
        var f = short ? fmtBitsShort : fmtBits;
        return '<span class="usn-rate" title="' + esc(fmtBits(r.in) + ' / ' + fmtBits(r.out)) + '">' +
            '<span class="usn-rate-dl"><i class="fa fa-arrow-down"></i>' + esc(f(r.in)) + '</span> ' +
            '<span class="usn-rate-ul"><i class="fa fa-arrow-up"></i>' + esc(f(r.out)) + '</span></span>';
    }

    function updateRates() {
        var total = { in: 0, out: 0 };
        root.querySelectorAll('[data-mac]').forEach(function (el) {
            var d = S.devices[el.getAttribute('data-mac')];
            var slot = el.querySelector('.usn-tile-rate');
            if (!d || !slot) {
                return;
            }
            var r = deviceRate(d);
            setHtml(slot, S.live ? rateHtml(r, true) : '');
            el.classList.toggle('is-active', !!S.live && d.online && (r.in + r.out) > 16000);
        });
        Object.keys(S.devices).forEach(function (mac) {
            var r = deviceRate(S.devices[mac]);
            total.in += r.in;
            total.out += r.out;
        });
        var tot = root.querySelector('[data-usn-total]');
        if (tot) {
            setHtml(tot, S.live ? ('<span class="usn-nw">' + esc(fmtBits(total.in)) + '</span> <small>/</small> <span class="usn-nw">' + esc(fmtBits(total.out)) + '</span>') : '&mdash;');
        }
        var perNet = {};
        var other = { in: 0, out: 0 };
        var lan = {};
        S.interfaces.forEach(function (i) {
            if (!i.uplink) {
                lan[i.id] = true;
            }
        });
        Object.keys(S.devices).forEach(function (mac) {
            var d = S.devices[mac];
            var x = deviceRate(d);
            var bucket = lan[d.ifid] ? (perNet[d.ifid] = perNet[d.ifid] || { in: 0, out: 0 }) : other;
            bucket.in += x.in;
            bucket.out += x.out;
        });
        root.querySelectorAll('[data-usn-net-rate]').forEach(function (el) {
            setHtml(el, S.live ? rateHtml(perNet[el.getAttribute('data-usn-net-rate')] || { in: 0, out: 0 }) : '');
        });
        var fwRate = root.querySelector('[data-usn-total-rate]');
        if (fwRate) {
            setHtml(fwRate, S.live ? rateHtml(total) : '');
        }
        updateFlows(total, perNet, other);
        updateHardware();
        updatePanelRate();
        renderSsidBar();
        root.classList.toggle('usn-live', !!S.live);
    }

    /* ------------------------------------------------------------- render */
    function label(d) {
        var l = S.labels[d.mac];
        return (l && l.name) || (d.unifi && d.unifi.name) || d.hostname || d.vendor || d.ips[0] || d.mac;
    }

    function iconKey(d) {
        var l = S.labels[d.mac];
        if (l && l.icon && l.icon !== 'auto' && ICONS[l.icon]) {
            return l.icon;
        }
        if (d.unifi && d.unifi.kind && ICONS[d.unifi.kind]) {
            return d.unifi.kind;
        }
        return guessIcon(d);
    }

    function matches(d) {
        if (!S.showOffline && !d.online && !S.blocked[d.mac]) {
            return false;
        }
        if (S.filter === 'blocked') {
            if (!S.blocked[d.mac]) {
                return false;
            }
        } else if (S.filter !== 'all' && d.ifid !== S.filter) {
            return false;
        }
        if (S.ssidFilter) {
            var u = d.unifi;
            var hasSsid = u && (u.essid === S.ssidFilter || (Array.isArray(u.ssids) && u.ssids.indexOf(S.ssidFilter) !== -1));
            if (!hasSsid) {
                return false;
            }
        }
        if (S.presetFilter) {
            var pu = d.unifi;
            if (S.presetFilter === 'wifi' && !(pu && pu.link === 'wifi')) {
                return false;
            }
            if (S.presetFilter === '2g' && !(pu && pu.band === '2.4G')) {
                return false;
            }
            if (S.presetFilter === 'weak' && !(pu && pu.link === 'wifi' && typeof pu.signal === 'number' && pu.signal <= -70)) {
                return false;
            }
            if (S.presetFilter === 'unknown') {
                var l = S.labels[d.mac];
                if ((l && l.name) || d.hostname || (pu && pu.name)) {
                    return false;
                }
            }
        }
        if (!S.query) {
            return true;
        }
        var hay = [label(d), d.hostname, d.vendor, d.mac, d.ips.join(' '), d.ifname,
            d.unifi ? [d.unifi.model, d.unifi.essid, d.unifi.name].join(' ') : ''].join(' ').toLowerCase();
        return S.query.split(/\s+/).every(function (w) { return hay.indexOf(w) !== -1; });
    }

    function gwState(g) {
        var st = String(g.status_translated || g.status || '').toLowerCase();
        var raw = String(g.status || '').toLowerCase();
        if (raw === 'down' || raw === 'force_down' || st.indexOf('offline') !== -1) {
            return 'crit';
        }
        return raw !== 'none' && raw !== 'online' && st !== 'online' ? 'warn' : 'ok';
    }

    function renderShell() {
        root.innerHTML =
            '<div class="usn-toolbar">' +
            '  <div class="usn-search"><i class="fa fa-magnifying-glass" aria-hidden="true"></i>' +
            '    <input type="search" class="form-control" data-usn="query" placeholder="' + esc(t('search', 'Search')) + '" aria-label="' + esc(t('search', 'Search')) + '"></div>' +
            '  <div class="usn-filters" data-usn="filters" role="tablist"></div>' +
            '  <div class="usn-tools">' +
            '    <label class="usn-switch"><input type="checkbox" data-usn="offline"> <span>' + esc(t('showOffline', 'Show offline')) + '</span></label>' +
            '    <label class="usn-switch"><input type="checkbox" data-usn="live"> <span>' + esc(t('live', 'Live traffic')) + '</span></label>' +
            '    <label class="usn-switch" title="' + esc(t('groupHint', 'Off: one list, with each device\'s network on its card')) + '"><input type="checkbox" data-usn="group"> <span>' +
            esc(t('group', 'Group by network')) + '</span></label>' +
            '    <button type="button" class="btn btn-default btn-sm usn-byap-btn" data-usn="byap" hidden title="Group devices by Access Point across VLANs"><i class="fa fa-tower-broadcast" aria-hidden="true"></i> <span>By AP</span></button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-byroom-btn" data-usn="byroom" title="Group devices by Room / Location"><i class="fa fa-door-open" aria-hidden="true"></i> <span>Rooms</span></button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-vpn-btn" data-usn="vpns" title="VPN Tunnels &amp; Multi-WAN Status"><i class="fa fa-shield-halved" aria-hidden="true"></i> <span>VPN / WAN</span></button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-uevents-btn" data-usn="uevents" hidden title="Recent UniFi Wi-Fi events"><i class="fa fa-wave-square" aria-hidden="true"></i> <span>Events</span></button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-umanage-btn" data-usn="umanage" hidden title="Manage UniFi SSIDs, APs, RF Advisor &amp; Site"><i class="fa fa-sliders" aria-hidden="true"></i> <span>Manage UniFi</span></button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-toolkit-btn" data-usn="toolkit" title="UI Toolkit: Network Pulse, Wi-Fi Stalker, Threat Watch &amp; House Arrest"><i class="fa fa-toolbox" aria-hidden="true"></i> <span>UI Toolkit</span></button>' +
            '    <span class="usn-view-seg" role="group" aria-label="View">' +
            '      <button type="button" class="btn btn-default btn-sm" data-usn-view="map" title="Topology map"><i class="fa fa-sitemap" aria-hidden="true"></i></button>' +
            '      <button type="button" class="btn btn-default btn-sm" data-usn-view="table" title="Device table"><i class="fa fa-table-list" aria-hidden="true"></i></button>' +
            '      <button type="button" class="btn btn-default btn-sm" data-usn-view="floor" title="Interactive floorplan"><i class="fa fa-map" aria-hidden="true"></i></button>' +
            '    </span>' +
            '    <button type="button" class="btn btn-default btn-sm" data-usn="export" title="Export topology as SVG" aria-label="Export topology as SVG"><i class="fa fa-download" aria-hidden="true"></i></button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-unifi-btn" data-usn="unifi" title="' + esc(t('unifi', 'UniFi OS / Network')) + '">' +
            '<i class="fa fa-wifi" aria-hidden="true"></i> <span>UniFi</span><span class="usn-unifi-dot" aria-hidden="true"></span></button>' +
            '    <button type="button" class="btn btn-default btn-sm" data-usn="refresh" title="' + esc(t('refresh', 'Refresh')) + '" aria-label="' + esc(t('refresh', 'Refresh')) + '"><i class="fa fa-arrows-rotate"></i></button>' +
            '  </div>' +
            '</div>' +
            '<div class="usn-stats" data-usn="stats"><div class="usn-stats-tiles" data-usn="stats-tiles"></div>' + inetHtml() + '</div>' +
            '<div class="usn-onboard" data-usn="onboard" hidden></div>' +
            '<div class="usn-ssid-bar" data-usn="ssid-bar" hidden></div>' +
            '<div class="usn-topo" data-usn="topo" tabindex="0" role="group" aria-label="' + esc(t('mapLabel', 'Network map: drag to move, scroll to zoom')) + '">' +
            '  <div class="usn-world" data-usn="world"><svg class="usn-wires" data-usn="wires" aria-hidden="true"></svg>' +
            '    <div class="usn-nodes" data-usn="map"></div></div>' +
            '  <div class="usn-table-wrap" data-usn="table" hidden></div>' +
            '  <div class="usn-floor-wrap" data-usn="floor" hidden></div>' +
            '  <div class="usn-pop" data-usn="pop" role="dialog" hidden></div>' +
            '  <div class="usn-zoom" data-usn="zoom">' +
            '    <button type="button" data-usn-zoom="fit" title="' + esc(t('fit', 'Show everything')) + '" aria-label="' + esc(t('fit', 'Show everything')) + '"><i class="fa fa-crosshairs"></i></button>' +
            '    <span class="usn-zoom-pair"><button type="button" data-usn-zoom="in" title="' + esc(t('zoomIn', 'Zoom in')) + '" aria-label="' + esc(t('zoomIn', 'Zoom in')) + '"><i class="fa fa-plus"></i></button>' +
            '    <button type="button" data-usn-zoom="out" title="' + esc(t('zoomOut', 'Zoom out')) + '" aria-label="' + esc(t('zoomOut', 'Zoom out')) + '"><i class="fa fa-minus"></i></button></span>' +
            '  </div>' +
            '</div>' +
            '<div class="usn-legend" aria-hidden="true">' +
            '  <span class="is-cable"><i></i>' + esc(t('link_cable', 'Cable')) + '</span>' +
            '  <span class="is-wifi"><i></i>' + esc(t('link_wifi', 'Wi-Fi')) + '</span>' +
            '  <span class="is-net"><i></i>' + esc(t('link_net', 'Through the network')) + '</span></div>' +
            '<aside class="usn-panel" data-usn="panel" role="dialog" aria-hidden="true"></aside>' +
            '<div class="usn-modal-backdrop" data-usn="unifi-modal" role="dialog" aria-modal="true" hidden></div>';

        var q = root.querySelector('[data-usn="query"]');
        q.addEventListener('input', function () {
            S.query = q.value.trim().toLowerCase();
            renderMap();
        });
        var off = root.querySelector('[data-usn="offline"]');
        off.checked = S.showOffline;
        off.addEventListener('change', function () {
            S.showOffline = off.checked;
            savePrefs();
            renderAll();
        });
        var grp = root.querySelector('[data-usn="group"]');
        grp.checked = S.group;
        grp.addEventListener('change', function () {
            S.group = grp.checked;
            if (S.group) {
                S.groupByAp = false;
                S.groupByRoom = false;
            }
            savePrefs();
            renderAll();
        });
        root.querySelector('[data-usn="byap"]').addEventListener('click', function () {
            S.groupByAp = !S.groupByAp;
            if (S.groupByAp) {
                S.group = false;
                S.groupByRoom = false;
                grp.checked = false;
            }
            savePrefs();
            renderAll();
        });
        root.querySelector('[data-usn="byroom"]').addEventListener('click', function () {
            S.groupByRoom = !S.groupByRoom;
            if (S.groupByRoom) {
                S.group = false;
                S.groupByAp = false;
                grp.checked = false;
            }
            savePrefs();
            renderAll();
        });
        root.querySelectorAll('[data-usn-view]').forEach(function (vb) {
            vb.addEventListener('click', function () {
                S.viewMode = vb.getAttribute('data-usn-view');
                savePrefs();
                renderAll();
            });
        });
        var live = root.querySelector('[data-usn="live"]');
        live.checked = S.live;
        live.addEventListener('change', function () {
            S.live = live.checked;
            savePrefs();
            if (S.live) {
                pollTraffic();
            } else {
                clearTimeout(trafficTimer);
                trafficTimer = null;
                S.rates = {};
            }
            updateRates();
        });
        root.querySelector('[data-usn="refresh"]').addEventListener('click', function () {
            refresh(true);
        });
        root.querySelector('[data-usn="unifi"]').addEventListener('click', function (e) {
            e.stopPropagation();
            openUnifiModal();
        });
        root.querySelector('[data-usn="uevents"]').addEventListener('click', function (e) {
            e.stopPropagation();
            openUnifiEventsModal();
        });
        root.querySelector('[data-usn="vpns"]').addEventListener('click', function (e) {
            e.stopPropagation();
            openVpnModal();
        });
        root.querySelector('[data-usn="umanage"]').addEventListener('click', function (e) {
            e.stopPropagation();
            openUnifiManageModal('ssids');
        });
        root.querySelector('[data-usn="toolkit"]').addEventListener('click', function (e) {
            e.stopPropagation();
            openUiToolkitModal('pulse');
        });
        root.querySelector('[data-usn="export"]').addEventListener('click', function () {
            exportTopologySvg();
        });
        root.querySelector('[data-usn="onboard"]').addEventListener('click', function (e) {
            var ob = e.target.closest ? e.target.closest('[data-usn-onboard]') : null;
            if (!ob) {
                return;
            }
            var oact = ob.getAttribute('data-usn-onboard');
            if (oact === 'dismiss') {
                S.onboardDismissed = true;
                try {
                    window.localStorage.setItem('unisense.unifi.onboard_dismiss', '1');
                } catch (err) { /* ignore */ }
                renderOnboardBanner();
            } else if (oact === 'connect') {
                e.stopPropagation();
                openUnifiModal();
            }
        });
        root.querySelector('[data-usn="ssid-bar"]').addEventListener('click', function (e) {
            var item = e.target.closest ? e.target.closest('[data-usn-ssid-pick]') : null;
            if (!item) {
                return;
            }
            var picked = item.getAttribute('data-usn-ssid-pick');
            S.ssidFilter = S.ssidFilter === picked ? '' : picked;
            renderAll();
        });
        bindUnifiModal();
        root.querySelector('[data-usn="filters"]').addEventListener('click', function (e) {
            var pb = e.target.closest ? e.target.closest('button[data-preset]') : null;
            if (pb) {
                var p = pb.getAttribute('data-preset');
                S.presetFilter = S.presetFilter === p ? '' : p;
                renderAll();
                return;
            }
            var sb = e.target.closest ? e.target.closest('button[data-ssid]') : null;
            if (sb) {
                var ssid = sb.getAttribute('data-ssid');
                S.ssidFilter = S.ssidFilter === ssid ? '' : ssid;
                renderAll();
                return;
            }
            var b = e.target.closest ? e.target.closest('button[data-filter]') : null;
            if (b) {
                S.filter = b.getAttribute('data-filter');
                renderAll();
            }
        });
        root.querySelector('[data-usn="topo"]').addEventListener('click', function (e) {
            if (S.suppressClick) {          // the end of a drag, not a click
                S.suppressClick = false;
                e.stopPropagation();
                return;
            }
            if (!root.contains(e.target) || (e.target.closest && e.target.closest('[data-usn="zoom"]'))) {
                return;
            }
            var lock = e.target.closest ? e.target.closest('[data-usn-block]') : null;
            if (lock) {
                e.stopPropagation();
                toggleBlock(lock.getAttribute('data-usn-block'));
                return;
            }
            var fold = e.target.closest ? e.target.closest('[data-usn-fold]') : null;
            if (fold) {
                var id = fold.getAttribute('data-usn-fold');
                if (S.collapsed[id]) {
                    delete S.collapsed[id];
                } else {
                    S.collapsed[id] = true;
                }
                savePrefs();
                renderMap();
                return;
            }
            var pop = e.target.closest ? e.target.closest('[data-usn="pop"]') : null;
            if (pop) {
                e.stopPropagation();
                popClick(e);
                return;
            }
            closePop();
            var sock = e.target.closest ? e.target.closest('[data-usn-port]') : null;
            if (sock) {
                e.stopPropagation();
                openPortCard(sock.getAttribute('data-usn-port'), e);
                return;
            }
            var cab = e.target.closest && e.target.classList.contains('usn-link-hit') ? e.target.closest('[data-usn-cable]') : null;
            if (cab) {
                e.stopPropagation();
                openCableMenu(cab.getAttribute('data-usn-cable'), e);
                return;
            }
            var hitTile = e.target.closest ? e.target.closest('[data-mac]') : null;
            if (hitTile) {
                e.stopPropagation();
                openDevice(hitTile.getAttribute('data-mac'));
            }
        });
        root.querySelector('[data-usn="topo"]').addEventListener('keydown', function (e) {
            var sock = e.target.closest ? e.target.closest('[data-usn-port]') : null;
            if (sock && (e.key === 'Enter' || e.key === ' ')) {
                e.preventDefault();
                e.stopPropagation();
                openPortCard(sock.getAttribute('data-usn-port'), null);
            } else if (e.key === 'Escape' && S.pop) {
                e.stopPropagation();
                closePop(true);
            }
        });
        document.addEventListener('click', function (e) {
            if (S.pop && !(e.target.closest && e.target.closest('[data-usn="pop"]')) && !root.querySelector('[data-usn="topo"]').contains(e.target)) {
                closePop();
            }
        });
        document.addEventListener('visibilitychange', function () {
            root.classList.toggle('usn-paused', document.hidden);
        });
        bindCanvas();
        bindPanel();
        /* a click anywhere else closes the panel */
        document.addEventListener('click', function (e) {
            var p = panelEl();
            if (S.selected && p && document.contains(e.target) && !p.contains(e.target) &&
                    !(e.target.closest && e.target.closest('[data-mac], [data-fp-mac], .usn-toast, .modal, .usn-modal-backdrop'))) {
                closePanel();
            }
        });
        if (window.ResizeObserver) {         // the page got narrower or wider (sidebar folded)
            new ResizeObserver(function () {
                /* the view nobody moved yet follows the canvas (the Internet strip
                   arrives after the first view and takes some of its height) */
                if (!S.mobile && S.view && S.view === S.autoView) {
                    firstView();
                } else if (!S.mobile && S.view && !viewShowsSomething()) {
                    fitView(false);
                }
            }).observe(root.querySelector('[data-usn="topo"]'));
        }
        var resizeTimer = null;
        window.addEventListener('resize', function () {
            clearTimeout(resizeTimer);
            resizeTimer = setTimeout(function () {
                if (isMobile() !== S.mobile) {
                    renderMap();            // phone <-> desktop: the other view
                } else {
                    sizeCanvas();
                }
            }, 120);
        });
        root.querySelector('[data-usn="topo"]').addEventListener('keydown', function (e) {
            if ((e.key === 'Enter' || e.key === ' ') && e.target.hasAttribute && e.target.hasAttribute('data-mac')) {
                e.preventDefault();
                openDevice(e.target.getAttribute('data-mac'));
            }
        });
    }

    function renderFilters() {
        var box = root.querySelector('[data-usn="filters"]');
        if (!box) {
            return;
        }
        var lans = S.interfaces.filter(function (i) { return !i.uplink; });
        var nBlocked = blockedCount();
        if (S.filter !== 'all' && !(S.filter === 'blocked' && nBlocked) && !S.interfaces.some(function (i) { return i.id === S.filter; })) {
            S.filter = 'all';
        }
        var html = '<button type="button" role="tab" data-filter="all" class="' + (S.filter === 'all' ? 'is-active' : '') +
            '" aria-selected="' + (S.filter === 'all') + '">' + esc(t('all', 'All')) + '</button>';
        lans.forEach(function (i) {
            var on = S.filter === i.id;
            html += '<button type="button" role="tab" data-filter="' + esc(i.id) + '" class="' + (on ? 'is-active' : '') +
                '" aria-selected="' + on + '">' + esc(i.name) + '</button>';
        });
        if (nBlocked) {
            html += '<button type="button" role="tab" data-filter="blocked" class="usn-filter-blocked' + (S.filter === 'blocked' ? ' is-active' : '') +
                '" aria-selected="' + (S.filter === 'blocked') + '"><i class="fa fa-lock" aria-hidden="true"></i> ' +
                esc(t('blocked', 'Blocked')) + ' ' + nBlocked + '</button>';
        }
        if (S.unifi && S.unifi.ok && S.unifi.enabled) {
            var ssidSeen = {};
            Object.keys(S.devices).forEach(function (m) {
                var u = S.devices[m].unifi;
                if (u && u.essid) {
                    ssidSeen[u.essid] = true;
                }
            });
            var ssids = Object.keys(ssidSeen).sort();
            if (S.ssidFilter && !ssidSeen[S.ssidFilter]) {
                S.ssidFilter = '';
            }
            ssids.forEach(function (s) {
                var on = S.ssidFilter === s;
                html += '<button type="button" data-ssid="' + esc(s) + '" class="usn-ssid-pill' + (on ? ' is-active' : '') +
                    '" aria-pressed="' + on + '"><i class="fa fa-wifi" aria-hidden="true"></i> ' + esc(s) + '</button>';
            });
        } else {
            S.ssidFilter = '';
        }
        [['wifi', 'Wi-Fi'], ['2g', '2.4 GHz'], ['weak', 'Weak <-70'], ['unknown', 'Unknown']].forEach(function (pr) {
            if ((pr[0] === 'wifi' || pr[0] === '2g' || pr[0] === 'weak') && !(S.unifi && S.unifi.ok && S.unifi.enabled)) {
                return;
            }
            var on = S.presetFilter === pr[0];
            html += '<button type="button" data-preset="' + pr[0] + '" class="usn-preset-pill' + (on ? ' is-active' : '') +
                '" aria-pressed="' + on + '">' + esc(pr[1]) + '</button>';
        });
        setHtml(box, html);
    }

    function blockedCount() {
        return Object.keys(S.blocked).filter(function (m) { return S.blocked[m]; }).length;
    }

    function renderStats() {
        var box = root.querySelector('[data-usn="stats-tiles"]');
        if (!box) {
            return;
        }
        var macs = Object.keys(S.devices);
        var online = macs.filter(function (m) { return S.devices[m].online; }).length;
        var lans = S.interfaces.filter(function (i) { return !i.uplink; });
        var gwOk = S.gateways.filter(function (g) {
            var s = String(g.status || '').toLowerCase();
            return s === 'none' || s === 'online';
        }).length;
        setHtml(box,
            stat('fa-laptop', t('devices', 'Devices'), online + ' <small>' + esc(t('online', 'online').toLowerCase()) + '</small>',
                (macs.length - online) + ' ' + esc(t('offline', 'offline').toLowerCase()) +
                (blockedCount() ? ' · <span class="usn-stat-blocked"><i class="fa fa-lock" aria-hidden="true"></i> ' + blockedCount() + ' ' +
                    esc(t('blocked', 'Blocked').toLowerCase()) + '</span>' : '')) +
            stat('fa-sitemap', t('networks', 'Networks'), String(lans.length),
                lans.map(function (i) { return esc(i.name); }).join(' · ')) +
            (S.inet !== false ? '' : stat('fa-globe', t('gateways', 'Gateways'), S.gateways.length ? (gwOk + ' <small>/ ' + S.gateways.length + '</small>') : '&mdash;',
                S.gateways.map(function (g) { return esc(g.name); }).join(' · ')) +
            stat('fa-gauge-high', t('traffic', 'Traffic'), '<span data-usn-total>&mdash;</span>',
                '<i class="fa fa-arrow-down"></i> / <i class="fa fa-arrow-up"></i>' +
                (S.updated ? ' · ' + esc(t('updated', 'Updated')) + ' ' + esc(S.updated.toLocaleTimeString()) : ''), 'usn-stat-traffic')));
        updateRates();
    }


    /* ------------------------------------------------------------ Internet strip
     * The top of the map: how the Internet is doing (the same grade as the dashboard's
     * Internet card), the live speed with a small moving graph, and the day: data, peak,
     * uptime and last reboot, connections, blocked, outages. From /api/unisense/internet/
     * status (every 30 s) and the core's interface counters (every 2 s, speedgraph.js).
     * Without that API (an older install, no privilege) the old Gateways and Traffic
     * tiles stay.
     */
    function inetHtml() {
        var fact = function (k, icon, name, href) {
            return '<a class="usn-fact" data-usn-i="' + k + '" href="' + href + '"><i class="fa ' + icon + '" aria-hidden="true"></i>' +
                '<span><small>' + esc(name) + '</small><b>&ndash;</b></span></a>';
        };
        return '<section class="usn-inet is-unknown" data-usn="inet" aria-label="' + esc(t('internet', 'Internet')) + '">' +
            '<a class="usn-inet-health" href="/ui/routing/configuration"><span class="usn-inet-orb"><i class="fa fa-globe" aria-hidden="true"></i></span>' +
            '<span class="usn-inet-word"><small>' + esc(t('internet', 'Internet')) + '</small><b data-usn-i="grade">&hellip;</b><em data-usn-i="sub"></em></span></a>' +
            '<div class="usn-inet-live"><div class="usn-inet-rates">' +
            '<span class="is-dl"><i class="fa fa-arrow-down" aria-hidden="true"></i><b data-usn-i="rx">&ndash;</b></span>' +
            '<span class="is-ul"><i class="fa fa-arrow-up" aria-hidden="true"></i><b data-usn-i="tx">&ndash;</b></span></div>' +
            '<canvas class="usn-inet-spark" aria-hidden="true"></canvas></div>' +
            '<div class="usn-inet-facts">' +
            fact('today', 'fa-cloud-arrow-down', t('data24', 'Data, 24 h'), '/ui/diagnostics/systemhealth') +
            fact('alltime', 'fa-database', t('allTime', 'All time'), '/ui/diagnostics/systemhealth') +
            fact('peak', 'fa-bolt', t('peak', 'Peak'), '/ui/diagnostics/systemhealth') +
            fact('latency', 'fa-stopwatch', t('latency', 'Latency'), '/ui/routing/configuration') +
            fact('uptime', 'fa-power-off', t('uptime', 'Uptime'), '/ui/core/dashboard') +
            fact('states', 'fa-arrow-right-arrow-left', t('connections', 'Connections'), '/ui/diagnostics/firewall/states') +
            fact('blocked', 'fa-shield-halved', t('blocked24', 'Blocked, 24 h'), '/ui/diagnostics/firewall/log') +
            fact('outages', 'fa-plug-circle-xmark', t('outages', 'Outages, 24 h'), '/ui/diagnostics/systemhealth') +
            '</div></section>';
    }

    var inet = { graph: null, stop: null, key: '', shown: {}, timer: null };

    function inetStart() {
        var U = window.UniSenseSpeed;
        var el = root.querySelector('[data-usn="inet"]');
        if (!el || inet.timer) {
            return;
        }
        var pull = function () {
            if (document.hidden) {
                return;
            }
            fetchJson('/api/unisense/internet/status').then(function (d) {
                if (!d || !d.ok) {
                    if (S.inet !== false) {
                        S.inet = false;
                        el.hidden = true;
                        renderStats();
                    }
                    return;
                }
                var back = S.inet === false;
                S.inet = d;
                el.hidden = false;
                if (back) {
                    renderStats();
                }
                inetPaint(d);
                if (U && !inet.graph) {
                    var c = el.querySelector('canvas');
                    inet.graph = new U.Graph(c, { labels: false, window: 60000 });
                    inet.stop = U.poll(function () { return inet.key; }, function (tm, rx, tx) {
                        inet.graph.push(tm, rx, tx);
                        inetTween('rx', rx);
                        inetTween('tx', tx);
                        el.classList.add('is-live');
                    });
                }
            });
        };
        pull();
        inet.timer = setInterval(pull, 30000);
        document.addEventListener('visibilitychange', function () {
            if (!document.hidden) {
                pull();
            }
        });
    }

    function inetTween(k, to) {
        var U = window.UniSenseSpeed;
        var b = root.querySelector('[data-usn-i="' + k + '"]');
        if (!b || !U) {
            return;
        }
        var from = inet.shown[k] || 0;
        inet.shown[k] = to;
        if (reduceMotion() || document.hidden) {
            b.textContent = U.fmtBits(to);
            return;
        }
        var t0 = performance.now();
        var step = function (now) {
            var u = Math.min(1, (now - t0) / 700);
            var e = 1 - Math.pow(1 - u, 3);
            b.textContent = U.fmtBits(from + (to - from) * e);
            if (u < 1 && inet.shown[k] === to) {
                requestAnimationFrame(step);
            }
        };
        requestAnimationFrame(step);
    }

    function inetPaint(d) {
        var U = window.UniSenseSpeed || { fmtBytes: String, fmtBits: String, fmtDur: String };
        var el = root.querySelector('[data-usn="inet"]');
        var q = function (k) { return el.querySelector('[data-usn-i="' + k + '"]'); };
        var setFact = function (k, val, title, cls) {
            var a = q(k);
            if (!a) {
                return;
            }
            a.querySelector('b').textContent = val;
            a.title = title || '';
            a.classList.remove('is-ok', 'is-warn', 'is-crit');
            if (cls) {
                a.classList.add(cls);
            }
        };
        var h = d.health || {}, day = d.day || {}, wan = d.wan || {}, fw = d.firewall || {}, sys = d.system || {};
        inet.key = wan.if || '';
        var grade = h.grade || 'unknown';
        ['excellent', 'good', 'online', 'unstable', 'down', 'unknown'].forEach(function (g) { el.classList.toggle('is-' + g, g === grade); });
        var words = { excellent: t('gExcellent', 'Excellent'), good: t('gGood', 'Good'), online: t('gOnline', 'Online'), unstable: t('gUnstable', 'Unstable'), down: t('gDown', 'Down') };
        q('grade').textContent = words[grade] || t('checking', 'Checking…');
        var sub = [wan.name || wan.dev || ''];
        if (h.delay !== null && h.delay !== undefined) {
            sub.push(h.delay + ' ms');
        }
        if (h.loss !== null && h.loss !== undefined) {
            sub.push(h.loss + '% ' + t('lossShort', 'loss'));
        }
        q('sub').textContent = sub.filter(Boolean).join(' · ');
        /* down is the figure, up sits by the label: both fit a quarter of the strip */
        var upBy = function (k, name, tx) {
            var a = q(k);
            if (a) {
                a.querySelector('small').textContent = name + (tx === null ? '' : ' · ↑ ' + U.fmtBytes(tx));
            }
        };
        setFact('today', '↓ ' + U.fmtBytes(day.rx), t('data24Tip', 'Downloaded and uploaded in the last 24 hours'));
        upBy('today', t('data24', 'Data, 24 h'), day.tx || 0);
        var tot = d.total;
        if (tot) {
            var since = tot.since ? new Date(tot.since * 1000).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : '';
            upBy('alltime', t('allTime', 'All time'), tot.tx);
            setFact('alltime', '↓ ' + U.fmtBytes(tot.rx),
                (tot.source === 'history' ? t('allTimeHistory', 'Since %s, from Reporting › Health history') : t('allTimeOwn', 'Since %s, counted by UniSense')).replace('%s', since));
        } else {
            setFact('alltime', '–', t('allTimeSoon', 'Starts with the next sample'));
        }
        var dly = day.delay_avg;
        setFact('latency', dly !== null && dly !== undefined ? dly + ' ms' : '–',
            dly !== null && dly !== undefined ? t('avg24', 'Average, last 24 hours') : (wan.monitored === false ? t('turnOnMonitor', 'Turn on gateway monitoring') : ''));
        var pk = day.peak_rx || {};
        setFact('peak', U.fmtBits(pk.bps), pk.t ? t('peakAt', 'Busiest minute') + ': ' + new Date(pk.t * 1000).toLocaleString() : '');
        setFact('uptime', sys.uptime ? U.fmtDur(sys.uptime) : '–', sys.boot ? t('lastReboot', 'Last reboot') + ': ' + new Date(sys.boot * 1000).toLocaleString() : '');
        var pct = fw.limit ? fw.states / fw.limit * 100 : 0;
        setFact('states', fw.states !== null && fw.states !== undefined ? Number(fw.states).toLocaleString() : '–',
            fw.limit ? (pct < 0.1 ? '<0.1' : pct.toFixed(1)) + '% ' + t('ofLimit', 'of the limit') + ' · ' + (fw.new_per_s || 0) + ' ' + t('newPerS', 'new / s') : '');
        setFact('blocked', Number(fw.blocked_24h || 0).toLocaleString(), t('blockedTip', 'Packets the firewall blocked in the last 24 hours'));
        var outs = Array.isArray(day.outages) ? day.outages : [];
        setFact('outages', String(outs.length), outs.length ? U.fmtDur(day.outage_secs) + ' ' + t('offline', 'offline').toLowerCase() : t('noOutage', 'Always online'),
            outs.length ? 'is-crit' : 'is-ok');
    }

    function stat(icon, title, value, sub, cls) {
        return '<div class="usn-stat' + (cls ? ' ' + cls : '') + '"><div class="usn-stat-icon"><i class="fa ' + icon + '" aria-hidden="true"></i></div>' +
            '<div class="usn-stat-body"><div class="usn-stat-title">' + esc(title) +
            (cls === 'usn-stat-traffic' ? '<span class="usn-live-dot" aria-hidden="true"></span>' : '') + '</div>' +
            '<div class="usn-stat-value">' + value + '</div><div class="usn-stat-sub">' + (sub || '&nbsp;') + '</div></div></div>';
    }

    /*
     * Connectors are small SVGs laid over the board, one per link, each on its
     * own compositor layer so a moving link repaints only its own few pixels:
     *   Internet -> firewall, firewall -> each network card (a curve), and
     *   network card -> its device lane.
     * Live data flow is a "string" of dots along each link: download dots
     * (accent) travel towards the devices, upload dots (green) travel back.
     * The dots move by animating stroke-dashoffset with the Web Animations
     * API; the traffic rate sets the speed through updatePlaybackRate(), so a
     * speed change never makes the string jump. Idle links stay a plain line.
     */
    var DOT_GAP = 30;          /* px from streak to streak along a lane (dash + gap in the CSS) */
    var LANE = 2.6;            /* px from the centre line to each lane */

    function flowSpeed(bps) {
        if (!(bps > 8000)) {
            return 0;
        }
        /* 10 kbit/s ~0.75x, 1 Mbit/s ~2.25x, 100 Mbit/s ~3.75x */
        return Math.max(0.5, Math.min(4, Math.log10(bps / 1000) * 0.75));
    }

    function reduceMotion() {
        try {
            return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        } catch (e) {
            return false;
        }
    }

    /* fwd: dots travel along the path (towards the devices) or back */
    function drivePath(path, bps, fwd) {
        var speed = S.live ? flowSpeed(bps) : 0;
        path.classList.toggle('is-on', speed > 0);
        if (reduceMotion() || typeof path.animate !== 'function') {
            return;
        }
        if (!path.__usnAnim) {
            var off = fwd ? [0, -DOT_GAP] : [0, DOT_GAP];
            path.__usnAnim = path.animate([{ strokeDashoffset: off[0] }, { strokeDashoffset: off[1] }],
                { duration: 520, iterations: Infinity });
            path.__usnAnim.pause();
        }
        var a = path.__usnAnim;
        if (speed > 0) {
            if (typeof a.updatePlaybackRate === 'function') {
                a.updatePlaybackRate(speed);
            } else {
                a.playbackRate = speed;
            }
            if (a.playState !== 'running') {
                a.play();
            }
        } else if (a.playState === 'running') {
            a.pause();
        }
    }

    function updateFlows(total, perNet, other) {
        root.querySelectorAll('[data-usn-wire]').forEach(function (w) {
            var key = w.getAttribute('data-usn-wire');
            var r = key === 'other' ? other :
                key.indexOf('dev:') === 0 ? treeRate(key.slice(4)) :
                    key.indexOf('net:') === 0 ? (perNet[key.slice(4)] || { in: 0, out: 0 }) : total;
            var p = w.querySelectorAll('.usn-link-flow');
            if (p.length === 2) {
                drivePath(p[0], r.in, true);
                drivePath(p[1], r.out, false);
            }
            w.classList.toggle('is-busy', !!S.live && (r.in + r.out) > 8000 && !w.classList.contains('is-blocked'));
        });
    }

    /* a polyline shifted sideways by off px (left of the direction of travel) */
    function poly(pts, off) {
        var out = [];
        for (var i = 0; i < pts.length; i++) {
            var a = pts[Math.max(0, i - 1)], b = pts[Math.min(pts.length - 1, i + 1)];
            var dx = b[0] - a[0], dy = b[1] - a[1];
            var len = Math.sqrt(dx * dx + dy * dy) || 1;
            out.push((i ? 'L' : 'M') + (pts[i][0] - dy / len * off).toFixed(1) + ' ' + (pts[i][1] + dx / len * off).toFixed(1));
        }
        return out.join('');
    }

    function animClass(mac) {
        var a = S.anim[mac];
        if (!a) {
            return '';
        }
        if (Date.now() - a.t > 1600) {
            delete S.anim[mac];
            return '';
        }
        return a.kind === 'cut' ? ' is-cutting' : ' is-joining';
    }

    function lockButton(d, blocked) {
        if (!S.canBlock) {
            return '';
        }
        var mine = d.mac === S.self;
        var what = blocked ? t('allow', 'Allow') : t('block', 'Block');
        var title = mine && !blocked ? t('selfDevice', 'This is the device you are using') : what + ' ' + label(d);
        return '<button type="button" class="usn-lock" data-usn-block="' + esc(d.mac) + '" aria-pressed="' + blocked + '"' +
            (mine && !blocked ? ' disabled' : '') + ' title="' + esc(title) + '" aria-label="' + esc(title) + '">' +
            '<i class="fa ' + (blocked ? 'fa-lock' : 'fa-lock-open') + '" aria-hidden="true"></i></button>';
    }

    /* the row at the bottom of a device: Internet data in the last 24 hours and all time */
    function useHtml(mac) {
        if (!S.usage) {
            return '';
        }
        var u = S.usage[mac] || { day: [0, 0], all: [0, 0] };
        var cell = function (cls, name, v, tip) {
            return '<span class="usn-use ' + cls + '" title="' + esc(tip) + '"><em>' + esc(name) + '</em>' +
                '<span class="usn-use-dl">↓' + esc(fmtBytesShort(v[0])) + '</span><span class="usn-use-ul">↑' + esc(fmtBytesShort(v[1])) + '</span></span>';
        };
        var since = u.first || S.usageSince;
        return cell('is-day', t('use24', '24 h'), u.day || [0, 0], t('use24Tip', 'Internet data, the last 24 hours') + ': ↓ ' + fmtBytesLong((u.day || [])[0]) + '  ↑ ' + fmtBytesLong((u.day || [])[1])) +
            cell('is-all', t('useAll', 'All'), u.all || [0, 0], t('useAllTip', 'Internet data since') + ' ' +
                (since ? new Date(since * 1000).toLocaleDateString() : '') + ': ↓ ' + fmtBytesLong((u.all || [])[0]) + '  ↑ ' + fmtBytesLong((u.all || [])[1]));
    }

    function apSaucerSvg(d) {
        var locating = !!(d.unifi && d.unifi.locating);
        var cls = 'usn-ap-art' + (d.online ? ' is-on' : '') + (locating ? ' is-locating' : '');
        return '<svg class="' + cls + '" viewBox="0 0 36 36" aria-hidden="true" focusable="false">' +
            '<circle class="usn-ap-shell" cx="18" cy="18" r="15"/>' +
            '<circle class="usn-ap-ring" cx="18" cy="18" r="9.5"/>' +
            '<circle class="usn-ap-center" cx="18" cy="18" r="3.5"/>' +
            '</svg>';
    }

    function wifiSigClass(sig) {
        var n = +sig;
        if (!n || !isFinite(n)) {
            return '';
        }
        return n >= -60 ? 'good' : n >= -72 ? 'fair' : 'weak';
    }

    function tile(d, up, pos, fold) {
        var k = iconKey(d);
        var blocked = !!S.blocked[d.mac];
        var netName = '';
        if (S.netOnCard) {
            var ifc = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
            netName = ifc ? ifc.name : t('upstream', 'Other');
        }
        var metaParts = [netName, d.ips[0] || '', d.vendor || ''];
        if (d.unifi && d.unifi.kind === 'ap') {
            if (d.unifi.clients) {
                metaParts.push(d.unifi.clients + ' ' + (d.unifi.clients === 1 ? 'client' : 'clients'));
            }
            if (Array.isArray(d.unifi.ssids) && d.unifi.ssids.length) {
                metaParts.push(d.unifi.ssids.slice(0, 2).join(', '));
            }
        } else if (d.unifi && d.unifi.link === 'wifi') {
            if (d.unifi.band) {
                metaParts.push(d.unifi.band);
            }
            if (d.unifi.signal) {
                metaParts.push(d.unifi.signal + ' dBm');
            }
            if (d.unifi.essid && (!up || S.netOnCard)) {
                metaParts.push(d.unifi.essid);
            }
        } else if (d.unifi && d.unifi.sw_port) {
            metaParts.push('Port ' + d.unifi.sw_port);
        }
        var meta = metaParts.filter(Boolean).map(esc).join(' · ');
        var useApSvg = !!(d.unifi && d.unifi.kind === 'ap' && k === 'ap');
        var iconHtml = useApSvg ? apSaucerSvg(d) : '<i class="fa ' + ICONS[k] + '" aria-hidden="true"></i>';
        return '<div class="usn-tile' + (d.online ? '' : ' is-offline') + (blocked ? ' is-blocked' : '') +
            (d.mac in S.pending ? ' is-pending' : '') + (S.selected === d.mac ? ' is-selected' : '') + animClass(d.mac) +
            '" data-mac="' + esc(d.mac) + '" data-usn-up="' + esc(up || '') + '"' + (pos ? ' style="' + pos + '"' : '') +
            ' role="button" tabindex="0" aria-haspopup="dialog"' +
            ' title="' + esc(label(d)) + '">' +
            '<span class="usn-tile-icon' + (useApSvg ? ' is-ap-svg' : '') + '">' + iconHtml + '</span>' +
            '<span class="usn-tile-text"><span class="usn-tile-name"><span class="usn-tile-label">' + esc(label(d)) + '</span>' +
            '<span class="usn-live-ind' + (d.online ? ' is-on' : '') + '" role="img" aria-label="' +
            esc(d.online ? t('online', 'Online') : t('offline', 'Offline')) + '">' +
            (d.online && !blocked ? '<span class="usn-ripple" aria-hidden="true"></span>' : '') +
            '<span class="usn-dot' + (d.online && !blocked ? ' is-on' : '') + '"></span></span>' +
            (blocked ? '<span class="usn-blocked-tag"><i class="fa fa-lock" aria-hidden="true"></i>' + esc(t('blocked', 'Blocked')) + '</span>' : '') +
            '</span>' +
            '<span class="usn-tile-meta">' + (blocked ? esc(d.ips[0] || d.mac) : (meta || esc(d.mac))) + '</span></span>' +
            '<span class="usn-tile-rate"></span>' + lockButton(d, blocked) + (fold || '') +
            (S.usage ? '<span class="usn-tile-use">' + useHtml(d.mac) + '</span>' : '') +
            '</div>';
    }

    /* ---------------------------------------------------------- the map
     * One chain, read left to right: Internet (your WAN, its public address) -> the firewall
     * (your networks' gateway) -> its devices; a device connected through another one (an
     * access point, a switch: "Connected via", set in its panel) hangs off that one. Every
     * device has its own wire. With devices on more than one network they come in groups,
     * each under a small heading. Drawn on a plain canvas that pans (drag) and zooms (wheel,
     * pinch, buttons), so a big network still has room; phones get a vertical tree instead.
     */
    var NODE_W = 236, NODE_H = 66, COL = 312, ROW = 86, HEAD = 0.62, PAD = 28;
    /* the two drawn devices: a label on top, the drawing under it */
    var HW_HEAD = 54, GW_W = 196, GW_H = HW_HEAD + 80, FW_W = 240, FW_H = HW_HEAD + 90;
    var LANE_GAP = 9;          /* px between the cables running under the firewall */
    var ZOOM_MIN = 0.3, ZOOM_MAX = 2;

    function parentOf(mac) {
        var l = S.labels[mac];
        if (l && l.parent && l.parent !== mac) {
            return l.parent;
        }
        var d = S.devices[mac];
        if (d && d.unifi && d.unifi.parent && d.unifi.parent !== mac) {
            return d.unifi.parent;
        }
        return '';
    }

    /* the devices under mac, all the way down (from saved + UniFi links, whatever is shown) */
    function descendants(mac) {
        var out = {};
        var all = {};
        Object.keys(S.labels).forEach(function (k) { all[k] = true; });
        Object.keys(S.devices).forEach(function (k) { all[k] = true; });
        var walk = function (m) {
            Object.keys(all).forEach(function (c) {
                if (parentOf(c) === m && !out[c] && c !== mac) {
                    out[c] = true;
                    walk(c);
                }
            });
        };
        walk(mac);
        return out;
    }

    function ancestors(mac) {
        var out = {};
        var m = parentOf(mac);
        while (m && !out[m] && m !== mac) {
            out[m] = true;
            m = parentOf(m);
        }
        return out;
    }

    /* cable | wifi | net ("through the network": the firewall cannot see how) */
    function autoLink(up) {
        var k = up && S.devices[up] ? iconKey(S.devices[up]) : '';
        return k === 'ap' ? 'wifi' : k === 'switch' ? 'cable' : 'net';
    }

    function linkType(mac, up) {
        var l = mac ? S.labels[mac] : null;
        if (l && (l.link === 'cable' || l.link === 'wifi')) {
            return l.link;
        }
        var d = mac ? S.devices[mac] : null;
        if (d && d.unifi && (d.unifi.link === 'cable' || d.unifi.link === 'wifi')) {
            if (up || d.unifi.link === 'wifi') {
                return d.unifi.link;
            }
        }
        if (!up && mac && isOwnCable(mac)) {
            return 'cable';
        }
        return autoLink(up);
    }

    var LINK_NAMES = { cable: 'Cable', wifi: 'Wi-Fi', net: 'Through the network' };

    /* ------------------------------------------------ the firewall's ports */
    function portByName(name) {
        return S.ports.filter(function (p) { return p.name === name; })[0] || null;
    }

    /* the port a device's cable is in, and how we know: set (by you), learned (the bridge
       saw it there) or network (its network runs over only that port); null: not known */
    function portOf(mac) {
        var d = S.devices[mac];
        if (!d || !S.ports.length) {
            return null;
        }
        var l = S.labels[mac];
        if (l && l.port && portByName(l.port)) {
            return { p: portByName(l.port), how: 'set' };
        }
        return detectedPort(d);
    }

    function detectedPort(d) {
        if (S.portMacs[d.mac] && portByName(S.portMacs[d.mac])) {
            return { p: portByName(S.portMacs[d.mac]), how: 'learned' };
        }
        var ifc = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
        if (ifc && ifc.device) {
            var hit = S.ports.filter(function (p) { return p.carries.indexOf(ifc.device) !== -1; });
            if (hit.length === 1) {               // a bridge over several ports: can't tell which
                return { p: hit[0], how: 'network' };
            }
        }
        return null;
    }

    /* one socket, one cable: a device is drawn as a cable when you said which port it is in,
       or when it is the only one found on its port. Several on one port (a switch, the access
       point's Wi-Fi clients) stay "through the network" until you tell. */
    function isOwnCable(mac) {
        var po = portOf(mac);
        if (!po) {
            return false;
        }
        if (po.how === 'set') {
            return true;
        }
        var n = 0;
        Object.keys(S.devices).forEach(function (m) {
            if (!(parentOf(m) && S.devices[parentOf(m)])) {
                var x = portOf(m);
                if (x && x.p === po.p) {
                    n += 1;
                }
            }
        });
        return n === 1;
    }

    /* the port your Internet comes in on */
    function wanPort() {
        var devs = S.interfaces.filter(function (i) { return i.uplink && i.device; }).map(function (i) { return i.device; });
        return S.ports.filter(function (p) {
            return p.carries.some(function (c) { return devs.indexOf(c) !== -1; });
        })[0] || null;
    }

    function portIndex(p) {
        return S.ports.indexOf(p);
    }

    function portTitle(p) {
        var on = p.up ? t('portUp', 'connected') : t('portDown', 'no cable');
        return p.label + ' · ' + p.name + ' · ' + on + (p.speed ? ' · ' + speedText(p.speed) : '');
    }

    function speedText(sp) {
        var m = /^(\d+)(G)?base/i.exec(sp);
        if (!m) {
            return sp;
        }
        var mb = +m[1] * (m[2] ? 1000 : 1);
        return mb >= 1000 ? (mb / 1000) + ' Gb/s' : mb + ' Mb/s';
    }

    function sortDevices(list) {
        return list.sort(function (a, b) {
            if (a.online !== b.online) {
                return a.online ? -1 : 1;
            }
            return ipSortKey(a.ips[0]) - ipSortKey(b.ips[0]) || label(a).localeCompare(label(b));
        });
    }

    /* the devices of one network (in order) -> their tree; S.kids gets who hangs off whom */
    function deviceNodes(list) {
        var shown = {};
        list.forEach(function (d) { shown[d.mac] = true; });
        var up = {};
        list.forEach(function (d) {
            var p = parentOf(d.mac);
            up[d.mac] = p && shown[p] ? p : '';     // its parent is hidden (search, filter): from the network
        });
        list.forEach(function (d) {                   // a loop of links: cut it here
            var seen = {};
            var m = d.mac;
            while (up[m]) {
                if (seen[m]) {
                    up[d.mac] = '';
                    break;
                }
                seen[m] = true;
                m = up[m];
            }
        });
        list.forEach(function (d) {
            if (up[d.mac]) {
                (S.kids[up[d.mac]] = S.kids[up[d.mac]] || []).push(d.mac);
            }
        });
        var node = function (d) {
            return {
                id: 'dev:' + d.mac, kind: 'dev', d: d, up: up[d.mac], link: linkType(d.mac, up[d.mac]),
                kids: (S.kids[d.mac] || []).map(function (m) { return node(S.devices[m]); })
            };
        };
        return list.filter(function (d) { return !up[d.mac]; }).map(node);
    }

    /* a device's wire carries its own traffic and everything connected through it */
    function treeRate(mac, seen) {
        seen = seen || {};
        if (seen[mac] || !S.devices[mac]) {
            return { in: 0, out: 0 };
        }
        seen[mac] = true;
        var r = deviceRate(S.devices[mac]);
        (S.kids[mac] || []).forEach(function (k) {
            var x = treeRate(k, seen);
            r.in += x.in;
            r.out += x.out;
        });
        return r;
    }

    /* phones (and small touch screens): the vertical tree */
    function isMobile() {
        try {
            return window.matchMedia('(max-width: 767px)').matches ||
                window.matchMedia('(pointer: coarse) and (max-width: 1024px)').matches;
        } catch (e) {
            return false;
        }
    }

    function buildTree() {
        S.kids = {};
        var macs = Object.keys(S.devices).filter(function (m) { return matches(S.devices[m]); });
        var lanSet = {};
        S.interfaces.forEach(function (i) {
            if (!i.uplink) {
                lanSet[i.id] = true;
            }
        });
        /* only networks with devices to show: an empty bridge port draws nothing */
        var groups = S.interfaces.filter(function (i) {
            return !i.uplink && (S.filter === 'all' || S.filter === 'blocked' || i.id === S.filter);
        }).map(function (n) {
            var all = Object.keys(S.devices).filter(function (m) { return S.devices[m].ifid === n.id; });
            var list = sortDevices(macs.filter(function (m) { return S.devices[m].ifid === n.id; }).map(function (m) { return S.devices[m]; }));
            return { id: 'net:' + n.id, net: n, online: all.filter(function (m) { return S.devices[m].online; }).length,
                total: all.length, kids: deviceNodes(list) };
        }).filter(function (g) { return g.kids.length; });
        /* devices on an uplink (e.g. the ISP router) or on no known network */
        var unassigned = macs.filter(function (m) { return !lanSet[S.devices[m].ifid]; });
        if (unassigned.length && (S.filter === 'all' || S.filter === 'blocked')) {
            groups.push({ id: 'other', net: null, online: unassigned.length, total: unassigned.length,
                kids: deviceNodes(sortDevices(unassigned.map(function (m) { return S.devices[m]; }))) });
        }
        /* Group by AP (across VLANs) when enabled and UniFi is active */
        var unifiOn = !!(S.unifi && S.unifi.ok && S.unifi.enabled);
        if (S.groupByRoom) {
            S.netOnCard = true;
            S.kids = {};
            var byRoom = {};
            sortDevices(macs.map(function (m) { return S.devices[m]; })).forEach(function (d) {
                var rm = (S.labels[d.mac] && S.labels[d.mac].room) ? S.labels[d.mac].room : 'Unassigned';
                (byRoom[rm] = byRoom[rm] || []).push(d);
            });
            var rKeys = Object.keys(byRoom).sort(function (a, b) {
                if (a === 'Unassigned') { return 1; }
                if (b === 'Unassigned') { return -1; }
                return a.localeCompare(b);
            });
            if (rKeys.length) {
                groups = rKeys.map(function (rm) {
                    var rlist = byRoom[rm];
                    return {
                        id: 'room:' + rm,
                        net: { id: 'room-' + rm, name: rm, addr4: '' },
                        online: rlist.filter(function (d) { return d.online; }).length,
                        total: rlist.length,
                        kids: deviceNodes(rlist)
                    };
                });
            }
        } else if (S.groupByAp && unifiOn) {
            S.netOnCard = true;
            S.kids = {};
            var allList = sortDevices(macs.map(function (m) { return S.devices[m]; }));
            var rootNodes = deviceNodes(allList);
            var apGroups = [];
            var direct = [];
            rootNodes.forEach(function (rn) {
                var ik = iconKey(rn.d);
                if (ik === 'ap' || ik === 'switch' || rn.kids.length) {
                    var cnt = 1 + countAll(rn);
                    var onCnt = (rn.d.online ? 1 : 0) + (S.kids[rn.d.mac] || []).filter(function (km) { return S.devices[km] && S.devices[km].online; }).length;
                    apGroups.push({
                        id: 'ap:' + rn.d.mac,
                        net: { id: 'ap-' + rn.d.mac, name: label(rn.d), addr4: (rn.d.unifi && rn.d.unifi.ssids && rn.d.unifi.ssids.join(', ')) || rn.d.ips[0] || '' },
                        online: onCnt, total: cnt, kids: [rn]
                    });
                } else {
                    direct.push(rn);
                }
            });
            if (direct.length) {
                apGroups.push({
                    id: 'direct',
                    net: { id: 'direct', name: 'Wired / Direct', addr4: '' },
                    online: direct.filter(function (n) { return n.d.online; }).length,
                    total: direct.length,
                    kids: direct
                });
            }
            if (apGroups.length) {
                groups = apGroups;
            }
        } else {
            /* one list instead of groups: resolve parents across all networks (so APs/switches connect cross-VLAN) */
            S.netOnCard = !S.group && groups.length > 1;
            if (!S.group && groups.length > 1) {
                S.kids = {};
                var allDevs = sortDevices(macs.map(function (m) { return S.devices[m]; }));
                var flat = deviceNodes(allDevs);
                var online = 0, total = 0;
                groups.forEach(function (g) {
                    online += g.online;
                    total += g.total;
                });
                groups = [{ id: 'all', net: null, online: online, total: total, kids: flat, nets: groups }];
            }
        }
        /* cables never cross: devices in the order of their sockets (ETH0 sits rightmost, so
           its cables take the top lanes), the rest after them in their own order */
        groups.forEach(function (g) {
            g.kids = g.kids.map(function (k, i) {
                var po = portOf(k.d.mac);
                return { k: k, i: i, p: po ? portIndex(po.p) : 9999 };
            }).sort(function (a, b) { return a.p - b.p || a.i - b.i; }).map(function (x) { return x.k; });
        });
        var fw = { id: 'fw', kind: 'fw', link: 'cable', groups: groups, kids: [] };
        groups.forEach(function (g) { fw.kids = fw.kids.concat(g.kids); });
        return { id: 'internet', kind: 'internet', kids: [fw] };
    }

    function countAll(n) {
        return n.kids.reduce(function (s, k) { return s + 1 + countAll(k); }, 0);
    }

    /* columns by depth; leaves one under the other; a parent in the middle of its children */
    /* columns by depth; leaves one under the other; a parent in the middle of its children;
       a heading above each group when there is more than one */
    function nodeSize(n) {
        return n.kind === 'internet' ? [GW_W, GW_H] : n.kind === 'fw' ? [FW_W, FW_H] : [NODE_W, NODE_H];
    }

    /* columns: the gateway, the firewall (wider, with room for its cables), then the devices */
    function colX(depth) {
        var dev = PAD + GW_W + 90 + FW_W + 120;
        return depth === 0 ? PAD : depth === 1 ? PAD + GW_W + 90 : dev + (depth - 2) * COL;
    }

    function layoutTree(top) {
        var slot = 0;
        var nodes = [];
        var links = [];
        var heads = [];
        var place = function (n, depth, parent) {
            n.x = colX(depth);
            var sz = nodeSize(n);
            n.w = sz[0];
            n.h = sz[1];
            nodes.push(n);
            if (parent) {
                links.push([parent, n]);
            }
            var open = n.kids.length && !(n.kind === 'dev' && S.collapsed[n.id]);
            if (open && n.groups && n.groups.length > 1) {
                n.groups.forEach(function (g, i) {
                    slot += HEAD + (i ? 0.25 : 0);
                    heads.push({ g: g, x: colX(depth + 1), y: PAD + slot * ROW - 22 });
                    g.kids.forEach(function (k) { place(k, depth + 1, n); });
                });
            } else if (open) {
                n.kids.forEach(function (k) { place(k, depth + 1, n); });
            }
            if (open) {
                var a = n.kids[0], b = n.kids[n.kids.length - 1];
                if (n.kind === 'internet') {
                    n.y = a.y + a.h - n.h;          // the two drawings stand on the same line
                } else {
                    n.y = (a.y + b.y + b.h) / 2 - n.h / 2;
                }
            } else {
                n.y = PAD + slot * ROW;
                slot += 1;
            }
            if (n.kind !== 'dev') {
                n.y = Math.max(PAD, n.y);
            }
        };
        place(top, 0, null);
        var w = 0, h = 0;
        nodes.forEach(function (n) {
            w = Math.max(w, n.x + n.w);
            h = Math.max(h, n.y + n.h + (n.kind === 'dev' ? 26 : 0) + (n.kind === 'fw' ? 24 : 0));
        });
        var L = { nodes: nodes, links: links, heads: heads, w: w + PAD, h: h + PAD };
        L.lanes = cableLanes(L);
        var fwn = nodes.filter(function (n) { return n.kind === 'fw'; })[0];
        if (fwn && L.lanes.depth) {
            L.h = Math.max(L.h, fwn.y + FW_H + 30 + L.lanes.depth * LANE_GAP + PAD);
        }
        return L;
    }

    /* every cable gets its own lane under the box, so no two ever share a line: the Internet's
       first (going left), then by socket from the right (ETH0 is rightmost), then top to bottom.
       Several cords from one socket leave it side by side, the top one on the right. */
    function cableLanes(L) {
        var fw = L.nodes.filter(function (n) { return n.kind === 'fw'; })[0];
        var lanes = { cables: {} };
        if (!fw || !S.ports.length) {
            return lanes;
        }
        var base = fw.y + FW_H + 14;
        var wan = wanPort();
        var rank = 0;
        if (wan) {
            lanes.wan = { y: base, p: wan };
            rank = 1;
        }
        var list = [];
        L.links.forEach(function (lk) {
            if (lk[0] === fw && lk[1].kind === 'dev') {
                var po = portOf(lk[1].d.mac);
                if (po) {
                    list.push({ n: lk[1], p: po.p });
                }
            }
        });
        list.sort(function (x, y) { return portIndex(x.p) - portIndex(y.p) || x.n.y - y.n.y; });
        var perPort = {};
        list.forEach(function (c) {
            (perPort[c.p.name] = perPort[c.p.name] || []).push(c);
        });
        list.forEach(function (c) {
            var mates = perPort[c.p.name];
            var j = mates.indexOf(c), m = mates.length;
            var g = portGeom(portIndex(c.p));
            var step = Math.min(3.4, (g.w - 8) / Math.max(1, m - 1));
            lanes.cables[c.n.d.mac] = { y: base + rank * LANE_GAP, jx: fw.x + fw.w + 16 + Math.min(rank, 12) * 8,
                dx: ((m - 1) / 2 - j) * step, p: c.p, color: AUTO_COLORS[(rank - (wan ? 1 : 0)) % AUTO_COLORS.length] };
            rank += 1;
        });
        lanes.depth = rank;
        return lanes;
    }

    function headHtml(h, style) {
        var g = h.g;
        var name = g.net ? g.net.name : t('upstream', 'Other');
        var sub = g.net ? (g.net.addr4 || g.net.addr6 || g.net.device || '') + (g.net.vlan ? ' · VLAN ' + g.net.vlan : '') : t('upstreamSub', 'outside your networks');
        return '<div class="usn-group-head" data-usn-group="' + esc(g.id) + '"' + (style ? ' style="' + style + '"' : '') + '>' +
            '<b>' + esc(name) + '</b><span>' + esc(sub) + '</span><span class="usn-n-count">' + g.online + '/' + g.total + '</span>' +
            (g.net ? '<span class="usn-n-rate" data-usn-net-rate="' + esc(g.net.id) + '"></span>' : '') + '</div>';
    }

    function wanText() {
        var wans = S.interfaces.filter(function (i) { return i.uplink; });
        return wans.map(function (u) { return u.name + ' · ' + (u.addr4 || u.addr6 || u.status); }).join(' · ');
    }

    /* the firewall is the gateway of your networks: their addresses, not the WAN's */
    function lanText(fw) {
        var nets = [];
        fw.groups.forEach(function (g) {
            (g.nets || [g]).forEach(function (x) {
                if (x.net) {
                    nets.push(x.net);
                }
            });
        });
        if (!nets.length) {
            nets = S.interfaces.filter(function (i) { return !i.uplink && (i.addr4 || i.addr6); });
        }
        if (nets.length === 1) {
            return nets[0].addr4 || nets[0].addr6 || nets[0].name;
        }
        return nets.map(function (n) { return n.name + ' ' + (n.addr4 || n.addr6 || ''); }).join(' · ');
    }

    function nodeHtml(n, style) {
        if (n.kind === 'dev') {
            return tile(n.d, n.up, style, foldButton(n));
        }
        var name, sub, extra = '', rate = '', art;
        if (n.kind === 'internet') {
            var gw = S.gateways[0];
            name = t('internet', 'Internet');
            sub = esc(wanText() || (gw ? gw.name : t('noGateway', 'no gateway'))) +
                (gw && gw.delay && gw.delay !== '~' ? ' · ' + esc(gw.delay) : '');
            extra = gw ? '<span class="usn-dot usn-gw-' + gwState(gw) + (gwState(gw) === 'ok' ? ' is-on' : '') + '" title="' +
                esc((gw.name || '') + ': ' + (gw.status_translated || gw.status || '')) + '"></span>' : '';
            art = gatewaySvg();
        } else {
            var sys = S.system || {};
            name = String(sys.name || '').trim() || 'OPNsense';
            sub = esc(lanText(n));
            rate = '<span class="usn-n-rate" data-usn-total-rate></span>';
            art = boxSvg();
        }
        return '<div class="usn-n usn-hw usn-n-' + n.kind + '" data-usn-node="' + esc(n.id) + '"' + (style ? ' style="' + style + '"' : '') + '>' +
            '<span class="usn-hw-head"><span class="usn-n-text"><b>' + esc(name) + extra + '</b><small>' + sub + '</small>' + rate + '</span></span>' +
            art + '</div>';
    }

    /* ------------------------------------------------ the drawn devices
     * Markup that never changes with the data (so its animations never restart);
     * state goes on as classes in updateHardware().
     */
    function gatewaySvg() {
        var vents = '';
        for (var i = 0; i < 6; i++) {
            vents += '<rect class="usn-gw-vent" x="' + (124 + i * 9) + '" y="44" width="4" height="18" rx="2"/>';
        }
        return '<svg class="usn-hw-art usn-gw-art" viewBox="0 0 196 80" aria-hidden="true" focusable="false">' +
            '<g class="usn-gw-waves"><path d="M17 9a9 9 0 0 0 0 13"/><path d="M12 5a15 15 0 0 0 0 21"/>' +
            '<path d="M179 9a9 9 0 0 1 0 13"/><path d="M184 5a15 15 0 0 1 0 21"/></g>' +
            '<rect class="usn-gw-ant" x="20" y="3" width="6" height="36" rx="3" transform="rotate(-6 23 39)"/>' +
            '<rect class="usn-gw-ant" x="170" y="3" width="6" height="36" rx="3" transform="rotate(6 173 39)"/>' +
            '<rect class="usn-gw-body" x="6" y="32" width="184" height="42" rx="13"/>' +
            '<rect class="usn-gw-lip" x="18" y="35" width="160" height="2" rx="1"/>' +
            '<circle class="usn-gw-led is-pwr" cx="30" cy="51" r="3.5"/>' +
            '<circle class="usn-gw-led is-net" cx="54" cy="51" r="3.5"/>' +
            '<circle class="usn-gw-led is-lan" cx="78" cy="51" r="3.5"/>' +
            '<text class="usn-hw-txt" x="30" y="66" text-anchor="middle">PWR</text>' +
            '<text class="usn-hw-txt" x="54" y="66" text-anchor="middle">NET</text>' +
            '<text class="usn-hw-txt" x="78" y="66" text-anchor="middle">LAN</text>' +
            vents + '<rect class="usn-hw-sock" x="184" y="52" width="8" height="10" rx="1.5"/></svg>';
    }

    /* the sockets as printed on a mini PC: the highest number on the left, ETH0 on the right */
    function portGeom(i) {
        var n = S.ports.length || 1;
        var pitch = Math.max(16, Math.min(40, 170 / n));
        var w = pitch - 6;
        var x = 12 + (n - 1 - i) * pitch;
        return { x: x, w: w, cx: x + w / 2, cy: 54 };
    }

    function boxSvg() {
        var fins = '';
        for (var fx = 12; fx <= 224; fx += 8) {
            if (fx < 104 || fx > 132) {
                fins += '<rect class="usn-fw-fin" x="' + fx + '" y="6" width="4" height="22" rx="1"/>';
            }
        }
        var wan = wanPort();
        var ports = S.ports.map(function (p, i) {
            var g = portGeom(i);
            var x = g.x.toFixed(1), w = g.w.toFixed(1);
            var sc = p === wan ? 'slate' : socketColor(p);
            return '<g class="usn-port' + (p === wan ? ' is-wan' : '') + '"' + (sc ? ' style="--usn-sock:' + CABLE_COLORS[sc] + '"' : '') + ' data-usn-port="' + esc(p.name) + '" tabindex="0" role="button" aria-label="' +
                esc(portTitle(p)) + '"><title>' + esc(portTitle(p) + (p === wan ? ' · WAN' : '')) + '</title>' +
                '<text class="usn-hw-txt usn-port-label" x="' + g.cx.toFixed(1) + '" y="41" text-anchor="middle">' + esc(p.label) + '</text>' +
                '<rect class="usn-port-hole" x="' + x + '" y="44" width="' + w + '" height="24" rx="2.5"/>' +
                '<rect class="usn-port-jack" x="' + (g.x + 3).toFixed(1) + '" y="48" width="' + (g.w - 6).toFixed(1) + '" height="11" rx="1"/>' +
                '<rect class="usn-port-cord" x="' + (g.cx - 2).toFixed(1) + '" y="64" width="4" height="26"/>' +
                '<rect class="usn-port-plug" x="' + (g.x + 3).toFixed(1) + '" y="47" width="' + (g.w - 6).toFixed(1) + '" height="18" rx="2"/>' +
                '<rect class="usn-port-link" x="' + (g.x + 2).toFixed(1) + '" y="63" width="5" height="3" rx="1"/>' +
                '<rect class="usn-port-act" x="' + (g.x + g.w - 7).toFixed(1) + '" y="63" width="5" height="3" rx="1"/></g>';
        }).join('');
        return '<svg class="usn-hw-art usn-fw-art" viewBox="0 0 240 90" aria-hidden="false" focusable="false">' +
            '<defs><clipPath id="usn-fw-fins"><rect x="8" y="4" width="224" height="26"/></clipPath></defs>' +
            '<rect class="usn-fw-top" x="3" y="2" width="234" height="32" rx="8"/>' + fins +
            '<rect class="usn-fw-ridge" x="106" y="2" width="28" height="30" rx="2"/>' +
            '<g clip-path="url(#usn-fw-fins)"><rect class="usn-fw-heat" x="-60" y="4" width="46" height="26"/></g>' +
            '<rect class="usn-fw-face" x="3" y="30" width="234" height="58" rx="8"/>' +
            '<rect class="usn-fw-seam" x="10" y="33" width="220" height="1.5" rx=".75"/>' + ports +
            '<circle class="usn-fw-led is-pwr" cx="196" cy="46" r="3"/>' +
            '<circle class="usn-fw-led is-disk" cx="196" cy="58" r="3"/>' +
            '<circle class="usn-fw-jack" cx="219" cy="52" r="8"/><circle class="usn-fw-jack-in" cx="219" cy="52" r="3"/>' +
            '<text class="usn-hw-txt" x="219" y="74" text-anchor="middle">DC-12V</text></svg>';
    }

    /* a port's socket on the map (world coordinates) */
    function socketAt(fw, p) {
        var g = portGeom(portIndex(p));
        return [fw.x + g.cx, fw.y + FW_H];        // where its cord leaves the box
    }

    /* lights: the gateway's from its status, each port's from what is plugged in and its traffic */
    function updateHardware() {
        var gw = root.querySelector('[data-usn-node="internet"]');
        if (gw) {
            var best = S.gateways.map(gwState).sort(function (a, b) {
                return ['ok', 'warn', 'crit'].indexOf(a) - ['ok', 'warn', 'crit'].indexOf(b);
            })[0] || 'crit';
            ['ok', 'warn', 'crit'].forEach(function (k) { gw.classList.toggle('is-' + k, best === k); });
        }
        var fw = root.querySelector('[data-usn-node="fw"]');
        var tot = { in: 0, out: 0 };
        Object.keys(S.devices).forEach(function (m) {
            var r = deviceRate(S.devices[m]);
            tot.in += r.in;
            tot.out += r.out;
        });
        setBusy(gw, tot);
        setBusy(fw, tot);
        if (!fw) {
            return;
        }
        var per = {};
        var plugged = {};
        Object.keys(S.devices).forEach(function (m) {
            if (parentOf(m) && S.devices[parentOf(m)]) {
                return;
            }
            var po = portOf(m);
            if (po) {
                var r = treeRate(m);
                var x = per[po.p.name] = per[po.p.name] || { in: 0, out: 0 };
                x.in += r.in;
                x.out += r.out;
                plugged[po.p.name] = true;
            }
        });
        var wan = wanPort();
        if (wan) {
            per[wan.name] = tot;
            plugged[wan.name] = true;
        }
        fw.querySelectorAll('[data-usn-port]').forEach(function (g) {
            var p = portByName(g.getAttribute('data-usn-port'));
            if (!p) {
                return;
            }
            g.classList.toggle('is-up', p.up);
            g.classList.toggle('is-plugged', p.up || !!plugged[p.name]);
            setBusy(g, per[p.name] || { in: 0, out: 0 });
        });
    }

    /* traffic -> how fast a light blinks (three steps, so a busy light never restarts) */
    function setBusy(el, r) {
        if (!el) {
            return;
        }
        var b = r.in + r.out;
        var lvl = !S.live || b < 8000 ? 0 : b < 1e6 ? 1 : b < 5e7 ? 2 : 3;
        for (var i = 1; i <= 3; i++) {
            el.classList.toggle('is-busy-' + i, lvl === i);
        }
    }

    /* ------------------------------------------------ cables and ports: click to change */
    function popEl() {
        return root.querySelector('[data-usn="pop"]');
    }

    function closePop(focusBack) {
        var el = popEl();
        if (!el || !S.pop) {
            return;
        }
        var was = S.pop;
        S.pop = null;
        el.hidden = true;
        el.innerHTML = '';
        root.querySelectorAll('.usn-link.is-port-hl, [data-usn-port].is-hl').forEach(function (x) {
            x.classList.remove('is-port-hl', 'is-hl');
        });
        markPop();
        if (focusBack && was.kind === 'port') {
            var g = root.querySelector('[data-usn-port="' + was.key.replace(/"/g, '') + '"]');
            if (g && g.focus) {
                g.focus({ preventScroll: true });
            }
        }
    }

    /* next to where it was opened, kept inside the map */
    function placePop(el, e, anchor) {
        var c = canvasEl().getBoundingClientRect();
        var x, y;
        if (e && e.clientX) {
            x = e.clientX - c.left + 12;
            y = e.clientY - c.top + 12;
        } else if (anchor) {
            var a = anchor.getBoundingClientRect();
            x = a.right - c.left + 8;
            y = a.top - c.top;
        } else {
            x = y = 16;
        }
        el.hidden = false;
        var w = el.offsetWidth, h = el.offsetHeight;
        el.style.left = Math.max(8, Math.min(x, c.width - w - 8)) + 'px';
        el.style.top = Math.max(8, Math.min(y, c.height - h - 8)) + 'px';
    }

    function rootDevicesOn(p) {
        return Object.keys(S.devices).filter(function (m) {
            if (parentOf(m) && S.devices[parentOf(m)]) {
                return false;
            }
            var po = portOf(m);
            return po && po.p === p;
        }).map(function (m) { return S.devices[m]; });
    }

    function ifNames(p) {
        var names = [];
        p.carries.forEach(function (dev) {
            S.interfaces.forEach(function (i) {
                if (i.device === dev && names.indexOf(i.name) === -1) {
                    names.push(i.name);
                }
            });
        });
        return names;
    }

    /* a socket: what it is, what runs over it, what is plugged in (each opens its panel) */
    function openPortCard(name, e) {
        var p = portByName(name);
        var el = popEl();
        if (!p || !el) {
            return;
        }
        S.pop = { kind: 'port', key: name };
        var wan = wanPort() === p;
        var devs = sortDevices(rootDevicesOn(p));
        var nets = ifNames(p);
        el.setAttribute('aria-label', p.label);
        el.innerHTML = '<header class="usn-pop-head"><span class="usn-pop-sock' + (p.up ? ' is-up' : '') + '">' + esc(p.label) + '</span>' +
            '<span><b>' + esc(wan ? t('portWan', 'Internet (WAN)') : (nets.join(' · ') || t('portFree', 'Not in use'))) + '</b><small>' +
            esc(p.name + ' · ' + (p.up ? t('portUp', 'connected') : t('portDown', 'no cable')) + (p.speed ? ' · ' + speedText(p.speed) : '')) + '</small></span>' +
            '<button type="button" class="usn-pop-x" data-usn-pop="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
            (devs.length ? '<div class="usn-pop-list">' + devs.map(function (d) {
                return '<button type="button" data-usn-goto="' + esc(d.mac) + '"><i class="fa ' + ICONS[iconKey(d)] + '" aria-hidden="true"></i>' +
                    '<span>' + esc(label(d)) + '</span><small>' + esc(d.ips[0] || d.mac) + '</small></button>';
            }).join('') + '</div>' : '<p class="usn-pop-empty">' + esc(wan ? t('portWanHint', 'Your gateway (modem) is plugged in here.') :
                p.up ? t('portUnknown', 'Something is plugged in. Pick this port for a device in its panel, or click its cable.') :
                    t('portEmpty', 'Nothing is plugged in here.')) + '</p>') +
            '<p class="usn-pop-tip">' + esc(t('portTip', 'Moved a cable? Click it on the map to pick its new port.')) + '</p>';
        root.querySelectorAll('.usn-link[data-usn-port-of="' + name.replace(/"/g, '') + '"]').forEach(function (w) { w.classList.add('is-port-hl'); });
        var g = root.querySelector('[data-usn-port="' + name.replace(/"/g, '') + '"]');
        if (g) {
            g.classList.add('is-hl');
        }
        root.classList.add('usn-port-focus');
        placePop(el, e, g);
        var first = el.querySelector('button[data-usn-goto], .usn-pop-x');
        if (first && !e) {
            first.focus({ preventScroll: true });
        }
    }

    /* a cable: its colour, the port it is in, disconnect / reconnect, the device */
    function openCableMenu(mac, e) {
        var d = S.devices[mac];
        var el = popEl();
        if (!d || !el) {
            return;
        }
        S.pop = { kind: 'cable', key: mac };
        el.setAttribute('aria-label', t('cable', 'Cable') + ': ' + label(d));
        el.innerHTML = cableCard(d);
        markPop();
        placePop(el, e, null);
        var first = el.querySelector('[data-usn-color][aria-pressed="true"]') || el.querySelector('button');
        if (first) {
            first.focus({ preventScroll: true });
        }
    }

    function markPop() {
        root.classList.toggle('usn-port-focus', !!S.pop);
        if (!S.pop) {
            return;
        }
        var sel = S.pop.kind === 'cable' ? '[data-usn-cable="' + S.pop.key.replace(/"/g, '') + '"]' :
            '.usn-link[data-usn-port-of="' + S.pop.key.replace(/"/g, '') + '"]';
        root.querySelectorAll(sel).forEach(function (w) { w.classList.add('is-port-hl'); });
        if (S.pop.kind === 'port') {
            var g = root.querySelector('[data-usn-port="' + S.pop.key.replace(/"/g, '') + '"]');
            if (g) {
                g.classList.add('is-hl');
            }
        }
    }

    function cableCard(d) {
        var mac = d.mac;
        var l = S.labels[mac];
        var up = parentOf(mac);
        var onFw = !(up && S.devices[up]);
        var lane = S.layout && S.layout.lanes && S.layout.lanes.cables[mac];
        var po = onFw ? portOf(mac) : null;
        var own = l && l.color && CABLE_COLORS[l.color] ? l.color : '';
        var auto = lane ? lane.color : '';
        var lt = linkType(mac, onFw ? '' : up);
        var blocked = !!S.blocked[mac];
        var head = '<header class="usn-pop-head"><span class="usn-pop-dev" style="' + ((own || auto) ? '--usn-cable:' + CABLE_COLORS[own || auto] : '') + '">' +
            '<i class="fa ' + ICONS[iconKey(d)] + '" aria-hidden="true"></i></span><span><b>' + esc(label(d)) + '</b><small>' +
            esc([d.ips[0] || d.mac, t('link_' + lt, LINK_NAMES[lt]), po ? po.p.label : (onFw ? '' : t('via', 'via') + ' ' + label(S.devices[up]))].filter(Boolean).join(' · ')) +
            '</small></span><button type="button" class="usn-pop-x" data-usn-pop="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>';
        var colors = '<div class="usn-pop-sec"><span class="usn-pop-lbl">' + esc(t('cableColor', 'Colour')) + '</span><div class="usn-swatches" role="radiogroup">' +
            '<button type="button" class="usn-swatch is-auto" data-usn-color="" aria-pressed="' + !own + '" title="' + esc(t('colorAuto', 'Auto: a colour of its own')) + '"' +
            (auto ? ' style="--usn-sw:' + CABLE_COLORS[auto] + '"' : '') + '><span>A</span></button>' +
            Object.keys(CABLE_COLORS).map(function (k) {
                return '<button type="button" class="usn-swatch" data-usn-color="' + k + '" aria-pressed="' + (own === k) + '" title="' + esc(t('color_' + k, CABLE_NAMES[k])) +
                    '" aria-label="' + esc(t('color_' + k, CABLE_NAMES[k])) + '" style="--usn-sw:' + CABLE_COLORS[k] + '"></button>';
            }).join('') + '</div></div>';
        var ports = '';
        if (onFw && S.ports.length) {
            var set = l && l.port && portByName(l.port) ? l.port : '';
            var det = detectedPort(d);
            var wan = wanPort();
            ports = '<div class="usn-pop-sec"><span class="usn-pop-lbl">' + esc(t('pluggedInto', 'Plugged into')) + '</span><div class="usn-chips" role="radiogroup">' +
                '<button type="button" class="usn-chip-port is-auto" data-usn-setport="" aria-pressed="' + !set + '" title="' +
                esc(det ? t('portDetected', 'detected') + ': ' + det.p.label : t('portNotDetected', 'not detected')) + '">' + esc(t('portAuto', 'Auto')) +
                (det ? ' <small>' + esc(det.p.label) + '</small>' : '') + '</button>' +
                S.ports.map(function (p) {
                    return '<button type="button" class="usn-chip-port' + (p.up ? ' is-up' : '') + '" data-usn-setport="' + esc(p.name) + '" aria-pressed="' + (set === p.name) +
                        '" title="' + esc(portTitle(p) + (p === wan ? ' · WAN' : '')) + '"><i></i>' + esc(p.label) + '</button>';
                }).join('') + '</div></div>';
        }
        var acts = '<div class="usn-pop-acts">';
        if (S.canBlock) {
            var self = mac === S.self;
            acts += blocked ?
                '<button type="button" class="usn-pop-btn is-ok" data-usn-cut="0"><i class="fa fa-plug-circle-check" aria-hidden="true"></i>' + esc(t('reconnect', 'Reconnect')) + '</button>' :
                '<button type="button" class="usn-pop-btn is-crit" data-usn-cut="1"' + (self ? ' disabled title="' + esc(t('selfDevice', 'This is the device you are using')) + '"' : ' title="' +
                    esc(t('disconnectTip', 'Cuts it off: nothing gets through the firewall until you reconnect it')) + '"') +
                '><i class="fa fa-scissors" aria-hidden="true"></i>' + esc(t('disconnect', 'Disconnect')) + '</button>';
        }
        acts += '<button type="button" class="usn-pop-btn" data-usn-goto="' + esc(mac) + '"><i class="fa fa-sliders" aria-hidden="true"></i>' + esc(t('details', 'Details')) + '</button></div>';
        return head + colors + ports + acts;
    }

    function refreshPop() {
        var el = popEl();
        if (!el || !S.pop || S.pop.kind !== 'cable' || !S.devices[S.pop.key]) {
            return;
        }
        var f = document.activeElement && el.contains(document.activeElement) ? document.activeElement : null;
        var key = f ? ['data-usn-color', 'data-usn-setport', 'data-usn-cut'].filter(function (a) { return f.hasAttribute(a); })[0] : null;
        var val = key ? f.getAttribute(key) : null;
        el.innerHTML = cableCard(S.devices[S.pop.key]);
        var again = key === 'data-usn-cut' ? el.querySelector('[data-usn-cut]') : key ? el.querySelector('[' + key + '="' + String(val).replace(/"/g, '') + '"]') : null;
        if (again) {
            again.focus({ preventScroll: true });
        }
    }

    function popClick(e) {
        var b = e.target.closest('button');
        if (!b || b.disabled) {
            return;
        }
        if (b.getAttribute('data-usn-pop') === 'close') {
            closePop(true);
        } else if (b.hasAttribute('data-usn-goto')) {
            var m = b.getAttribute('data-usn-goto');
            closePop();
            openDevice(m);
        } else if (S.pop && S.pop.kind === 'cable') {
            var mac = S.pop.key;
            if (b.hasAttribute('data-usn-setport')) {
                saveCable(mac, { port: b.getAttribute('data-usn-setport') }, 'port');
            } else if (b.hasAttribute('data-usn-color')) {
                saveCable(mac, { color: b.getAttribute('data-usn-color') }, 'color');
            } else if (b.hasAttribute('data-usn-cut')) {
                toggleBlock(mac);
                setTimeout(refreshPop, 30);
            }
        }
    }

    /* a cable's colour or port, saved in the configuration; the card stays open */
    function saveCable(mac, patch, what) {
        var d = S.devices[mac];
        var l = S.labels[mac] || {};
        var k = Object.keys(patch)[0];
        if (!d || (l[k] || '') === patch[k]) {
            return;
        }
        putLabel(mac, patch).then(function (res) {
            if (res && (res.result === 'saved' || res.result === 'deleted')) {
                renderAll();
                refreshPop();
                if (what === 'port') {
                    var po = portOf(mac);
                    toast(label(d) + ' · ' + (po ? po.p.label : t('portNotDetected', 'not detected')) +
                        (patch.port ? '' : ' (' + t('portAuto', 'Auto').toLowerCase() + ')'), 'cable');
                }
                if (S.selected === mac) {
                    renderPanel(true);
                }
            } else {
                toast(t('saveError', 'Could not save the device label.'), 'error');
            }
        });
    }

    function foldButton(n) {
        if (!n.kids.length) {
            return '';
        }
        var shut = !!S.collapsed[n.id];
        var count = countAll(n);
        return '<button type="button" class="usn-fold' + (shut ? ' is-shut' : '') + '" data-usn-fold="' + esc(n.id) + '" aria-expanded="' + !shut + '" title="' +
            esc((shut ? t('expand', 'Show') : t('collapse', 'Hide')) + ' ' + count + ' ' + t('connected', 'connected')) + '">' +
            (shut ? '<span>' + count + '</span>' : '') + '</button>';
    }

    /* an S-shaped run from (x1, y1) to (x2, y2), left to right */
    function sCurve(x1, y1, x2, y2, pts) {
        pts = pts || [[x1, y1]];
        if (Math.abs(y2 - y1) < 0.5) {
            pts.push([x2, y2]);
            return pts;
        }
        var a = x1 + Math.min(26, (x2 - x1) * 0.2), b = x2 - Math.min(40, (x2 - x1) * 0.3);
        pts.push([a, y1]);
        for (var i = 1; i < 24; i++) {
            var u = i / 24, v = 1 - u;
            var cx1 = a + (b - a) * 0.5, cx2 = b - (b - a) * 0.5;
            pts.push([v * v * v * a + 3 * v * v * u * cx1 + 3 * v * u * u * cx2 + u * u * u * b,
                v * v * v * y1 + 3 * v * v * u * y1 + 3 * v * u * u * y2 + u * u * u * y2]);
        }
        pts.push([b, y2], [x2, y2]);
        return pts;
    }

    /* soften square corners (cords under the box) */
    function rounded(pts, r) {
        var out = [pts[0]];
        for (var i = 1; i < pts.length - 1; i++) {
            var a = pts[i - 1], v = pts[i], b = pts[i + 1];
            var d1 = Math.hypot(v[0] - a[0], v[1] - a[1]), d2 = Math.hypot(b[0] - v[0], b[1] - v[1]);
            var turn = d1 && d2 ? Math.abs(((v[0] - a[0]) * (b[0] - v[0]) + (v[1] - a[1]) * (b[1] - v[1])) / (d1 * d2)) : 1;
            if (turn > 0.7 || d1 < 2 || d2 < 2) {
                out.push(v);
                continue;
            }
            var k = Math.min(r, d1 / 2, d2 / 2);
            var p0 = [v[0] - (v[0] - a[0]) / d1 * k, v[1] - (v[1] - a[1]) / d1 * k];
            var p2 = [v[0] + (b[0] - v[0]) / d2 * k, v[1] + (b[1] - v[1]) / d2 * k];
            for (var j = 0; j <= 4; j++) {
                var u = j / 4, w = 1 - u;
                out.push([w * w * p0[0] + 2 * w * u * v[0] + u * u * p2[0], w * w * p0[1] + 2 * w * u * v[1] + u * u * p2[1]]);
            }
        }
        out.push(pts[pts.length - 1]);
        return out;
    }

    /* where a wire runs: from the gateway into the Internet port; from a port to a device;
       from a device to what connects through it */
    function wirePoints(p, c) {
        var L = S.layout || { lanes: { cables: {} } };
        var lanes = L.lanes || { cables: {} };
        if (p.kind === 'internet') {
            var x0 = p.x + p.w - 4, y0 = p.y + HW_HEAD + 57;
            if (!lanes.wan) {
                return sCurve(x0, y0, c.x, c.y + HW_HEAD + 60);
            }
            var s0 = socketAt(c, lanes.wan.p), ly = lanes.wan.y;
            var pts = sCurve(x0, y0, c.x - 14, ly);
            pts.push([s0[0], ly], s0);
            return rounded(pts, 7);
        }
        var y2 = c.y + NODE_H / 2;
        if (p.kind === 'fw') {
            var lane = c.kind === 'dev' ? lanes.cables[c.d.mac] : null;
            if (lane) {
                var s1 = socketAt(p, lane.p);
                var x1 = s1[0] + lane.dx;
                return rounded(sCurve(lane.jx, lane.y, c.x, y2, [[x1, s1[1]], [x1, lane.y]]), 6);
            }
            return sCurve(p.x + p.w, p.y + HW_HEAD + 52, c.x, y2);
        }
        return sCurve(p.x + NODE_W, p.y + NODE_H / 2, c.x, y2);
    }

    /* yours, or one of its own (every cable from the firewall gets a different colour) */
    function cableColor(mac) {
        var l = S.labels[mac];
        if (l && l.color && CABLE_COLORS[l.color]) {
            return l.color;
        }
        var lane = S.layout && S.layout.lanes && S.layout.lanes.cables && S.layout.lanes.cables[mac];
        return lane ? lane.color : '';
    }

    /* a socket takes its cable's colour when it holds one */
    function socketColor(p) {
        var lanes = S.layout && S.layout.lanes && S.layout.lanes.cables;
        if (!lanes) {
            return '';
        }
        var on = Object.keys(lanes).filter(function (m) { return lanes[m].p === p; });
        return on.length === 1 ? cableColor(on[0]) : '';
    }

    /* a polyline cut at a fraction of its length: [before, after, the cut point] */
    function cutAt(pts, frac, gap) {
        var len = 0, seg = [];
        for (var i = 1; i < pts.length; i++) {
            var d = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
            seg.push(d);
            len += d;
        }
        var at = len * frac, a = [pts[0]], b = [], acc = 0, cut = pts[0];
        for (var j = 1; j < pts.length; j++) {
            var from = acc, to = acc + seg[j - 1];
            var pt = function (dist) {
                var u = seg[j - 1] ? (dist - from) / seg[j - 1] : 0;
                return [pts[j - 1][0] + (pts[j][0] - pts[j - 1][0]) * u, pts[j - 1][1] + (pts[j][1] - pts[j - 1][1]) * u];
            };
            if (to < at - gap) {
                a.push(pts[j]);
            } else if (from >= at + gap) {
                b.push(pts[j]);
            } else {
                if (from < at - gap) {
                    a.push(pt(at - gap));
                }
                if (from <= at && to >= at) {
                    cut = pt(at);
                }
                if (to > at + gap) {
                    b.push(pt(Math.max(from, at + gap)), pts[j]);
                }
            }
            acc = to;
        }
        return [a, b, cut];
    }

    function wireHtml(link) {
        var p = link[0], c = link[1];
        var key = c.kind === 'dev' ? 'dev:' + c.d.mac : 'wan';
        var mac = c.kind === 'dev' ? c.d.mac : '';
        var lanes = (S.layout && S.layout.lanes) || { cables: {} };
        var inPort = mac ? (lanes.cables[mac] ? lanes.cables[mac].p : null) : (lanes.wan ? lanes.wan.p : null);
        var color = mac ? cableColor(mac) : (inPort ? 'slate' : '');
        var blocked = mac && S.blocked[mac];
        var anim = mac ? animClass(mac) : '';
        var sig = mac && c.d.unifi && c.d.unifi.link === 'wifi' ? wifiSigClass(c.d.unifi.signal) : '';
        var cls = ' is-' + (c.link || 'cable') + (blocked ? ' is-blocked is-cut' : '') +
            (sig ? ' is-sig-' + sig : '') +
            (mac && !c.d.online ? ' is-off' : '') + (mac && S.selected === mac ? ' is-selected' : '') + (inPort ? ' is-port' : '') +
            (color ? ' has-color' : '') + anim;
        var pts = wirePoints(p, c);
        var d = poly(pts, 0);
        var body;
        if (blocked || anim === ' is-joining') {
            /* cut near the device: two ends with a gap, a spark where the blade went through */
            var parts = cutAt(pts, 0.72, blocked ? 7 : 0.01);
            var cx = parts[2][0].toFixed(1), cy = parts[2][1].toFixed(1);
            body = (inPort ? '<path class="usn-link-case" d="' + d + '"/>' : '') +
                (blocked ? '<path class="usn-link-base usn-cut-a" d="' + poly(parts[0], 0) + '"/><path class="usn-link-base usn-cut-b" d="' + poly(parts[1], 0) + '"/>' +
                    '<circle class="usn-cut-end" cx="' + parts[0][parts[0].length - 1][0].toFixed(1) + '" cy="' + parts[0][parts[0].length - 1][1].toFixed(1) + '" r="2.4"/>' +
                    '<circle class="usn-cut-end" cx="' + parts[1][0][0].toFixed(1) + '" cy="' + parts[1][0][1].toFixed(1) + '" r="2.4"/>' :
                    '<path class="usn-link-track" d="' + d + '"/><path class="usn-link-base" d="' + d + '"/>' +
                    '<path class="usn-link-join" pathLength="100" d="' + d + '"/>') +
                '<path class="usn-link-flow usn-link-dl" d="' + poly(pts, LANE) + '"/><path class="usn-link-flow usn-link-ul" d="' + poly(pts, -LANE) + '"/>' +
                '<g class="usn-cut-mark" transform="translate(' + cx + ' ' + cy + ')">' +
                '<circle class="usn-cut-ring" r="9"/><g class="usn-cut-spark"><path d="M0 -12V-6M0 6V12M-12 0H-6M6 0H12M-8.5 -8.5L-4.5 -4.5M4.5 4.5L8.5 8.5M-8.5 8.5L-4.5 4.5M4.5 -4.5L8.5 -8.5"/></g>' +
                (blocked ? '<g class="usn-cut-icon"><circle r="7.5"/><path d="M-3 -3L3 3M3 -3L-3 3"/></g>' : '') + '</g>';
        } else {
            body = (inPort ? '<path class="usn-link-case" d="' + d + '"/>' : '') +
                '<path class="usn-link-track" d="' + d + '"/><path class="usn-link-base" d="' + d + '"/>' +
                '<path class="usn-link-flow usn-link-dl" d="' + poly(pts, LANE) + '"/>' +
                '<path class="usn-link-flow usn-link-ul" d="' + poly(pts, -LANE) + '"/>';
        }
        return '<g class="usn-link' + cls + '" data-usn-wire="' + esc(key) + '"' + (inPort ? ' data-usn-port-of="' + esc(inPort.name) + '"' : '') +
            (mac ? ' data-usn-cable="' + esc(mac) + '"' : '') + (color ? ' style="--usn-cable:' + CABLE_COLORS[color] + '"' : '') + '>' + body +
            (mac ? '<path class="usn-link-hit" d="' + d + '"><title>' + esc(label(c.d) +
                (c.d.unifi && c.d.unifi.essid ? ' · ' + c.d.unifi.essid : '') +
                (c.d.unifi && c.d.unifi.signal ? ' (' + c.d.unifi.signal + ' dBm)' : '') +
                ' · ' + t('cableTip', 'click for its cable: colour, port, disconnect')) +
                '</title></path>' : '') + '</g>';
    }

    /* phones: Internet, the firewall, then each device as a full-width card, indented under
       what it connects through, with a line down the left */
    function mobileHtml(top) {
        var fw = top.kids[0];
        var branch = function (n) {
            var shut = S.collapsed[n.id];
            return '<div class="usn-mb is-' + n.link + (n.d && S.blocked[n.d.mac] ? ' is-blocked' : '') + '">' + nodeHtml(n, '') +
                (n.kids.length && !shut ? '<div class="usn-mkids">' + n.kids.map(branch).join('') + '</div>' : '') + '</div>';
        };
        var html = '<div class="usn-mlist">' + nodeHtml(top, '') + '<div class="usn-mkids usn-mroot"><div class="usn-mb is-cable">' + nodeHtml(fw, '') +
            '<div class="usn-mkids">';
        fw.groups.forEach(function (g) {
            if (fw.groups.length > 1) {
                html += headHtml({ g: g }, '');
            }
            html += g.kids.map(branch).join('');
        });
        return html + '</div></div></div></div>';
    }

    function renderMap() {
        var map = root.querySelector('[data-usn="map"]');
        var wires = root.querySelector('[data-usn="wires"]');
        var world = root.querySelector('[data-usn="world"]');
        var box = root.querySelector('[data-usn="topo"]');
        var tblWrap = root.querySelector('[data-usn="table"]');
        if (!map || !wires || !world || !box) {
            return;
        }
        var isTbl = S.viewMode === 'table';
        var isFlr = S.viewMode === 'floor';
        var fpWrap = root.querySelector('[data-usn="floor"]');
        box.classList.toggle('is-table', isTbl || isFlr);
        world.hidden = isTbl || isFlr;
        if (tblWrap) {
            tblWrap.hidden = !isTbl;
        }
        if (fpWrap) {
            fpWrap.hidden = !isFlr;
        }
        var zoomEl = root.querySelector('[data-usn="zoom"]');
        if (zoomEl) {
            zoomEl.hidden = isTbl || isFlr;
        }
        if (isTbl) {
            renderTableView(tblWrap);
            updateRates();
            return;
        }
        if (isFlr) {
            renderFloorplanView(fpWrap);
            return;
        }
        if (S.failed) {
            setHtml(map, '<div class="alert alert-warning">' + esc(t('error', 'Could not load network data.')) + '</div>');
            wires.innerHTML = '';
            world.style.width = world.style.height = '';
            world.style.transform = '';
            return;
        }
        var top = buildTree();
        var mobile = isMobile();
        S.mobile = mobile;
        box.classList.toggle('is-mobile', mobile);
        var none = !Object.keys(S.devices).some(function (m) { return matches(S.devices[m]); });
        var empty = none ? '<div class="usn-empty">' + esc(S.query ? t('noMatch', 'No devices match your search.') : t('noDevices', 'No devices found.')) + '</div>' : '';
        var focused = document.activeElement && map.contains(document.activeElement) ?
            document.activeElement.getAttribute('data-mac') : null;
        var changed;
        if (mobile) {
            S.layout = null;
            wires.innerHTML = '';
            wires.__usnSig = '';
            world.style.width = world.style.height = '';
            world.style.transform = '';
            S.viewReady = false;            // back on a wide screen: look again
            changed = setHtml(map, mobileHtml(top) + empty);
        } else {
            var L = layoutTree(top);
            S.layout = L;
            var html = L.nodes.map(function (n) { return nodeHtml(n, 'left:' + n.x + 'px;top:' + n.y + 'px'); }).join('') +
                L.heads.map(function (h) { return headHtml(h, 'left:' + h.x + 'px;top:' + h.y + 'px'); }).join('');
            world.style.width = L.w + 'px';
            world.style.height = L.h + 'px';
            wires.setAttribute('width', L.w);
            wires.setAttribute('height', L.h);
            wires.setAttribute('viewBox', '0 0 ' + L.w + ' ' + L.h);
            var w = L.links.map(wireHtml).join('');
            if (wires.__usnSig !== w) {
                wires.__usnSig = w;
                wires.innerHTML = w;
            }
            changed = setHtml(map, html + (empty ? '<div class="usn-n-msg" style="left:' + (PAD + 2 * COL) + 'px;top:' + PAD + 'px">' + empty + '</div>' : ''));
            markPop();
            sizeCanvas();
            if (!S.viewReady && S.loaded) {
                S.viewReady = true;
                if (!S.view || !viewShowsSomething()) {
                    firstView();
                } else {
                    applyView(false);
                }
            } else {
                applyView(false);
            }
        }
        if (changed && focused) {
            var again = map.querySelector('[data-mac="' + focused.replace(/"/g, '') + '"]');
            if (again) {
                again.focus({ preventScroll: true });
            }
        }
        updateRates();
    }

    /* --------------------------------------------------- pan and zoom */
    function canvasEl() {
        return root.querySelector('[data-usn="topo"]');
    }

    /* the canvas fills the window down to just above the page's own bottom bar */
    function sizeCanvas() {
        var c = canvasEl();
        if (!c) {
            return;
        }
        if (S.mobile) {
            c.style.height = '';
            return;
        }
        var top = c.getBoundingClientRect().top + window.pageYOffset;
        var foot = document.querySelector('.page-foot, footer');
        var fh = foot && /fixed|sticky/.test(getComputedStyle(foot).position) ? foot.offsetHeight : 0;
        var legend = root.querySelector('.usn-legend');
        var lh = legend ? legend.offsetHeight + 8 : 0;
        c.style.height = Math.max(460, Math.round(window.innerHeight - top - fh - lh - 16)) + 'px';
    }

    function applyView(animate) {
        var c = canvasEl();
        var world = root.querySelector('[data-usn="world"]');
        if (!c || !world || !S.view || S.mobile) {
            return;
        }
        var v = S.view;
        world.classList.toggle('is-gliding', !!animate && !reduceMotion());
        world.style.transform = 'translate(' + v.x.toFixed(1) + 'px,' + v.y.toFixed(1) + 'px) scale(' + v.k.toFixed(4) + ')';
        /* the dot grid moves and scales with the map */
        var g = 24 * v.k;
        c.style.backgroundSize = g.toFixed(2) + 'px ' + g.toFixed(2) + 'px';
        c.style.backgroundPosition = (v.x % g).toFixed(1) + 'px ' + (v.y % g).toFixed(1) + 'px';
        clearTimeout(S.viewSave);
        S.viewSave = setTimeout(function () {
            try {
                window.localStorage.setItem('unisense.netmap.view2', JSON.stringify(S.view));
            } catch (e) { /* ignore */ }
        }, 400);
    }

    function viewShowsSomething() {
        var c = canvasEl();
        var L = S.layout;
        if (!c || !L || !S.view) {
            return false;
        }
        var r = c.getBoundingClientRect();
        var v = S.view;
        return v.x + L.w * v.k > 40 && v.y + L.h * v.k > 40 && v.x < r.width - 40 && v.y < r.height - 40;
    }

    /* the whole map in view (never bigger than life) */
    function fitView(animate) {
        var c = canvasEl();
        var L = S.layout;
        if (!c || !L) {
            return;
        }
        var r = c.getBoundingClientRect();
        if (!r.width || !r.height) {
            return;
        }
        var k = Math.max(ZOOM_MIN, Math.min(1, (r.width - 32) / L.w, (r.height - 32) / L.h));
        S.view = { x: (r.width - L.w * k) / 2, y: Math.max(16, (r.height - L.h * k) / 2), k: k };
        S.autoView = S.view;
        applyView(animate);
    }

    function firstView() {
        fitView(false);
        var c = canvasEl();
        var L = S.layout;
        if (!S.view || S.view.k >= 0.6 || !c || !L) {
            return;
        }
        /* a big network: readable, from the top, Internet on the left; drag for the rest */
        var r = c.getBoundingClientRect();
        var k = 0.6;
        S.view = { x: L.w * k <= r.width ? (r.width - L.w * k) / 2 : 12, y: 12, k: k };
        S.autoView = S.view;
        applyView(false);
    }

    function zoomAt(factor, cx, cy, animate) {
        var v = S.view;
        if (!v) {
            return;
        }
        var k = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, v.k * factor));
        S.view = { x: cx - (cx - v.x) * (k / v.k), y: cy - (cy - v.y) * (k / v.k), k: k };
        applyView(animate);
    }

    function zoomCentre(factor) {
        var r = canvasEl().getBoundingClientRect();
        zoomAt(factor, r.width / 2, r.height / 2, true);
    }

    function bindCanvas() {
        var c = canvasEl();
        var pts = {};
        var drag = null;
        var pinch = null;
        var count = function () { return Object.keys(pts).length; };
        c.addEventListener('pointerdown', function (e) {
            if (S.mobile || (e.pointerType === 'mouse' && e.button !== 0)) {
                return;
            }
            if (e.target.closest && e.target.closest('button, input, select, a, textarea, [data-usn="panel"], [data-usn="zoom"]')) {
                return;
            }
            pts[e.pointerId] = { x: e.clientX, y: e.clientY };
            if (count() === 1) {
                drag = { id: e.pointerId, x: e.clientX, y: e.clientY, vx: S.view ? S.view.x : 0, vy: S.view ? S.view.y : 0, moved: false };
            } else if (count() === 2) {
                var p = Object.keys(pts).map(function (k) { return pts[k]; });
                var r = c.getBoundingClientRect();
                pinch = { d: Math.hypot(p[0].x - p[1].x, p[0].y - p[1].y) || 1, k: S.view.k, x: S.view.x, y: S.view.y,
                    cx: (p[0].x + p[1].x) / 2 - r.left, cy: (p[0].y + p[1].y) / 2 - r.top };
                drag = null;
            }
        });
        c.addEventListener('pointermove', function (e) {
            if (!pts[e.pointerId] || !S.view) {
                return;
            }
            pts[e.pointerId] = { x: e.clientX, y: e.clientY };
            if (pinch && count() === 2) {
                var p = Object.keys(pts).map(function (k) { return pts[k]; });
                var r = c.getBoundingClientRect();
                var k = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, pinch.k * (Math.hypot(p[0].x - p[1].x, p[0].y - p[1].y) / pinch.d)));
                var mx = (p[0].x + p[1].x) / 2 - r.left, my = (p[0].y + p[1].y) / 2 - r.top;
                S.view = { x: mx - (pinch.cx - pinch.x) * (k / pinch.k), y: my - (pinch.cy - pinch.y) * (k / pinch.k), k: k };
                S.suppressClick = true;
                applyView(false);
                return;
            }
            if (!drag || drag.id !== e.pointerId) {
                return;
            }
            var dx = e.clientX - drag.x, dy = e.clientY - drag.y;
            if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 5) {
                return;
            }
            if (!drag.moved) {
                drag.moved = true;
                closePop();
                c.classList.add('is-panning');
                try {
                    c.setPointerCapture(e.pointerId);
                } catch (err) { /* ignore */ }
            }
            S.view = { x: drag.vx + dx, y: drag.vy + dy, k: S.view.k };
            applyView(false);
        });
        var end = function (e) {
            if (!pts[e.pointerId]) {
                return;
            }
            delete pts[e.pointerId];
            if (drag && drag.moved) {
                S.suppressClick = true;
                setTimeout(function () { S.suppressClick = false; }, 0);
            }
            if (pinch) {
                setTimeout(function () { S.suppressClick = false; }, 0);
            }
            if (!count()) {
                drag = null;
                pinch = null;
                c.classList.remove('is-panning');
            }
        };
        c.addEventListener('pointerup', end);
        c.addEventListener('pointercancel', end);
        c.addEventListener('wheel', function (e) {
            if (!S.view || S.mobile) {
                return;
            }
            e.preventDefault();
            closePop();
            var r = c.getBoundingClientRect();
            /* trackpad pinch arrives as ctrl+wheel with small steps */
            zoomAt(Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0016)), e.clientX - r.left, e.clientY - r.top, false);
        }, { passive: false });
        c.addEventListener('keydown', function (e) {
            if (e.target !== c || S.mobile) {
                return;
            }
            var step = 60;
            var v = S.view;
            if (!v) {
                return;
            }
            if (e.key === '+' || e.key === '=') {
                zoomCentre(1.2);
            } else if (e.key === '-' || e.key === '_') {
                zoomCentre(1 / 1.2);
            } else if (e.key === '0') {
                fitView(true);
            } else if (e.key.indexOf('Arrow') === 0) {
                S.view = { x: v.x + (e.key === 'ArrowLeft' ? step : e.key === 'ArrowRight' ? -step : 0),
                    y: v.y + (e.key === 'ArrowUp' ? step : e.key === 'ArrowDown' ? -step : 0), k: v.k };
                applyView(true);
            } else {
                return;
            }
            e.preventDefault();
        });
        root.querySelector('[data-usn="zoom"]').addEventListener('click', function (e) {
            var b = e.target.closest ? e.target.closest('button[data-usn-zoom]') : null;
            if (!b) {
                return;
            }
            closePop();
            var z = b.getAttribute('data-usn-zoom');
            if (z === 'in') {
                zoomCentre(1.25);
            } else if (z === 'out') {
                zoomCentre(1 / 1.25);
            } else {
                fitView(true);
            }
        });
    }

    function renderAll() {
        renderUnifiBtn();
        renderFilters();
        renderStats();
        renderMap();
        renderPanel(false);
    }

    function renderUnifiBtn() {
        var btn = root.querySelector('[data-usn="unifi"]');
        var u = S.unifi;
        var unifiOn = !!(u && u.enabled);
        if (btn) {
            btn.classList.remove('is-ok', 'is-warn');
            if (unifiOn) {
                btn.classList.add(u.ok && !u.stale ? 'is-ok' : 'is-warn');
                var c = u.controller || {};
                btn.title = (c.name || c.url || 'UniFi') + (u.error ? ' · ' + u.error : '');
            } else {
                btn.title = t('unifi', 'UniFi OS / Network');
            }
        }
        var byAp = root.querySelector('[data-usn="byap"]');
        if (byAp) {
            byAp.hidden = !(u && u.ok && u.enabled);
            byAp.classList.toggle('is-active', !!S.groupByAp);
            byAp.setAttribute('aria-pressed', S.groupByAp ? 'true' : 'false');
        }
        var byRoom = root.querySelector('[data-usn="byroom"]');
        if (byRoom) {
            byRoom.classList.toggle('is-active', !!S.groupByRoom);
            byRoom.setAttribute('aria-pressed', S.groupByRoom ? 'true' : 'false');
        }
        var evBtn = root.querySelector('[data-usn="uevents"]');
        if (evBtn) {
            evBtn.hidden = !(u && u.ok && u.enabled);
        }
        var mgBtn = root.querySelector('[data-usn="umanage"]');
        if (mgBtn) {
            mgBtn.hidden = !(u && u.ok && u.enabled);
        }
        var expBtn = root.querySelector('[data-usn="export"]');
        if (expBtn) {
            expBtn.hidden = (S.viewMode !== 'map');
        }
        root.querySelectorAll('[data-usn-view]').forEach(function (vb) {
            var active = vb.getAttribute('data-usn-view') === S.viewMode;
            vb.classList.toggle('is-active', active);
            vb.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
        renderOnboardBanner();
        renderSsidBar();
    }

    function fmtUptimeShort(sec) {
        sec = +sec || 0;
        if (sec <= 0) {
            return '';
        }
        var d = Math.floor(sec / 86400);
        var h = Math.floor((sec % 86400) / 3600);
        var m = Math.floor((sec % 3600) / 60);
        return d ? d + 'd ' + h + 'h' : h ? h + 'h ' + m + 'm' : m + 'm';
    }

    function renderTableView(wrap) {
        if (!wrap) {
            return;
        }
        if (S.failed) {
            setHtml(wrap, '<div class="alert alert-warning">' + esc(t('error', 'Could not load network data.')) + '</div>');
            return;
        }
        var list = Object.keys(S.devices).filter(function (m) { return matches(S.devices[m]); }).map(function (m) { return S.devices[m]; });
        var sortCol = S.tableSort.col;
        var dir = S.tableSort.dir;
        list.sort(function (a, b) {
            var av, bv;
            if (sortCol === 'name') {
                av = label(a).toLowerCase();
                bv = label(b).toLowerCase();
                return av.localeCompare(bv) * dir;
            }
            if (sortCol === 'ip') {
                return (ipSortKey(a.ips[0]) - ipSortKey(b.ips[0])) * dir;
            }
            if (sortCol === 'signal') {
                av = (a.unifi && a.unifi.signal) ? +a.unifi.signal : -999;
                bv = (b.unifi && b.unifi.signal) ? +b.unifi.signal : -999;
                return (bv - av) * dir;
            }
            if (sortCol === 'usage') {
                av = S.usage && S.usage[a.mac] ? ((S.usage[a.mac].day || [0, 0])[0] + (S.usage[a.mac].day || [0, 0])[1]) : 0;
                bv = S.usage && S.usage[b.mac] ? ((S.usage[b.mac].day || [0, 0])[0] + (S.usage[b.mac].day || [0, 0])[1]) : 0;
                return (bv - av) * dir;
            }
            if (a.online !== b.online) {
                return (a.online ? -1 : 1) * dir;
            }
            return (ipSortKey(a.ips[0]) - ipSortKey(b.ips[0])) || label(a).localeCompare(label(b));
        });
        if (!list.length) {
            setHtml(wrap, '<div class="usn-empty">' + esc(S.query ? t('noMatch', 'No devices match your search.') : t('noDevices', 'No devices found.')) + '</div>');
            return;
        }
        var th = function (col, title) {
            var active = sortCol === col;
            var icon = active ? (dir > 0 ? ' <i class="fa fa-caret-down"></i>' : ' <i class="fa fa-caret-up"></i>') : '';
            return '<th><button type="button" class="usn-th-btn' + (active ? ' is-sorted' : '') + '" data-usn-sort="' + col + '">' + esc(title) + icon + '</button></th>';
        };
        var rowsHtml = list.map(function (d) {
            var k = iconKey(d);
            var up = parentOf(d.mac);
            var lt = linkType(d.mac, up && S.devices[up] ? up : '');
            var net = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
            var u = d.unifi || {};
            var sigCls = wifiSigClass(u.signal);
            var connText = up && S.devices[up] ? label(S.devices[up]) : (u.kind === 'ap' ? (u.clients || 0) + ' clients' : (net ? net.name : 'Network'));
            var subConn = [u.essid, u.band, u.tx_rate ? Math.round(u.tx_rate / 1000) + ' Mbps' : '', u.sw_port ? 'Port ' + u.sw_port : ''].filter(Boolean).join(' · ');
            var day = S.usage && S.usage[d.mac] && S.usage[d.mac].day ? S.usage[d.mac].day : null;
            var useText = day ? ('↓' + fmtBytesShort(day[0]) + ' ↑' + fmtBytesShort(day[1])) : '—';
            var blocked = !!S.blocked[d.mac];
            return '<tr class="' + (d.online ? '' : 'is-offline') + (blocked ? ' is-blocked' : '') + (S.selected === d.mac ? ' is-selected' : '') + '" data-mac="' + esc(d.mac) + '">' +
                '<td><div class="usn-tbl-dev"><span class="usn-tbl-ic"><i class="fa ' + ICONS[k] + '" aria-hidden="true"></i></span>' +
                '<span><b>' + esc(label(d)) + '</b><small>' + esc(d.vendor || d.hostname || d.mac) + '</small></span></div></td>' +
                '<td><span class="usn-chip ' + (blocked ? 'usn-chip-crit' : d.online ? 'usn-chip-ok' : 'usn-chip-neutral') + '">' +
                esc(blocked ? t('blocked', 'Blocked') : d.online ? t('online', 'Online') : t('offline', 'Offline')) + '</span>' +
                (u.signal ? ' <span class="usn-sig-pill is-' + sigCls + '">' + esc(u.signal) + ' dBm</span>' : '') +
                (u.satisfaction !== undefined && u.satisfaction !== null ? ' <small class="usn-exp">' + esc(u.satisfaction) + '%</small>' : '') + '</td>' +
                '<td><span class="usn-chip usn-chip-neutral usn-chip-link is-' + lt + '">' + esc(connText) + '</span>' +
                (subConn ? '<small class="usn-tbl-sub">' + esc(subConn) + '</small>' : '') + '</td>' +
                '<td><code>' + esc(d.ips[0] || '—') + '</code><small class="usn-tbl-sub">' + esc(d.mac) + '</small></td>' +
                '<td>' + esc(net ? net.name : (d.ifname || '—')) + '</td>' +
                '<td><span class="usn-tile-rate"></span><small class="usn-tbl-sub">' + esc(useText) + '</small></td>' +
                '<td class="usn-tbl-acts">' + lockButton(d, blocked) + '</td></tr>';
        }).join('');
        setHtml(wrap, '<table class="usn-table"><thead><tr>' +
            th('name', 'Device') + th('online', 'Status') + '<th>Connection</th>' + th('ip', 'IP / MAC') +
            '<th>Network</th>' + th('usage', 'Traffic / 24h') + '<th></th></tr></thead><tbody>' + rowsHtml + '</tbody></table>');
        if (!wrap.__usnBound) {
            wrap.__usnBound = true;
            wrap.addEventListener('click', function (e) {
                var sb = e.target.closest ? e.target.closest('[data-usn-sort]') : null;
                if (sb) {
                    var col = sb.getAttribute('data-usn-sort');
                    if (S.tableSort.col === col) {
                        S.tableSort.dir = -S.tableSort.dir;
                    } else {
                        S.tableSort = { col: col, dir: 1 };
                    }
                    renderTableView(wrap);
                    return;
                }
                var lk = e.target.closest ? e.target.closest('[data-usn-block]') : null;
                if (lk) {
                    e.stopPropagation();
                    toggleBlock(lk.getAttribute('data-usn-block'));
                    return;
                }
                var tr = e.target.closest ? e.target.closest('tr[data-mac]') : null;
                if (tr) {
                    openDevice(tr.getAttribute('data-mac'));
                }
            });
        }
    }

    /* -------------------------------------------------------- block / allow */
    var toastTimer = null;

    function toast(text, kind, undoMac) {
        var el = root.querySelector('.usn-toast');
        if (!el) {
            el = document.createElement('div');
            el.className = 'usn-toast';
            el.setAttribute('role', 'status');
            el.setAttribute('aria-live', 'polite');
            root.appendChild(el);
            el.addEventListener('click', function (e) {
                var b = e.target.closest ? e.target.closest('[data-usn-undo]') : null;
                if (b) {
                    el.classList.remove('is-on');
                    toggleBlock(b.getAttribute('data-usn-undo'));
                }
            });
        }
        var icon = kind === 'blocked' ? 'fa-lock' : kind === 'allowed' ? 'fa-lock-open' : kind === 'info' ? 'fa-copy' : kind === 'cable' ? 'fa-ethernet' : 'fa-triangle-exclamation';
        el.className = 'usn-toast is-' + kind;
        el.innerHTML = '<i class="fa ' + icon + '" aria-hidden="true"></i><span></span>' +
            (undoMac ? '<button type="button" data-usn-undo="' + esc(undoMac) + '">' + esc(t('undo', 'Undo')) + '</button>' : '');
        el.querySelector('span').textContent = text;
        void el.offsetWidth;            // restart the slide-in
        el.classList.add('is-on');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { el.classList.remove('is-on'); }, kind === 'error' ? 6000 : 4500);
    }

    /* block or allow at once on screen (the animation runs while the firewall saves it) */
    function toggleBlock(mac) {
        var d = S.devices[mac];
        if (!d || !S.canBlock || mac in S.pending) {
            return;
        }
        var on = !S.blocked[mac];
        var name = label(d);
        if (on && mac === S.self) {
            toast(t('selfDevice', 'This is the device you are using') + ': ' + t('selfBlock', 'blocking it would lock you out.'), 'error');
            return;
        }
        S.pending[mac] = on;
        S.anim[mac] = { kind: on ? 'cut' : 'join', t: Date.now() };
        if (on) {
            S.blocked[mac] = true;
        } else {
            delete S.blocked[mac];
        }
        renderAll();
        postJson('/api/unisense/profiles/block', { mac: mac, on: on ? '1' : '0' }).then(function (res) {
            delete S.pending[mac];
            if (res && res.result === 'saved') {
                if (res.settings && Array.isArray(res.settings.blocked)) {
                    var blocked = {};
                    res.settings.blocked.forEach(function (m) {
                        blocked[normMac(m)] = true;
                    });
                    Object.keys(S.pending).forEach(function (m) {
                        if (S.pending[m]) {
                            blocked[m] = true;
                        } else {
                            delete blocked[m];
                        }
                    });
                    S.blocked = blocked;
                }
                toast(on ? name + ' ' + t('isBlocked', 'is blocked: nothing gets through the firewall.') :
                    name + ' ' + t('isAllowed', 'is allowed again.'), on ? 'blocked' : 'allowed', mac);
                if (S.unifi && S.unifi.ok && S.unifi.enabled && S.unifi.block_wifi && d.unifi && d.unifi.kind === 'client') {
                    postJson('/api/unisense/networkmap/unifi_action', { action: on ? 'block_sta' : 'unblock_sta', mac: mac }).then(function (ur) {
                        if (ur && !ur.ok && ur.error) {
                            toast('UniFi Wi-Fi block: ' + ur.error, 'error');
                        }
                    });
                }
            } else {
                /* back to how it was, without a show */
                delete S.anim[mac];
                if (on) {
                    delete S.blocked[mac];
                } else {
                    S.blocked[mac] = true;
                }
                toast((res && (res.error || res.errorMessage)) || t('blockError', 'Could not save. Try again.'), 'error');
            }
            renderAll();
            refreshPop();
        });
        /* drop the animation class once it has played, so a later render never replays it */
        setTimeout(function () {
            var a = S.anim[mac];
            if (a && Date.now() - a.t >= 1500) {
                delete S.anim[mac];
                var el = root.querySelector('.usn-tile[data-mac="' + mac + '"]');
                if (el) {
                    el.classList.remove('is-cutting', 'is-joining');
                }
                renderMap();          // the cable drops its animation too
                refreshPop();
            }
        }, 1650);
    }

    /* -------------------------------------------------------- device panel
     * Click a device: a panel on the right (a sheet from the bottom on a phone) with
     * Overview, Settings (name, icon, connected via, link, what connects through it) and
     * Rules (block / allow, the profiles it is in).
     */
    function panelEl() {
        return root.querySelector('[data-usn="panel"]');
    }

    function openDevice(mac, tab) {
        if (!S.devices[mac]) {
            return;
        }
        var same = S.selected === mac;
        S.selected = mac;
        S.confirmRestart = null;
        S.panelTab = tab || (same ? S.panelTab : 'overview') || 'overview';
        S.panelMsg = '';
        if (!same) {
            S.rules = null;
        }
        renderPanel(true);
        renderMap();
        var p = panelEl();
        if (p) {
            var first = p.querySelector('[data-usn-tab="' + S.panelTab + '"]');
            if (first) {
                first.focus({ preventScroll: true });
            }
        }
    }

    function closePanel() {
        var mac = S.selected;
        S.selected = null;
        var p = panelEl();
        if (p) {
            p.classList.remove('is-open');
            p.setAttribute('aria-hidden', 'true');
        }
        renderMap();
        var el = mac && root.querySelector('.usn-tile[data-mac="' + mac + '"]');
        if (el) {
            el.focus({ preventScroll: true });
        }
    }

    function infoRows(rowsList) {
        return '<table class="usn-info"><tbody>' + rowsList.map(function (r) {
            return '<tr><th>' + esc(r[0]) + '</th><td>' + r[1] + '</td></tr>';
        }).join('') + '</tbody></table>';
    }

    function panelOverview(d) {
        var mac = d.mac;
        var net = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
        var up = parentOf(mac);
        var lt = linkType(mac, up && S.devices[up] ? up : '');
        var weakSig = !!(d.unifi && d.unifi.link === 'wifi' && d.unifi.signal && +d.unifi.signal < -75);
        var roomTag = (S.labels[mac] && S.labels[mac].room) ? S.labels[mac].room : '';
        var ip4 = d.ips.filter(function (i) { return i.indexOf(':') === -1; })[0] || d.ips[0] || '';
        setTimeout(function () { loadDeviceFlows(ip4); }, 0);
        return '<div class="usn-p-chips"><span class="usn-chip usn-chip-' + (d.online ? 'ok' : 'neutral') + '">' +
            esc(d.online ? t('online', 'Online') : t('offline', 'Offline')) + '</span>' +
            (S.blocked[mac] ? '<span class="usn-chip usn-chip-crit"><i class="fa fa-lock"></i> ' + esc(t('blocked', 'Blocked')) + '</span>' : '') +
            '<span class="usn-chip usn-chip-neutral usn-chip-link is-' + lt + '">' + esc(t('link_' + lt, LINK_NAMES[lt])) + '</span>' +
            (roomTag ? '<span class="usn-chip usn-chip-neutral"><i class="fa fa-door-open"></i> ' + esc(roomTag) + '</span>' : '') +
            (weakSig ? '<span class="usn-chip usn-chip-warn">Weak signal</span>' : '') + '</div>' +
            '<div class="usn-p-rate" data-usn-panel-rate></div>' +
            infoRows([
                [t('ip', 'IP address'), d.ips.length ? d.ips.map(esc).join('<br>') : '&mdash;'],
                [t('mac', 'MAC address'), '<code>' + esc(mac) + '</code>'],
                [t('vendor', 'Vendor'), esc(d.vendor) || '&mdash;'],
                [t('data24', 'Data, 24 h'), S.usage ? '↓ ' + esc(fmtBytesLong(((S.usage[mac] || {}).day || [0])[0])) + ' · ↑ ' +
                    esc(fmtBytesLong(((S.usage[mac] || {}).day || [0, 0])[1])) : '&mdash;'],
                [t('dataAll', 'Data, all time'), S.usage ? '↓ ' + esc(fmtBytesLong(((S.usage[mac] || {}).all || [0])[0])) + ' · ↑ ' +
                    esc(fmtBytesLong(((S.usage[mac] || {}).all || [0, 0])[1])) +
                    ((S.usage[mac] || {}).first ? ' <small>' + esc(t('since', 'since') + ' ' + new Date(S.usage[mac].first * 1000).toLocaleDateString()) + '</small>' : '') : '&mdash;'],
                [t('dns24', 'DNS lookups, 24 h'), dnsHtml(d)],
                [t('hostname', 'Hostname'), esc(d.hostname) || '&mdash;'],
                [t('network', 'Network'), esc(net ? net.name : d.ifname) || '&mdash;'],
                [t('via', 'Connected via'), up && S.devices[up] ? '<a href="#" data-usn-goto="' + esc(up) + '">' + esc(label(S.devices[up])) + '</a>' :
                    esc(t('viaNetwork', 'Directly to') + ' ' + (net ? net.name : t('network', 'the network')))],
                [t('port', 'Firewall port'), portText(mac)],
                [t('throughThis', 'Through this'), (S.kids[mac] || []).length ? String(countUnder(mac)) + ' ' + esc(t('devices', 'devices').toLowerCase()) : '&mdash;']
            ].concat(unifiOverviewRows(d))) + unifiPanelActions(d) +
            '<div class="usn-p-diag">' +
            (ip4 ? '<button type="button" class="btn btn-default btn-xs" data-usn-ping="' + esc(ip4) + '"><i class="fa fa-heart-pulse"></i> Live Ping</button>' : '') +
            (!d.online ? '<button type="button" class="btn btn-default btn-xs" data-usn-wol="' + esc(d.mac) + '" data-usn-wip="' + esc(ip4) + '"><i class="fa fa-power-off"></i> Wake on LAN</button>' : '') +
            '<button type="button" class="btn btn-default btn-xs" data-usn-ut-watch="' + esc(d.mac) + '"><i class="fa fa-binoculars"></i> Watch in Stalker</button>' +
            '<button type="button" class="btn btn-default btn-xs" data-usn-ut-arrest-open="' + esc(d.mac) + '"><i class="fa fa-lock"></i> House Arrest</button>' +
            '<div class="usn-diag-out" data-usn-diag-out hidden></div></div>' +
            '<div class="usn-p-flows" data-usn-flows="' + esc(ip4) + '"></div>';
    }

    function unifiPanelActions(d) {
        var u = d.unifi;
        if (!u || !(S.unifi && S.unifi.ok && S.unifi.enabled)) {
            return '';
        }
        var btns = [];
        if (u.kind === 'ap') {
            var loc = !!u.locating;
            btns.push('<button type="button" class="btn btn-default btn-sm' + (loc ? ' btn-primary' : '') + '" data-usn-uact="' +
                (loc ? 'unlocate' : 'locate') + '" data-usn-umac="' + esc(d.mac) + '"><i class="fa fa-lightbulb"></i> ' +
                (loc ? 'Stop locating' : 'Locate LED') + '</button>');
            btns.push('<button type="button" class="btn btn-default btn-sm" data-usn-uact="rf_scan" data-usn-umac="' + esc(d.mac) + '">' +
                '<i class="fa fa-tower-broadcast"></i> RF Scan</button>');
            if (u.upgradable) {
                var upgConf = S.confirmUpgrade === d.mac;
                btns.push('<button type="button" class="btn btn-sm ' + (upgConf ? 'btn-primary' : 'btn-default') + '" data-usn-uact="upgrade" data-usn-umac="' + esc(d.mac) + '">' +
                    '<i class="fa fa-arrow-up"></i> ' + (upgConf ? 'Confirm upgrade' : 'Upgrade AP') + '</button>');
            }
            var confirming = S.confirmRestart === d.mac;
            btns.push('<button type="button" class="btn btn-default btn-sm' + (confirming ? ' btn-danger' : '') + '" data-usn-uact="restart" data-usn-umac="' + esc(d.mac) + '">' +
                '<i class="fa fa-power-off"></i> ' + (confirming ? 'Click again to restart' : 'Restart AP') + '</button>');
        } else if (u.kind === 'client' && u.link === 'wifi' && u.online) {
            btns.push('<button type="button" class="btn btn-default btn-sm" data-usn-uact="reconnect" data-usn-umac="' + esc(d.mac) + '">' +
                '<i class="fa fa-arrows-rotate"></i> Reconnect Wi-Fi</button>');
            if (u.is_guest) {
                btns.push('<button type="button" class="btn btn-default btn-sm" data-usn-uact="' + (u.authorized ? 'unauthorize_guest' : 'authorize_guest') +
                    '" data-usn-umac="' + esc(d.mac) + '"><i class="fa fa-ticket"></i> ' + (u.authorized ? 'Revoke Guest' : 'Authorize Guest') + '</button>');
            }
        }
        var renameRow = '';
        if (u.kind === 'client') {
            var curFixIp = u.fixed_ip || (d.ips && d.ips[0]) || '';
            renameRow = '<div class="usn-p-urename">' +
                '<input type="text" class="form-control input-sm" data-usn-urename-input value="' + esc(u.name || label(d)) + '" placeholder="UniFi alias">' +
                '<button type="button" class="btn btn-default btn-sm" data-usn-urename-save data-usn-umac="' + esc(d.mac) + '">Save UniFi alias</button></div>' +
                '<div class="usn-p-urename">' +
                '<label class="usn-switch"><input type="checkbox" data-usn-ufix-on' + (u.use_fixedip ? ' checked' : '') + '> <span>Pin IP</span></label>' +
                '<input type="text" class="form-control input-sm" data-usn-ufix-ip value="' + esc(curFixIp) + '" placeholder="Fixed IPv4">' +
                '<button type="button" class="btn btn-default btn-sm" data-usn-ufix-save data-usn-umac="' + esc(d.mac) + '">Save Fixed IP</button></div>';
        }
        return (btns.length || renameRow) ? '<div class="usn-p-uacts">' + btns.join('') + renameRow + '</div>' : '';
    }

    function ssidVlanMap() {
        var map = {};
        Object.keys(S.devices).forEach(function (m) {
            var dev = S.devices[m];
            var u = dev.unifi;
            if (u && u.essid && dev.ifid) {
                var ifc = S.interfaces.filter(function (i) { return i.id === dev.ifid; })[0];
                var n = ifc ? ifc.name : dev.ifname;
                if (n) {
                    (map[u.essid] = map[u.essid] || {})[n] = true;
                }
            }
        });
        return map;
    }

    function unifiOverviewRows(d) {
        var u = d.unifi;
        if (!u) {
            return [];
        }
        var out = [];
        if (u.model) {
            var fwTxt = esc(u.model) + (u.version ? ' <small>' + esc(u.version) + '</small>' : '') +
                (u.upgradable ? ' <span class="usn-cu-pill is-warn">Update: ' + esc(u.upgrade_to_firmware || 'available') + '</span>' : '');
            out.push(['UniFi model', fwTxt]);
        }
        if (u.kind === 'ap') {
            var uHealth = u.uplink_type === 'wireless' ? '<span class="usn-cu-pill is-warn">Wireless Mesh</span>' :
                (u.uplink_speed > 0 && u.uplink_speed < 1000 ? '<span class="usn-cu-pill is-crit">' + esc(u.uplink_speed) + ' Mbps FE</span>' :
                    (u.uplink_speed ? '<span class="usn-cu-pill">' + esc(u.uplink_speed) + ' Mbps</span>' : ''));
            if (uHealth) {
                out.push(['Uplink', uHealth]);
            }
        }
        if (u.uptime) {
            out.push(['AP uptime', esc(fmtUptimeShort(u.uptime))]);
        }
        if (Array.isArray(u.radios) && u.radios.length) {
            var rStr = u.radios.map(function (r) {
                return [r.band, r.channel ? 'ch ' + r.channel : '', r.cu !== undefined && r.cu !== null ? r.cu + '% util' : ''].filter(Boolean).join(' ');
            }).join(' · ');
            out.push(['Radios', esc(rStr)]);
        }
        if (Array.isArray(u.ssids) && u.ssids.length) {
            var sv = ssidVlanMap();
            var ssidStr = u.ssids.map(function (s) {
                var vs = sv[s] ? Object.keys(sv[s]) : [];
                return vs.length ? s + ' (' + vs.join('/') + ')' : s;
            }).join(', ');
            out.push(['Wi-Fi SSIDs', esc(ssidStr)]);
        }
        if (u.essid) {
            var wifiInfo = esc(u.essid) + (u.band ? ' · ' + esc(u.band) : '') +
                (u.channel ? ' · ch ' + esc(u.channel) : '') + (u.signal ? ' · ' + esc(u.signal) + ' dBm' : '');
            var pts = S.sigHist[d.mac];
            if (Array.isArray(pts) && pts.length >= 2) {
                var sw = 64, sh = 16;
                var coords = pts.map(function (v, idx) {
                    var px = (idx / (pts.length - 1) * (sw - 4) + 2).toFixed(1);
                    var clamped = Math.max(-90, Math.min(-35, v));
                    var py = (sh - 2 - (clamped + 90) / 55 * (sh - 4)).toFixed(1);
                    return px + ',' + py;
                }).join(' ');
                wifiInfo += ' <svg class="usn-sig-spark" viewBox="0 0 ' + sw + ' ' + sh + '" aria-label="Signal history">' +
                    '<polyline fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" points="' + coords + '"/></svg>';
            }
            out.push(['Wi-Fi network', wifiInfo]);
        }
        if (u.ap_since) {
            var dur = Math.max(0, Math.round(Date.now() / 1000) - u.ap_since);
            out.push(['On AP for', esc(fmtUptimeShort(dur) || '<1m')]);
        }
        if (u.roamed_from && u.roamed_at) {
            var ago = Math.max(0, Math.round(Date.now() / 1000) - u.roamed_at);
            out.push(['Last roam', 'from ' + esc(u.roamed_from) + ' · ' + esc(fmtUptimeShort(ago) || 'just now') + ' ago']);
        }
        if (u.tx_rate || u.rx_rate) {
            var phy = [u.tx_rate ? 'TX ' + Math.round(u.tx_rate / 1000) + ' Mbps' : '',
                u.rx_rate ? 'RX ' + Math.round(u.rx_rate / 1000) + ' Mbps' : ''].filter(Boolean).join(' · ');
            out.push(['PHY rate', esc(phy)]);
        }
        if (u.uptime_hist && Array.isArray(u.uptime_hist) && u.uptime_hist.length) {
            var stripBars = u.uptime_hist.map(function (pt) {
                var val = +pt[1];
                var cls = val < -75 ? 'is-warn' : 'is-ok';
                var tip = val < 0 ? (val + ' dBm') : 'Online';
                return '<i class="' + cls + '" title="' + esc(tip) + '"></i>';
            }).join('');
            out.push(['24h history', '<span class="usn-uhist" title="Hourly online/signal strip">' + stripBars + '</span>']);
        }
        if (u.satisfaction !== undefined && u.satisfaction !== null && u.satisfaction >= 0) {
            out.push(['Wi-Fi experience', esc(u.satisfaction) + '%']);
        }
        if (u.sw_port) {
            out.push(['Switch port', 'Port ' + esc(u.sw_port)]);
        }
        if (u.kind === 'switch' && Array.isArray(u.ports) && u.ports.length) {
            var plate = '<div class="usn-sw-faceplate">' + u.ports.slice(0, 24).map(function (sp) {
                var sCls = !sp.up ? 'is-down' : sp.speed >= 2500 ? 'is-10g' : sp.speed >= 1000 ? 'is-1g' : 'is-100m';
                var poeTag = sp.poe_enable ? (' · PoE' + (sp.poe_power ? ' ' + sp.poe_power + 'W' : '')) : '';
                return '<span class="usn-sw-jack ' + sCls + '" title="#' + sp.port_idx + ' ' + esc(sp.name || '') + ' · ' +
                    (sp.up ? (sp.speed || '') + 'M' : 'down') + poeTag + '">' +
                    '<b>' + sp.port_idx + '</b>' + (sp.poe_enable ? '<i class="fa fa-bolt" aria-hidden="true"></i>' : '') + '</span>';
            }).join('') + '</div>';
            var swList = u.ports.slice(0, 24).map(function (sp) {
                var pMeta = [sp.up ? (sp.speed ? sp.speed + 'M' : 'up') : 'down'];
                if (sp.poe_enable && sp.poe_power) {
                    pMeta.push(sp.poe_power + 'W');
                }
                var poeModeBtn = sp.poe_mode ? '<button type="button" class="btn btn-default btn-xs" data-usn-port-poe="' +
                    sp.port_idx + '" data-usn-umac="' + esc(d.mac) + '" data-usn-poenext="' + (sp.poe_mode === 'off' ? 'auto' : 'off') + '">' +
                    (sp.poe_mode === 'off' ? 'PoE On' : 'PoE Off') + '</button>' : '';
                var cyc = sp.poe_enable ? '<button type="button" class="btn btn-default btn-xs" data-usn-poe-cycle="' +
                    sp.port_idx + '" data-usn-umac="' + esc(d.mac) + '" title="Power-cycle PoE on port ' + sp.port_idx + '">Cycle</button>' : '';
                return '<div class="usn-sw-port"><span><b>#' + sp.port_idx + '</b> ' + esc(sp.name || '') + ' · ' + esc(pMeta.join(' · ')) + '</span><span>' + poeModeBtn + cyc + '</span></div>';
            }).join('');
            out.push(['Switch ports', plate + '<div class="usn-sw-ports">' + swList + '</div>']);
        }
        return out;
    }

    function loadDeviceFlows(ip) {
        var slot = root.querySelector('[data-usn-flows]');
        if (!slot) {
            return;
        }
        if (!ip) {
            setHtml(slot, '');
            return;
        }
        var cached = S.flowsCache[ip];
        var draw = function (res) {
            var target = root.querySelector('[data-usn-flows="' + ip.replace(/"/g, '') + '"]');
            if (!target) {
                return;
            }
            var conns = (res && Array.isArray(res.conns)) ? res.conns.slice(0, 5) : [];
            if (!conns.length) {
                setHtml(target, '');
                return;
            }
            setHtml(target, '<div class="usn-flows-box"><h4><i class="fa fa-arrow-right-arrow-left"></i> Live Top Flows</h4>' +
                conns.map(function (c) {
                    var rate = (c.in_bps || c.out_bps) ? ('↓' + fmtBits(c.in_bps) + ' ↑' + fmtBits(c.out_bps)) :
                        fmtBytesShort((c.bytes_in || 0) + (c.bytes_out || 0));
                    return '<div class="usn-flow-row' + (c.flag ? ' is-flag' : '') + '">' +
                        '<span class="usn-flow-dst"><b>' + esc(c.remote) + ':' + esc(c.rport) + '</b><small>' +
                        esc([c.service || c.proto, c.cc, c.org].filter(Boolean).join(' · ')) + '</small></span>' +
                        '<span class="usn-flow-rate">' + esc(rate) + '</span></div>';
                }).join('') + '</div>');
        };
        if (cached && (Date.now() - cached.ts < 8000)) {
            draw(cached.data);
            return;
        }
        fetchJson('/api/unisense/networkmap/device_flows?ip=' + encodeURIComponent(ip), 10000).then(function (res) {
            if (res && res.ok) {
                S.flowsCache[ip] = { ts: Date.now(), data: res };
                draw(res);
            }
        });
    }

    /*
     * DNS lookups per device (Privacy's statistics). Never holds up the map: asked on its own,
     * at most once a minute (the firewall counts every 5 minutes), whatever the answer was
     * (no Privacy privilege, AdGuard Home away); the open panel is redrawn when it lands.
     */
    function loadDns() {
        if (Date.now() - (S.dnsAt || 0) < 60000) {
            return;
        }
        S.dnsAt = Date.now();
        fetchJson('/api/unisense/privacy/clients', 30000).then(function (r) {
            if (r && r.ok && r.clients) {
                S.dns = r;
                if (S.selected) {
                    renderPanel();
                }
            }
        });
    }

    /* DNS lookups of the device (by MAC: all its addresses, IPv6 too), with the share blocked */
    function dnsHtml(d) {
        if (!S.dns) {
            return '&mdash;';
        }
        var tot = 0;
        var blk = 0;
        var seen = false;
        var m = S.dns.macs && S.dns.macs[d.mac];
        if (m) {
            seen = true;
            tot = m.total || 0;
            blk = m.blocked || 0;
        }
        (m ? [] : d.ips).forEach(function (ip) {
            var c = S.dns.clients[ip];
            if (c) {
                seen = true;
                tot += c.total || 0;
                blk += c.blocked || 0;
            }
        });
        var link = d.ips.length ? ' <a class="usn-p-dnslink" href="/ui/unisense/shield#privacy&dev=' + encodeURIComponent(d.ips[0]) + '">' +
            esc(t('dnsLog', 'Query log')) + ' <i class="fa fa-arrow-right"></i></a>' : '';
        if (!seen) {
            return esc(S.dns.top_only ? t('dnsNotTop', 'not among the busiest') : t('dnsNone', 'none')) + link;
        }
        var nf = function (n) { return Number(n).toLocaleString(); };
        return esc(nf(tot)) + (S.dns.top_only ? '' : ' <small class="usn-p-dnsblk' + (blk ? ' is-blocked' : '') + '">· ' + esc(nf(blk)) + ' ' +
            esc(t('dnsBlocked', 'blocked')) + (tot ? ' (' + Math.round(100 * blk / tot) + '%)' : '') + '</small>') + link;
    }

    function portText(mac) {
        if (parentOf(mac) && S.devices[parentOf(mac)]) {
            return '&mdash;';
        }
        var po = portOf(mac);
        if (!po) {
            return S.ports.length ? esc(t('portNotDetected', 'not detected')) : '&mdash;';
        }
        return esc(po.p.label + ' · ' + po.p.name) + ' <small class="usn-p-how">' + esc(po.how === 'set' ? t('portSet', 'set by you') :
            po.how === 'learned' ? t('portLearned', 'seen there') : t('portDetected', 'detected')) + '</small>';
    }

    function countUnder(mac) {
        return (S.kids[mac] || []).reduce(function (n, m) { return n + 1 + countUnder(m); }, 0);
    }

    function panelSettings(d) {
        var mac = d.mac;
        var l = S.labels[mac] || null;
        var current = (l && l.icon && ICONS[l.icon]) ? l.icon : 'auto';
        var guess = guessIcon(d);
        var net = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
        var icons = '<button type="button" class="usn-icon-opt" data-icon="auto" aria-pressed="' + (current === 'auto') + '" title="Auto">' +
            '<i class="fa ' + ICONS[guess] + '"></i><span>Auto</span></button>';
        Object.keys(ICONS).forEach(function (k) {
            icons += '<button type="button" class="usn-icon-opt" data-icon="' + k + '" aria-pressed="' + (current === k) + '" title="' + esc(ICON_LABELS[k]) + '">' +
                '<i class="fa ' + ICONS[k] + '"></i><span>' + esc(ICON_LABELS[k]) + '</span></button>';
        });
        var link = l && l.link ? l.link : '';
        var up = parentOf(mac);
        var auto = up && S.devices[up] ? autoLink(up) : isOwnCable(mac) ? 'cable' : 'net';
        var seg = [['', t('linkAuto', 'Auto') + ' (' + t('link_' + auto, LINK_NAMES[auto]) + ')'], ['cable', t('link_cable', 'Cable')], ['wifi', t('link_wifi', 'Wi-Fi')]]
            .map(function (o) {
                return '<label class="usn-seg-opt"><input type="radio" name="usn-link" value="' + o[0] + '"' + (link === o[0] ? ' checked' : '') + '><span>' + esc(o[1]) + '</span></label>';
            }).join('');
        return '<div class="usn-p-form">' +
            '<div class="form-group"><label for="usn-name">' + esc(t('name', 'Name')) + '</label>' +
            '<input id="usn-name" type="text" class="form-control" maxlength="64" autocomplete="off" value="' + esc(l && l.name ? l.name : '') +
            '" placeholder="' + esc(d.hostname || d.vendor || d.ips[0] || d.mac) + '"></div>' +
            '<div class="form-group"><label for="usn-room">Room / Location</label>' +
            '<input id="usn-room" type="text" class="form-control" maxlength="48" autocomplete="off" value="' + esc(l && l.room ? l.room : '') +
            '" placeholder="e.g. Living Room, Office, Rack"></div>' +
            '<div class="form-group"><label>' + esc(t('icon', 'Icon')) + '</label><div class="usn-icon-grid">' + icons + '</div></div>' +
            viaHtml(d, net) + portSelect(d) +
            '<div class="form-group"><label>' + esc(t('link', 'Connection')) + '</label><div class="usn-seg" role="radiogroup">' + seg + '</div>' +
            '<small class="usn-hint">' + esc(t('linkHint', 'How its wire is drawn. Under an access point it is Wi-Fi, under a switch a cable, otherwise "through the network".')) + '</small></div>' +
            '<div class="usn-dialog-msg" role="alert">' + esc(S.panelMsg || '') + '</div>' +
            '<div class="usn-p-actions">' +
            (l && (l.name || l.icon) ? '<button type="button" class="btn btn-default" data-usn-act="reset">' + esc(t('reset', 'Reset name and icon')) + '</button>' : '') +
            '<button type="button" class="btn btn-primary" data-usn-act="save">' + esc(t('save', 'Save')) + '</button></div></div>';
    }

    /* which of the firewall's ports its cable is in (for what plugs straight into it) */
    function portSelect(d) {
        if (!S.ports.length) {
            return '';
        }
        var l = S.labels[d.mac];
        var set = l && l.port && portByName(l.port) ? l.port : '';
        var det = detectedPort(d);
        var wan = wanPort();
        return '<div class="form-group"><label for="usn-port">' + esc(t('port', 'Firewall port')) + '</label>' +
            '<select id="usn-port" class="form-control"><option value="">' + esc(t('portAuto', 'Auto') + ' (' +
                (det ? t('portDetected', 'detected') + ': ' + det.p.label : t('portNotDetected', 'not detected')) + ')') + '</option>' +
            S.ports.map(function (p) {
                return '<option value="' + esc(p.name) + '"' + (set === p.name ? ' selected' : '') + '>' +
                    esc(p.label + ' · ' + p.name + (p === wan ? ' · WAN' : '') + ' · ' + (p.up ? t('portUp', 'connected') : t('portDown', 'no cable'))) + '</option>';
            }).join('') + '</select>' +
            '<small class="usn-hint">' + esc(t('portHint', 'Where its cable goes into the firewall, when it plugs straight in (not through an access point or switch). Moved it? Pick the new port, or click its cable on the map.')) + '</small></div>';
    }

    function panelRules(d) {
        var mac = d.mac;
        var blocked = !!S.blocked[mac];
        var mine = mac === S.self;
        var html = '<section class="usn-p-card' + (blocked ? ' is-blocked' : '') + '"><h4><i class="fa fa-' + (blocked ? 'lock' : 'lock-open') + '"></i> ' +
            esc(blocked ? t('blocked', 'Blocked') : t('allowed', 'Allowed')) + '</h4><p>' +
            esc(blocked ? t('blockedText', 'Nothing gets through the firewall to or from this device.') :
                t('allowedText', 'Block it to cut it off completely: no Internet, no other networks, not even the firewall.')) + '</p>';
        if (!S.canBlock) {
            html += '<p class="usn-hint">' + esc(t('noBlock', 'Blocking needs UniSense 1.10 and the Network Map privilege.')) + '</p>';
        } else if (mine && !blocked) {
            html += '<p class="usn-hint">' + esc(t('selfDevice', 'This is the device you are using')) + '.</p>';
        } else {
            html += '<button type="button" class="btn ' + (blocked ? 'btn-success' : 'btn-danger') + '" data-usn-act="block">' +
                '<i class="fa fa-' + (blocked ? 'lock-open' : 'lock') + '"></i> ' + esc(blocked ? t('allowDevice', 'Allow device') : t('blockDevice', 'Block device')) + '</button>';
        }
        html += '</section><section class="usn-p-card"><h4><i class="fa fa-user-group"></i> ' + esc(t('profiles', 'Profiles')) + '</h4>';
        if (S.rules === null) {
            html += '<p class="usn-hint"><i class="fa fa-spinner fa-pulse"></i></p>';
            loadRules();
        } else if (S.rules === false) {
            html += '<p>' + esc(t('rulesShield', 'Pause, bedtime and stricter browsing are set in profiles, in Shield.')) + '</p>';
        } else {
            var mineProfiles = S.rules.profiles.filter(function (p) { return p.devices.indexOf(mac) !== -1; });
            var state = {};
            (S.rules.states || []).forEach(function (x) { state[x.uuid] = x; });
            html += mineProfiles.length ? '<ul class="usn-p-list">' + mineProfiles.map(function (p) {
                var st = state[p.uuid] || {};
                var what = [p.strict ? t('strict', 'Stricter browsing') : '', p.bedtime ? t('bedtime', 'Bedtime') + ' ' + p.wd_from + '–' + p.wd_to : '']
                    .filter(Boolean).join(' · ');
                return '<li><b>' + esc(p.name) + '</b>' + (st.state === 'paused' ? ' <span class="usn-chip usn-chip-warn">' + esc(t('paused', 'Paused')) + '</span>' :
                    st.state === 'bedtime' ? ' <span class="usn-chip usn-chip-neutral">' + esc(t('bedtime', 'Bedtime')) + '</span>' : '') +
                    (what ? '<small>' + esc(what) + '</small>' : '') + '</li>';
            }).join('') + '</ul>' : '<p>' + esc(t('noProfile', 'Not in any profile.')) + '</p>';
            if (S.rules.quarantine.indexOf(mac) !== -1) {
                html += '<p><span class="usn-chip usn-chip-warn">' + esc(t('quarantined', 'Quarantined')) + '</span></p>';
            }
        }
        html += '<a class="btn btn-default btn-sm" href="/ui/unisense/shield#profiles">' + esc(t('openProfiles', 'Open profiles')) + ' <i class="fa fa-arrow-right"></i></a></section>';
        return html;
    }

    /* the address of a page, as this GUI's own menu has it (so only what is installed and allowed) */
    function menuLink(prefix) {
        var a = document.querySelector('#mainmenu a[href^="' + prefix + '"]');
        return a ? a.getAttribute('href') : '';
    }

    /* where in OPNsense to change things about this device: each says where it goes; what the
       page needs (the MAC, the IP) is copied first */
    function manageActions(d) {
        var ip4 = d.ips.filter(function (i) { return i.indexOf(':') === -1; })[0] || '';
        var ip = ip4 || d.ips[0] || '';
        var host = (S.labels[d.mac] && S.labels[d.mac].name) || d.hostname || '';
        var out = [];
        var add = function (icon, title, where, href, copy, note) {
            if (href) {
                out.push({ icon: icon, title: title, where: where, href: href, copy: copy || '', note: note || '' });
            }
        };
        var res = t('reserve', 'Give it a fixed IP address');
        var resText = t('reserveText', 'Add a reservation with its MAC address');
        if (menuLink('/ui/kea/')) {
            add('fa-thumbtack', res, 'Services › Kea DHCP › Kea DHCPv4 › Reservations', menuLink('/ui/kea/dhcp/v4') && '/ui/kea/dhcp/v4#reservations', d.mac, resText);
        }
        if (menuLink('/ui/dnsmasq/')) {
            add('fa-thumbtack', res, 'Services › Dnsmasq DNS & DHCP › Hosts', '/ui/dnsmasq/settings#hosts', d.mac, resText);
        }
        if (menuLink('/services_dhcp.php')) {
            add('fa-thumbtack', res, 'Services › ISC DHCPv4 › ' + (d.ifname || 'LAN') + ' › static mapping',
                '/services_dhcp_edit.php?if=' + encodeURIComponent(d.ifid || 'lan') + '&mac=' + encodeURIComponent(d.mac) +
                (host ? '&hostname=' + encodeURIComponent(host.replace(/[^A-Za-z0-9-]/g, '-')) : ''), d.mac, resText);
        }
        add('fa-signature', t('dnsName', 'Give it a name in local DNS'), 'Services › Unbound DNS › Overrides', menuLink('/ui/unbound/overrides'), ip,
            t('dnsText', 'Other devices then find it by name'));
        add('fa-list-check', t('fwRules', 'Firewall rules for it'), 'Firewall › Rules', menuLink('/ui/firewall/filter') || menuLink('/firewall_rules.php'), ip,
            t('fwText', 'Allow or block single ports or services'));
        add('fa-gauge', t('shaper', 'Limit its speed'), 'Firewall › Shaper', menuLink('/ui/trafficshaper'), ip,
            t('shaperText', 'A pipe and a rule with its address'));
        add('fa-power-off', t('wol', 'Wake it up'), 'Services › Wake on LAN', menuLink('/ui/wol'), d.mac, t('wolText', 'Wake on LAN with its MAC address'));
        add('fa-satellite-dish', t('ping', 'Ping it'), 'Interfaces › Diagnostics › Ping', menuLink('/ui/diagnostics/ping'), ip);
        add('fa-route', t('trace', 'Trace the route to it'), 'Interfaces › Diagnostics › Trace Route', menuLink('/ui/diagnostics/traceroute'), ip);
        add('fa-table-list', t('leases', 'DHCP leases'), 'Services › DHCP › Leases',
            menuLink('/ui/kea/dhcp/leases4') || menuLink('/ui/dnsmasq/leases') || menuLink('/status_dhcp_leases.php'), d.mac);
        add('fa-network-wired', t('arp', 'ARP table'), 'Interfaces › Diagnostics › ARP Table', menuLink('/ui/diagnostics/interface/arp'), d.mac);
        return out;
    }

    function panelManage(d) {
        var acts = manageActions(d);
        var ip4 = d.ips.filter(function (i) { return i.indexOf(':') === -1; })[0] || '';
        S.manage = acts;
        return '<p class="usn-hint usn-p-lead">' + esc(t('manageLead', 'Change this device in OPNsense. Each opens the right page in a new tab; what it needs is copied first.')) + '</p>' +
            '<div class="usn-act-box"><h4><i class="fa fa-share-nodes"></i> Quick Port Forward</h4>' +
            (ip4 ? '<div class="usn-pf-grid">' +
            '  <select class="form-control input-sm" id="usn-pf-proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="tcp/udp">TCP/UDP</option></select>' +
            '  <input type="number" class="form-control input-sm" id="usn-pf-ext" min="1" max="65535" placeholder="Ext Port">' +
            '  <input type="number" class="form-control input-sm" id="usn-pf-int" min="1" max="65535" placeholder="Int Port">' +
            '  <input type="text" class="form-control input-sm" id="usn-pf-desc" placeholder="Description">' +
            '  <button type="button" class="btn btn-primary btn-xs" data-usn-pf-create data-usn-pf-ip="' + esc(ip4) + '">Create NAT + Pass Rule</button>' +
            '</div><div class="usn-dialog-msg" data-usn-pf-msg></div>' : '<small class="usn-hint">Device has no IPv4 address.</small>') +
            '</div>' +
            (acts.length ? '<div class="usn-acts">' + acts.map(function (a, i) {
                return '<a class="usn-act" href="' + esc(a.href) + '" target="_blank" rel="noopener" data-usn-manage="' + i + '">' +
                    '<span class="usn-act-icon"><i class="fa ' + a.icon + '" aria-hidden="true"></i></span>' +
                    '<span class="usn-act-text"><b>' + esc(a.title) + '</b><small>' + esc(a.where) + '</small>' +
                    (a.copy ? '<small class="usn-act-copy"><i class="fa fa-copy"></i> ' + esc(a.copy) + (a.note ? ' · ' + esc(a.note) : '') + '</small>' : '') +
                    '</span><i class="fa fa-arrow-up-right-from-square usn-act-go" aria-hidden="true"></i></a>';
            }).join('') + '</div>' : '<p>' + esc(t('noManage', 'Nothing to manage here with your privileges.')) + '</p>');
    }

    function copyText(text) {
        if (!text) {
            return Promise.resolve(false);
        }
        try {
            if (navigator.clipboard && window.isSecureContext) {
                return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return false; });
            }
        } catch (e) { /* fall through */ }
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        var ok = false;
        try {
            ok = document.execCommand('copy');
        } catch (e) { /* ignore */ }
        document.body.removeChild(ta);
        return Promise.resolve(ok);
    }

    /* the profiles (Shield privilege): asked once per opened device */
    function loadRules() {
        if (S.rulesLoading) {
            return;
        }
        S.rulesLoading = true;
        fetchJson('/api/unisense/profiles/get').then(function (r) {
            S.rulesLoading = false;
            S.rules = r && r.settings ? { profiles: r.settings.profiles || [], quarantine: r.settings.quarantine || [],
                states: (r.status && r.status.profiles) || [] } : false;
            if (S.panelTab === 'rules') {
                renderPanel(true);
            }
        });
    }

    function renderPanel(force) {
        var p = panelEl();
        if (!p) {
            return;
        }
        var d = S.selected && S.devices[S.selected];
        if (!d) {
            if (S.selected) {
                closePanel();
            }
            return;
        }
        /* a form being filled in is never rebuilt by a refresh */
        if (!force && S.panelTab === 'settings') {
            return;
        }
        var k = iconKey(d);
        var up = parentOf(d.mac);
        var lt = linkType(d.mac, up && S.devices[up] ? up : '');
        var tabs = [['overview', 'fa-eye', t('overview', 'Overview')], ['settings', 'fa-gear', t('settings', 'Settings')],
            ['rules', 'fa-shield-halved', t('rules', 'Rules')], ['manage', 'fa-sliders', t('manage', 'Manage')]];
        var body = S.panelTab === 'settings' ? panelSettings(d) : S.panelTab === 'rules' ? panelRules(d) :
            S.panelTab === 'manage' ? panelManage(d) : panelOverview(d);
        var scroll = p.querySelector('.usn-p-body') ? p.querySelector('.usn-p-body').scrollTop : 0;
        p.innerHTML = '<header class="usn-p-head"><span class="usn-tile-icon"><i class="fa ' + ICONS[k] + '" aria-hidden="true"></i></span>' +
            '<span class="usn-p-title"><b id="usn-p-name">' + esc(label(d)) + '</b><small>' + esc(t('link_' + lt, LINK_NAMES[lt])) +
            (up && S.devices[up] ? ' · ' + esc(label(S.devices[up])) : '') + ' · ' + esc(d.ips[0] || d.mac) + '</small></span>' +
            '<button type="button" class="usn-p-close" data-usn-act="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
            '<nav class="usn-p-tabs" role="tablist">' + tabs.map(function (x) {
                return '<button type="button" role="tab" data-usn-tab="' + x[0] + '" aria-selected="' + (S.panelTab === x[0]) + '"><i class="fa ' + x[1] + '"></i> ' + esc(x[2]) + '</button>';
            }).join('') + '</nav><div class="usn-p-body" role="tabpanel">' + body + '</div>';
        p.querySelector('.usn-p-body').scrollTop = force ? 0 : scroll;
        /* below the page's own top bar, whatever theme draws it */
        var bar = document.querySelector('.navbar-fixed-top, .page-head');
        var top = bar && getComputedStyle(bar).position === 'fixed' ? Math.max(0, Math.round(bar.getBoundingClientRect().bottom)) : 0;
        p.style.setProperty('--usn-top', top + 'px');
        p.classList.add('is-open');
        p.setAttribute('aria-hidden', 'false');
        p.setAttribute('aria-labelledby', 'usn-p-name');
        updatePanelRate();
    }

    function updatePanelRate() {
        var el = root.querySelector('[data-usn-panel-rate]');
        var d = S.selected && S.devices[S.selected];
        if (el && d) {
            var r = deviceRate(d);
            setHtml(el, S.live && (r.in || r.out) ? '<span class="usn-p-dl"><i class="fa fa-arrow-down"></i>' + esc(fmtBits(r.in)) + '</span>' +
                '<span class="usn-p-ul"><i class="fa fa-arrow-up"></i>' + esc(fmtBits(r.out)) + '</span>' : '');
        }
    }

    function bindPanel() {
        var p = panelEl();
        p.addEventListener('click', function (e) {
            e.stopPropagation();            // never a click on the canvas behind it
            var m = e.target.closest ? e.target.closest('[data-usn-manage]') : null;
            if (m) {                        // copy what the page needs; the link opens it
                var a = (S.manage || [])[+m.getAttribute('data-usn-manage')];
                if (a && a.copy) {
                    copyText(a.copy).then(function (ok) {
                        if (ok) {
                            toast(a.copy + ' ' + t('copied', 'copied: paste it on the page that opened.'), 'info');
                        }
                    });
                }
                return;
            }
            var uact = e.target.closest ? e.target.closest('[data-usn-uact]') : null;
            if (uact) {
                var actName = uact.getAttribute('data-usn-uact');
                var umac = uact.getAttribute('data-usn-umac');
                if (actName === 'restart' && S.confirmRestart !== umac) {
                    S.confirmRestart = umac;
                    renderPanel(true);
                    return;
                }
                if (actName === 'upgrade' && S.confirmUpgrade !== umac) {
                    S.confirmUpgrade = umac;
                    renderPanel(true);
                    return;
                }
                S.confirmRestart = null;
                S.confirmUpgrade = null;
                uact.disabled = true;
                postJson('/api/unisense/networkmap/unifi_action', { action: actName, mac: umac }).then(function (res) {
                    uact.disabled = false;
                    if (res && res.ok) {
                        if (S.devices[umac] && S.devices[umac].unifi) {
                            if (actName === 'locate' || actName === 'unlocate') {
                                S.devices[umac].unifi.locating = (actName === 'locate');
                            } else if (actName === 'authorize_guest' || actName === 'unauthorize_guest') {
                                S.devices[umac].unifi.authorized = (actName === 'authorize_guest');
                            }
                        }
                        toast(actName === 'reconnect' ? 'Wi-Fi client reconnected.' :
                            actName === 'restart' ? 'Access point restart requested.' :
                            actName === 'upgrade' ? 'AP firmware upgrade started.' :
                            actName === 'authorize_guest' ? 'Guest device authorized.' :
                            actName === 'unauthorize_guest' ? 'Guest authorization revoked.' :
                            actName === 'rf_scan' ? 'RF environment scan started on AP.' :
                            actName === 'locate' ? 'AP LED locate started.' : 'AP LED locate stopped.', 'info');
                        renderAll();
                    } else {
                        toast((res && res.error) || 'UniFi action failed.', 'error');
                    }
                });
                return;
            }
            var portPoe = e.target.closest ? e.target.closest('[data-usn-port-poe]') : null;
            if (portPoe) {
                var sMac = portPoe.getAttribute('data-usn-umac');
                var sIdx = parseInt(portPoe.getAttribute('data-usn-port-poe'), 10);
                var sNext = portPoe.getAttribute('data-usn-poenext');
                portPoe.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'port_set', mac: sMac, port_idx: sIdx, poe_mode: sNext }).then(function (res) {
                    portPoe.disabled = false;
                    toast((res && res.ok) ? ('Port #' + sIdx + ' PoE set to ' + sNext + '.') : ((res && res.error) || 'Could not update switch port.'), (res && res.ok) ? 'info' : 'error');
                    if (res && res.ok) { refresh(true); }
                });
                return;
            }
            var fixBtn = e.target.closest ? e.target.closest('[data-usn-ufix-save]') : null;
            if (fixBtn) {
                var fmac = fixBtn.getAttribute('data-usn-umac');
                var fon = !!p.querySelector('[data-usn-ufix-on]').checked;
                var fip = String(p.querySelector('[data-usn-ufix-ip]').value || '').trim();
                fixBtn.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'client_save', mac: fmac, use_fixedip: fon, fixed_ip: fip }).then(function (res) {
                    fixBtn.disabled = false;
                    if (res && res.ok && S.devices[fmac] && S.devices[fmac].unifi) {
                        S.devices[fmac].unifi.use_fixedip = fon;
                        S.devices[fmac].unifi.fixed_ip = fip;
                    }
                    toast((res && res.ok) ? (fon ? 'Pinned Fixed IP ' + fip + ' in UniFi.' : 'Disabled Fixed IP in UniFi.') : ((res && res.error) || 'Could not save Fixed IP.'), (res && res.ok) ? 'info' : 'error');
                });
                return;
            }
            var pingBtn = e.target.closest ? e.target.closest('[data-usn-ping]') : null;
            if (pingBtn) {
                var pip = pingBtn.getAttribute('data-usn-ping');
                var pout = p.querySelector('[data-usn-diag-out]');
                pingBtn.disabled = true;
                if (pout) { pout.hidden = false; pout.textContent = 'Pinging ' + pip + ' (4 probes)...'; }
                fetchJson('/api/unisense/networkmap/ping?ip=' + encodeURIComponent(pip), 15000).then(function (res) {
                    pingBtn.disabled = false;
                    if (!pout) { return; }
                    if (res && res.sent !== undefined) {
                        pout.textContent = res.recv > 0 ?
                            ('Ping OK: ' + res.recv + '/' + res.sent + ' · avg ' + res.avg_ms + ' ms (min ' + res.min_ms + ' / max ' + res.max_ms + ')') :
                            ('No reply (' + res.loss_pct + '% loss)');
                    } else {
                        pout.textContent = (res && res.error) || 'Ping failed.';
                    }
                });
                return;
            }
            var wolBtn = e.target.closest ? e.target.closest('[data-usn-wol]') : null;
            if (wolBtn) {
                var wmac = wolBtn.getAttribute('data-usn-wol');
                var wip = wolBtn.getAttribute('data-usn-wip') || '';
                wolBtn.disabled = true;
                postJson('/api/unisense/networkmap/wol', { mac: wmac, ip: wip }).then(function (res) {
                    wolBtn.disabled = false;
                    toast((res && res.ok) ? ('Wake-on-LAN packet sent to ' + wmac + '.') : ((res && res.error) || 'Wake-on-LAN failed.'), (res && res.ok) ? 'info' : 'error');
                });
                return;
            }
            var watchBtn = e.target.closest ? e.target.closest('[data-usn-ut-watch]') : null;
            if (watchBtn) {
                var wtMac = watchBtn.getAttribute('data-usn-ut-watch');
                watchBtn.disabled = true;
                postJson('/api/unisense/networkmap/toolkit_cmd', { op: 'stalk_add', mac: wtMac }).then(function (res) {
                    watchBtn.disabled = false;
                    toast((res && res.ok) ? ('Added ' + wtMac + ' to Wi-Fi Stalker.') : ((res && res.error) || 'Could not track device.'), (res && res.ok) ? 'info' : 'error');
                    if (res && res.ok) { openUiToolkitModal('stalker'); }
                });
                return;
            }
            var arrOpenBtn = e.target.closest ? e.target.closest('[data-usn-ut-arrest-open]') : null;
            if (arrOpenBtn) {
                S.toolkitTargetMac = arrOpenBtn.getAttribute('data-usn-ut-arrest-open') || '';
                S.toolkitDryRun = null;
                openUiToolkitModal('arrest');
                return;
            }
            var pfBtn = e.target.closest ? e.target.closest('[data-usn-pf-create]') : null;
            if (pfBtn) {
                var pfIp = pfBtn.getAttribute('data-usn-pf-ip');
                var extP = parseInt(p.querySelector('#usn-pf-ext').value, 10);
                var intP = parseInt(p.querySelector('#usn-pf-int').value, 10) || extP;
                var proto = String(p.querySelector('#usn-pf-proto').value || 'tcp');
                var descr = String(p.querySelector('#usn-pf-desc').value || ('Forward ' + extP)).trim();
                var pfMsg = p.querySelector('[data-usn-pf-msg]');
                pfBtn.disabled = true;
                postJson('/api/unisense/networkmap/port_forward', { protocol: proto, ext_port: extP, target_ip: pfIp, int_port: intP, descr: descr }).then(function (res) {
                    pfBtn.disabled = false;
                    if (pfMsg) {
                        pfMsg.textContent = (res && res.ok) ? ('Created WAN ' + proto.toUpperCase() + ':' + extP + ' -> ' + pfIp + ':' + intP + '.') : ((res && res.error) || 'Failed to create port forward.');
                        pfMsg.classList.toggle('is-ok', !!(res && res.ok));
                    }
                });
                return;
            }
            var poec = e.target.closest ? e.target.closest('[data-usn-poe-cycle]') : null;
            if (poec) {
                var pMac = poec.getAttribute('data-usn-umac');
                var pIdx = parseInt(poec.getAttribute('data-usn-poe-cycle'), 10);
                poec.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'poe_cycle', mac: pMac, port_idx: pIdx }).then(function (res) {
                    poec.disabled = false;
                    toast((res && res.ok) ? ('PoE power-cycle requested for port #' + pIdx + '.') : ((res && res.error) || 'PoE power-cycle failed.'), (res && res.ok) ? 'info' : 'error');
                });
                return;
            }
            var uren = e.target.closest ? e.target.closest('[data-usn-urename-save]') : null;
            if (uren) {
                var rmac = uren.getAttribute('data-usn-umac');
                var rin = p.querySelector('[data-usn-urename-input]');
                var rname = rin ? String(rin.value || '').trim() : '';
                if (!rname) {
                    toast('Enter a UniFi alias first.', 'error');
                    return;
                }
                uren.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'client_save', mac: rmac, name: rname }).then(function (res) {
                    uren.disabled = false;
                    if (res && res.ok) {
                        if (S.devices[rmac] && S.devices[rmac].unifi) {
                            S.devices[rmac].unifi.name = rname;
                        }
                        toast('Saved client alias in UniFi.', 'info');
                        renderAll();
                    } else {
                        toast((res && res.error) || 'Could not update UniFi alias.', 'error');
                    }
                });
                return;
            }
            var b = e.target.closest ? e.target.closest('[data-usn-tab], [data-usn-act], [data-usn-goto], .usn-icon-opt') : null;
            if (!b) {
                return;
            }
            if (b.hasAttribute('data-usn-tab')) {
                S.panelTab = b.getAttribute('data-usn-tab');
                S.panelMsg = '';
                renderPanel(true);
                var tb = p.querySelector('[data-usn-tab="' + S.panelTab + '"]');
                if (tb) {
                    tb.focus({ preventScroll: true });
                }
            } else if (b.hasAttribute('data-usn-goto')) {
                e.preventDefault();
                openDevice(b.getAttribute('data-usn-goto'), 'overview');
            } else if (b.classList.contains('usn-icon-opt')) {
                p.querySelectorAll('.usn-icon-opt').forEach(function (x) { x.setAttribute('aria-pressed', 'false'); });
                b.setAttribute('aria-pressed', 'true');
            } else {
                var act = b.getAttribute('data-usn-act');
                if (act === 'close') {
                    closePanel();
                } else if (act === 'save') {
                    save(S.selected, false);
                } else if (act === 'reset') {
                    save(S.selected, true);
                } else if (act === 'block') {
                    toggleBlock(S.selected);
                }
            }
        });
        p.addEventListener('input', function (e) {
            if (e.target.classList && e.target.classList.contains('usn-through-find')) {
                var q = String(e.target.value || '').toLowerCase();
                p.querySelectorAll('.usn-through-opt').forEach(function (o) {
                    o.hidden = !!q && o.textContent.toLowerCase().indexOf(q) === -1 && !o.querySelector('input').checked;
                });
            }
        });
        p.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' && e.target.id === 'usn-name') {
                e.preventDefault();
                save(S.selected, false);
            }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && S.selected && !document.querySelector('.modal.in')) {
                closePanel();
            }
        });
    }

    /* "Connected via" and "Connected through this device" in a device's window */
    function viaHtml(d, net) {
        var mac = d.mac;
        var below = descendants(mac);
        var above = ancestors(mac);
        var unifiActive = !!(S.unifi && S.unifi.ok && S.unifi.enabled);
        var same = Object.keys(S.devices).filter(function (m) {
            if (m === mac) {
                return false;
            }
            if (S.devices[m].ifid === d.ifid) {
                return true;
            }
            return unifiActive && ['ap', 'switch', 'router'].indexOf(iconKey(S.devices[m])) !== -1;
        });
        var infra = function (m) {
            return ['ap', 'switch', 'router'].indexOf(iconKey(S.devices[m])) !== -1 ? 0 : 1;
        };
        var byName = function (a, b) {
            return infra(a) - infra(b) || label(S.devices[a]).localeCompare(label(S.devices[b]));
        };
        var cur = parentOf(mac);
        var opts = '<option value="">' + esc(t('viaNetwork', 'Directly to') + ' ' + (net ? net.name : t('network', 'the network'))) + '</option>' +
            same.filter(function (m) { return !below[m]; }).sort(byName).map(function (m) {
                var o = S.devices[m];
                return '<option value="' + esc(m) + '"' + (m === cur ? ' selected' : '') + '>' + esc(label(o)) +
                    (o.ips[0] ? ' · ' + esc(o.ips[0]) : '') + '</option>';
            }).join('');
        var kids = same.filter(function (m) { return !above[m]; }).sort(function (a, b) {
            var ka = parentOf(a) === mac ? 0 : 1, kb = parentOf(b) === mac ? 0 : 1;
            return ka - kb || label(S.devices[a]).localeCompare(label(S.devices[b]));
        });
        var nKids = kids.filter(function (m) { return parentOf(m) === mac; }).length;
        var open = nKids || infra(mac) === 0;
        return '<div class="form-group usn-via"><label for="usn-via">' + esc(t('via', 'Connected via')) + '</label>' +
            '<select id="usn-via" class="form-control">' + opts + '</select>' +
            '<small class="usn-hint">' + esc(t('viaHint', 'An access point or switch it connects through. The firewall cannot see this, so it is up to you; its wire on the map starts there.')) + '</small></div>' +
            (kids.length ? '<details class="usn-through"' + (open ? ' open' : '') + '><summary>' +
                esc(t('through', 'Devices connected through this')) + ' <span class="usn-chip">' + nKids + '</span></summary>' +
                (kids.length > 6 ? '<input type="search" class="form-control input-sm usn-through-find" placeholder="' + esc(t('find', 'Find a device')) + '">' : '') +
                '<div class="usn-through-list">' + kids.map(function (m) {
                    var o = S.devices[m];
                    var p = parentOf(m);
                    var elsewhere = p && p !== mac && S.devices[p] ? ' · ' + esc(t('now', 'now via')) + ' ' + esc(label(S.devices[p])) : '';
                    return '<label class="usn-through-opt"><input type="checkbox" value="' + esc(m) + '"' + (p === mac ? ' checked' : '') + '>' +
                        '<i class="fa ' + ICONS[iconKey(o)] + '" aria-hidden="true"></i><span><b>' + esc(label(o)) + '</b><small>' +
                        esc(o.ips[0] || m) + elsewhere + '</small></span></label>';
                }).join('') + '</div></details>' : '');
    }

    /* save one device's label: what is not given stays as it was; nothing left: removed */
    function putLabel(mac, patch) {
        var l = S.labels[mac];
        var next = { name: l ? l.name : '', icon: l ? l.icon : '', parent: l ? (l.parent || '') : '', link: l ? (l.link || '') : '',
            port: l ? (l.port || '') : '', color: l ? (l.color || '') : '', room: l ? (l.room || '') : '' };
        Object.keys(patch).forEach(function (k) {
            next[k] = patch[k];
        });
        var req;
        var empty = !next.name && !next.icon && !next.parent && !next.link && !next.port && !next.color && !next.room;
        if (empty) {
            req = l ? postJson('/api/unisense/networkmap/del_device/' + encodeURIComponent(l.uuid), {}) :
                Promise.resolve({ result: 'deleted' });
        } else {
            var body = { device: { mac: mac, name: next.name, icon: next.icon, parent: next.parent, link: next.link, port: next.port, color: next.color, room: next.room } };
            req = l ? postJson('/api/unisense/networkmap/set_device/' + encodeURIComponent(l.uuid), body) :
                postJson('/api/unisense/networkmap/add_device', body);
        }
        return req.then(function (res) {
            if (res && (res.result === 'saved' || res.result === 'deleted')) {
                if (empty) {
                    delete S.labels[mac];
                } else {
                    S.labels[mac] = { uuid: res.uuid || (l && l.uuid) || '', name: next.name, icon: next.icon, parent: next.parent, link: next.link,
                        port: next.port, color: next.color, room: next.room };
                }
            }
            return res;
        });
    }

    /* save the panel's settings; reset: only the name and icon go back to what was detected */
    function save(mac, reset) {
        var p = panelEl();
        var d = S.devices[mac];
        if (!p || !d) {
            return;
        }
        var msg = function (text, ok) {
            var el = p.querySelector('.usn-dialog-msg');
            if (el) {
                el.textContent = text;
                el.classList.toggle('is-ok', !!ok);
            }
        };
        var nameEl = p.querySelector('#usn-name');
        var name = reset || !nameEl ? '' : String(nameEl.value || '').trim();
        var roomEl = p.querySelector('#usn-room');
        var room = reset || !roomEl ? '' : String(roomEl.value || '').trim();
        var pressed = p.querySelector('.usn-icon-opt[aria-pressed="true"]');
        var icon = reset || !pressed ? '' : pressed.getAttribute('data-icon');
        msg('');
        if (name.length > 64 || /[<>\x00-\x1f\x7f]/.test(name)) {
            msg(t('nameError', 'Use up to 64 characters (no < or >).'));
            return;
        }
        if (icon === 'auto') {
            icon = '';
        }
        var own = { name: name, icon: icon, room: room };
        var changes = [];
        if (!reset) {
            var via = p.querySelector('#usn-via');
            if (via) {
                own.parent = normMac(via.value) || '';
            }
            var lk = p.querySelector('input[name="usn-link"]:checked');
            own.link = lk ? lk.value : '';
            var pt = p.querySelector('#usn-port');
            if (pt) {
                own.port = own.parent ? '' : pt.value;   // a port only for what plugs into the firewall
            }
            /* devices ticked (or unticked) under "connected through this" */
            p.querySelectorAll('.usn-through-list input[type="checkbox"]').forEach(function (cb) {
                var m = normMac(cb.value);
                if (!m || m === own.parent) {
                    return;
                }
                var was = parentOf(m) === mac;
                if (cb.checked !== was) {
                    changes.push([m, { parent: cb.checked ? mac : '' }]);
                }
            });
        }
        changes.unshift([mac, own]);
        var buttons = p.querySelectorAll('.usn-p-actions .btn');
        buttons.forEach(function (b) { b.disabled = true; });
        /* one after the other: each is a configuration save */
        var chain = Promise.resolve(null);
        var failed = null;
        changes.forEach(function (c) {
            chain = chain.then(function () {
                if (failed) {
                    return null;
                }
                return putLabel(c[0], c[1]).then(function (res) {
                    if (!(res && (res.result === 'saved' || res.result === 'deleted'))) {
                        failed = res || {};
                    }
                });
            });
        });
        chain.then(function () {
            buttons.forEach(function (b) { b.disabled = false; });
            if (!failed) {
                S.panelMsg = t('saved', 'Saved.');
                renderAll();
                renderPanel(true);
                var el = p.querySelector('.usn-dialog-msg');
                if (el) {
                    el.classList.add('is-ok');
                }
                /* sync uuids with the server */
                fetchJson('/api/unisense/networkmap/search_device').then(function (data) {
                    if (data) {
                        var labels = {};
                        rows(data).forEach(function (r) {
                            var m = normMac(r && r.mac);
                            if (m) {
                                labels[m] = { uuid: r.uuid, name: String(r.name || ''), icon: String(r.icon || ''),
                                    parent: normMac(r.parent) || '', link: String(r.link || ''), port: String(r.port || ''), color: String(r.color || ''), room: String(r.room || '') };
                            }
                        });
                        S.labels = labels;
                        renderAll();
                    }
                });
                return;
            }
            var text = t('saveError', 'Could not save the device label.');
            if (failed.validations && typeof failed.validations === 'object') {
                var v = Object.keys(failed.validations).map(function (k) { return failed.validations[k]; });
                if (v.length) {
                    text = v.join(' ');
                }
            } else if (failed.errorMessage) {
                text = failed.errorMessage;
            }
            msg(text);
        });
    }

    /* ------------------------------------------- SSID stats, onboarding & SVG */
    function renderSsidBar() {
        var bar = root.querySelector('[data-usn="ssid-bar"]');
        if (!bar) {
            return;
        }
        var u = S.unifi;
        if (!(u && u.ok && u.enabled)) {
            bar.hidden = true;
            setHtml(bar, '');
            return;
        }
        var stats = {};
        Object.keys(S.devices).forEach(function (mk) {
            var dev = S.devices[mk];
            var du = dev && dev.unifi;
            if (!du || du.link !== 'wifi' || !du.essid) {
                return;
            }
            var st = stats[du.essid] || (stats[du.essid] = { online: 0, inBps: 0, outBps: 0, dayBytes: 0 });
            if (dev.online) {
                st.online++;
            }
            if (S.live) {
                var rt = deviceRate(dev);
                st.inBps += rt.in;
                st.outBps += rt.out;
            }
            if (S.usage && S.usage[mk] && Array.isArray(S.usage[mk].day)) {
                st.dayBytes += (+S.usage[mk].day[0] || 0) + (+S.usage[mk].day[1] || 0);
            }
        });
        var ssids = Object.keys(stats).sort();
        if (!ssids.length) {
            bar.hidden = true;
            setHtml(bar, '');
            return;
        }
        bar.hidden = false;
        var appsHtml = '';
        if (u.controller && u.controller.url && Array.isArray(u.controller.apps) && u.controller.apps.length) {
            var appMeta = { network: ['fa-wifi', 'Network', '/proxy/network'], protect: ['fa-video', 'Protect', '/proxy/protect'],
                access: ['fa-id-card', 'Access', '/proxy/access'], talk: ['fa-phone', 'Talk', '/proxy/talk'] };
            appsHtml = u.controller.apps.map(function (ak) {
                var m = appMeta[ak];
                if (!m) { return ''; }
                return '<a class="usn-uapp-chip" href="' + esc(u.controller.url + m[2]) + '" target="_blank" rel="noopener">' +
                    '<i class="fa ' + m[0] + '" aria-hidden="true"></i> ' + esc(m[1]) + '</a>';
            }).join('');
        }
        setHtml(bar, ssids.map(function (name) {
            var st = stats[name];
            var active = S.ssidFilter === name;
            var meta = [st.online + ' online'];
            if (S.live && (st.inBps || st.outBps)) {
                meta.push('↓ ' + fmtBits(st.inBps) + ' · ↑ ' + fmtBits(st.outBps));
            }
            if (S.usage && st.dayBytes > 0) {
                meta.push('24h: ' + fmtBytesLong(st.dayBytes));
            }
            return '<button type="button" class="usn-ssid-card' + (active ? ' is-active' : '') + '" data-usn-ssid-pick="' + esc(name) + '">' +
                '<i class="fa fa-wifi" aria-hidden="true"></i><b>' + esc(name) + '</b>' +
                '<span class="usn-ssid-card-meta">' + esc(meta.join(' · ')) + '</span></button>';
        }).join('') + appsHtml);
    }

    function renderOnboardBanner() {
        var ob = root.querySelector('[data-usn="onboard"]');
        if (!ob) {
            return;
        }
        if (S.onboardDismissed || (S.unifi && S.unifi.enabled)) {
            ob.hidden = true;
            setHtml(ob, '');
            return;
        }
        if (S.onboardFound) {
            var fc = S.onboardFound;
            var desc = (fc.flavor === 'unifi-os' ? 'UniFi OS' : 'UniFi Network') +
                (fc.name ? ' · ' + fc.name : '') + ' (' + fc.url + ')';
            ob.hidden = false;
            setHtml(ob,
                '<span><i class="fa fa-wand-magic-sparkles" aria-hidden="true"></i> <b>UniFi controller detected on your LAN:</b> ' + esc(desc) + '</span>' +
                '<span class="usn-onboard-acts">' +
                '<button type="button" class="btn btn-primary btn-xs" data-usn-onboard="connect">Connect UniFi</button>' +
                '<button type="button" class="btn btn-default btn-xs" data-usn-onboard="dismiss">Dismiss</button>' +
                '</span>');
            return;
        }
        if (!S.onboardChecked && S.loaded) {
            S.onboardChecked = true;
            fetchJson('/api/unisense/networkmap/unifi_discover', 12000).then(function (res) {
                var list = (res && Array.isArray(res.controllers)) ? res.controllers : [];
                if (list.length) {
                    S.onboardFound = list[0];
                    renderOnboardBanner();
                }
            });
        }
    }

    function exportTopologySvg() {
        if (!S.layout || !Array.isArray(S.layout.nodes) || !S.layout.nodes.length) {
            toast('Switch to Map view to export topology SVG.', 'info');
            return;
        }
        var lay = S.layout;
        var w = Math.max(400, Math.ceil(lay.w || 800));
        var h = Math.max(300, Math.ceil(lay.h || 600));
        var wires = root.querySelector('[data-usn="wires"]');
        var wireSvg = wires ? wires.innerHTML : '';
        var nodeSvg = lay.nodes.map(function (nd) {
            var title = nd.kind === 'internet' ? 'Internet' :
                nd.kind === 'fw' ? ((S.system && S.system.name) || 'OPNsense') :
                    (nd.d ? label(nd.d) : nd.id);
            var sub = nd.d ? ((nd.d.ips && nd.d.ips[0]) || nd.d.mac || '') : '';
            var isAp = nd.d && nd.d.unifi && nd.d.unifi.kind === 'ap';
            var fill = isAp ? '#eff6ff' : '#ffffff';
            var stroke = nd.d && !nd.d.online ? '#cbd5e1' : isAp ? '#3b82f6' : '#94a3b8';
            return '<g transform="translate(' + Math.round(nd.x) + ',' + Math.round(nd.y) + ')">' +
                '<rect width="' + Math.round(nd.w) + '" height="' + Math.round(nd.h) + '" rx="10" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.5"/>' +
                '<text x="12" y="24" font-family="system-ui,-apple-system,sans-serif" font-size="13" font-weight="600" fill="#0f172a">' + esc(title) + '</text>' +
                (sub ? '<text x="12" y="42" font-family="system-ui,-apple-system,sans-serif" font-size="11" fill="#475569">' + esc(sub) + '</text>' : '') +
                '</g>';
        }).join('');
        var doc = '<?xml version="1.0" encoding="UTF-8"?>\n' +
            '<svg xmlns="http://www.w3.org/2000/svg" width="' + w + '" height="' + h + '" viewBox="0 0 ' + w + ' ' + h + '">' +
            '<style>.usn-link-base{fill:none;stroke:#94a3b8;stroke-width:2}.usn-link-hit{fill:none;stroke:transparent}.usn-link-flow{display:none}.usn-wire.is-wifi .usn-link-base{stroke-dasharray:5 5;stroke:#3b82f6}</style>' +
            '<rect width="' + w + '" height="' + h + '" fill="#f8fafc"/>' +
            wireSvg + nodeSvg + '</svg>';
        try {
            var blob = new Blob([doc], { type: 'image/svg+xml;charset=utf-8' });
            var url = URL.createObjectURL(blob);
            var a = document.createElement('a');
            a.href = url;
            a.download = 'unisense-topology.svg';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
            toast('Topology exported as SVG.', 'info');
        } catch (err) {
            toast('Could not export SVG in this browser.', 'error');
        }
    }

    /* ---------------------------------------------------- UniFi OS modal */
    function unifiModalEl() {
        return root.querySelector('[data-usn="unifi-modal"]');
    }

    function openUnifiModal() {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        el.hidden = false;
        el.innerHTML = '<div class="usn-modal-card"><div class="usn-loading"><i class="fa fa-spinner fa-pulse"></i></div></div>';
        fetchJson('/api/unisense/networkmap/unifi_settings').then(function (data) {
            var cfg = (data && data.unifi) || { enabled: false, url: '', site: 'default', auth_mode: 'auto', username: '', password: false, api_key: false, verify_tls: false, block_wifi: false, ap_alerts: true };
            if (!cfg.url && S.onboardFound && S.onboardFound.url) {
                cfg.url = S.onboardFound.url;
            }
            S.unifiCfg = cfg;
            renderUnifiModal(cfg);
        });
    }

    function closeUnifiModal() {
        var el = unifiModalEl();
        if (el) {
            el.hidden = true;
            el.innerHTML = '';
        }
    }

    function renderUnifiModal(cfg) {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        var u = S.unifi;
        var statusLine = '';
        if (u && u.enabled && u.ok && u.controller) {
            var c = u.controller;
            var flavorText = c.flavor === 'unifi-os' ? 'UniFi OS' : 'UniFi Network (Legacy)';
            statusLine = '<div class="usn-unifi-banner is-ok"><i class="fa fa-circle-check"></i><span>' +
                esc(flavorText + (c.name ? ' · ' + c.name : '') + (c.version ? ' v' + c.version : '') + ' · ' + c.url + ' (' + c.auth + ')') +
                '</span></div>';
        } else if (u && u.enabled && u.error) {
            statusLine = '<div class="usn-unifi-banner is-err"><i class="fa fa-triangle-exclamation"></i><span>' + esc(u.error) + '</span></div>';
        }
        el.innerHTML = '<div class="usn-modal-card">' +
            '<header class="usn-modal-head">' +
            '  <span><i class="fa fa-wifi" aria-hidden="true"></i> <b>UniFi OS / Network Integration</b></span>' +
            '  <button type="button" class="usn-p-close" data-usn-umodal="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button>' +
            '</header>' +
            '<div class="usn-modal-body">' + statusLine +
            '  <label class="usn-switch usn-umodal-enable"><input type="checkbox" id="usn-u-enabled"' + (cfg.enabled ? ' checked' : '') + '> <span>Pull access points, switches and client topology from UniFi</span></label>' +
            '  <div class="form-group">' +
            '    <label for="usn-u-url">Controller URL or IP</label>' +
            '    <div class="usn-url-row">' +
            '      <input id="usn-u-url" type="text" class="form-control" value="' + esc(cfg.url || '') + '" placeholder="Leave empty to auto-discover on your network">' +
            '      <button type="button" class="btn btn-default" data-usn-umodal="discover"><i class="fa fa-magnifying-glass"></i> Scan</button>' +
            '    </div>' +
            '    <small class="usn-hint">Automatically detects UniFi OS (:11443, :1443, :443) and older UniFi Network Server (:8443).</small>' +
            '    <div class="usn-found-list" data-usn-umodal="found" hidden></div>' +
            '  </div>' +
            '  <div class="usn-grid-2">' +
            '    <div class="form-group"><label for="usn-u-site">Site</label>' +
            '      <div class="usn-url-row">' +
            '        <input id="usn-u-site" type="text" class="form-control" value="' + esc(cfg.site || 'default') + '">' +
            '        <button type="button" class="btn btn-default btn-sm" data-usn-umodal="sites" title="Fetch sites from controller">Sites</button>' +
            '      </div>' +
            '      <div class="usn-found-list" data-usn-umodal="sites-list" hidden></div>' +
            '    </div>' +
            '    <div class="form-group"><label for="usn-u-auth">Authentication</label>' +
            '      <select id="usn-u-auth" class="form-control">' +
            '        <option value="auto"' + (cfg.auth_mode === 'auto' ? ' selected' : '') + '>Auto (API key, then local)</option>' +
            '        <option value="api_key"' + (cfg.auth_mode === 'api_key' ? ' selected' : '') + '>API key</option>' +
            '        <option value="local"' + (cfg.auth_mode === 'local' ? ' selected' : '') + '>Local account</option>' +
            '      </select></div>' +
            '  </div>' +
            '  <div class="form-group">' +
            '    <label for="usn-u-key">API key <small class="usn-hint-inline">(Settings &rsaquo; Integrations in UniFi OS)</small></label>' +
            '    <div class="usn-url-row">' +
            '      <input id="usn-u-key" type="password" class="form-control" autocomplete="new-password" placeholder="' + (cfg.api_key ? 'Saved (enter new key to replace)' : 'Optional X-API-KEY') + '">' +
            (cfg.api_key ? '<button type="button" class="btn btn-default btn-sm" data-usn-umodal="clear-key">Clear</button>' : '') +
            '    </div>' +
            '  </div>' +
            '  <div class="usn-grid-2">' +
            '    <div class="form-group"><label for="usn-u-user">Local username</label>' +
            '      <input id="usn-u-user" type="text" class="form-control" autocomplete="off" value="' + esc(cfg.username || '') + '" placeholder="Local read-only admin"></div>' +
            '    <div class="form-group"><label for="usn-u-pass">Local password</label>' +
            '      <div class="usn-url-row">' +
            '        <input id="usn-u-pass" type="password" class="form-control" autocomplete="new-password" placeholder="' + (cfg.password ? 'Saved (enter to replace)' : 'Password') + '">' +
            (cfg.password ? '<button type="button" class="btn btn-default btn-sm" data-usn-umodal="clear-pass">Clear</button>' : '') +
            '      </div></div>' +
            '  </div>' +
            '  <label class="usn-switch"><input type="checkbox" id="usn-u-tls"' + (cfg.verify_tls ? ' checked' : '') + '> <span>Verify TLS certificate (off for self-signed)</span></label>' +
            '  <label class="usn-switch"><input type="checkbox" id="usn-u-blockwifi"' + (cfg.block_wifi ? ' checked' : '') + '> <span>Also block/disconnect blocked devices on UniFi Wi-Fi</span></label>' +
            '  <label class="usn-switch"><input type="checkbox" id="usn-u-apalerts"' + (cfg.ap_alerts !== false ? ' checked' : '') + '> <span>Notify via Profiles alerts when a UniFi AP goes offline or comes back online</span></label>' +
            '  <div class="usn-dialog-msg" data-usn-umodal="msg" role="alert"></div>' +
            '</div>' +
            '<footer class="usn-modal-foot">' +
            (u && u.enabled && u.ok ? '<button type="button" class="btn btn-default" data-usn-umodal="open-manage"><i class="fa fa-sliders"></i> Manage UniFi...</button>' : '') +
            '  <button type="button" class="btn btn-default" data-usn-umodal="test"><i class="fa fa-plug"></i> Test connection</button>' +
            '  <button type="button" class="btn btn-primary" data-usn-umodal="save">Save</button>' +
            '</footer></div>';
    }

    function readUnifiForm(el) {
        return {
            enabled: !!el.querySelector('#usn-u-enabled').checked,
            url: String(el.querySelector('#usn-u-url').value || '').trim(),
            site: String(el.querySelector('#usn-u-site').value || '').trim() || 'default',
            auth_mode: String(el.querySelector('#usn-u-auth').value || 'auto'),
            api_key: String(el.querySelector('#usn-u-key').value || ''),
            username: String(el.querySelector('#usn-u-user').value || '').trim(),
            password: String(el.querySelector('#usn-u-pass').value || ''),
            verify_tls: !!el.querySelector('#usn-u-tls').checked,
            block_wifi: !!el.querySelector('#usn-u-blockwifi').checked,
            ap_alerts: !!el.querySelector('#usn-u-apalerts').checked,
            clear_api_key: el.dataset.clearKey === '1',
            clear_password: el.dataset.clearPass === '1'
        };
    }

    function computeRfIssues(manageDevs) {
        var issues = [];
        var aps = Array.isArray(manageDevs) ? manageDevs : [];
        var byChan = {};
        aps.forEach(function (ap) {
            var apName = ap.name || ap.model || ap.mac;
            var statsByRadio = {};
            (ap.radio_table_stats || []).forEach(function (rs) {
                if (rs && rs.radio) {
                    statsByRadio[rs.radio] = rs;
                }
            });
            (ap.radios || ap.radio_table || []).forEach(function (rt) {
                var st = statsByRadio[rt.radio] || {};
                var ch = rt.cur_channel || st.channel || (rt.channel && rt.channel !== 'auto' ? rt.channel : '');
                var band = rt.band || (rt.radio === 'ng' ? '2.4 GHz' : rt.radio === 'na' ? '5 GHz' : rt.radio === '6e' ? '6 GHz' : rt.radio);
                var cu = rt.cu_total !== undefined && rt.cu_total !== null ? +rt.cu_total : (st.cu_total !== undefined && st.cu_total !== null ? +st.cu_total : null);
                if (cu !== null && cu >= 70) {
                    issues.push({
                        sev: cu >= 85 ? 'crit' : 'warn',
                        title: apName + ' (' + band + ') high airtime utilization: ' + cu + '%',
                        sub: 'Consider switching channels or widening client distribution.'
                    });
                }
                if (ch) {
                    var ck = band + ':ch' + ch;
                    (byChan[ck] = byChan[ck] || []).push(apName);
                }
            });
        });
        Object.keys(byChan).forEach(function (ck) {
            if (byChan[ck].length > 1) {
                issues.push({
                    sev: 'warn',
                    title: 'Channel overlap on ' + ck.replace(':', ' ') + ' (' + byChan[ck].join(', ') + ')',
                    sub: 'Multiple APs share the same channel; assign non-overlapping channels to reduce co-channel interference.'
                });
            }
        });
        var wlansList = (S.manageData && Array.isArray(S.manageData.wlans)) ? S.manageData.wlans : [];
        wlansList.forEach(function (wl) {
            if (!wl || !wl.enabled || !wl.vlan_enabled || !wl.vlan) {
                return;
            }
            var vStr = String(wl.vlan).trim();
            var matched = S.interfaces.some(function (ifc) {
                return String(ifc.vlan_tag || '') === vStr ||
                    String(ifc.device || '').indexOf('.' + vStr) !== -1 ||
                    String(ifc.name || '').indexOf(vStr) !== -1;
            });
            if (!matched && S.interfaces.length) {
                issues.push({
                    sev: 'warn',
                    title: 'VLAN mismatch on SSID "' + (wl.name || 'SSID') + '" (VLAN ' + vStr + ')',
                    sub: 'No active OPNsense interface with VLAN tag ' + vStr + ' was detected; verify Interfaces > Other Types > VLAN and DHCP.'
                });
            }
        });
        Object.keys(S.devices).forEach(function (mk) {
            var dev = S.devices[mk];
            var du = dev && dev.unifi;
            if (!dev || !dev.online || !du || du.link !== 'wifi') {
                return;
            }
            var weak = typeof du.signal === 'number' && du.signal <= -75;
            var highRetry = typeof du.tx_retries === 'number' && du.tx_retries >= 50;
            if (weak || highRetry) {
                var reasons = [];
                if (weak) {
                    reasons.push(du.signal + ' dBm');
                }
                if (highRetry) {
                    reasons.push(du.tx_retries + ' retries');
                }
                issues.push({
                    sev: du.signal <= -82 ? 'crit' : 'warn',
                    title: 'Sticky/weak client: ' + label(dev) + ' (' + reasons.join(', ') + ')',
                    sub: (du.essid || 'Wi-Fi') + (du.ap_mac && S.devices[du.ap_mac] ? ' on ' + label(S.devices[du.ap_mac]) : ''),
                    mac: mk
                });
            }
        });
        return issues;
    }

    /* compact ISO Byte-mode QR code SVG (versions 1..5, ECC-L, mask 0) */
    function qrSvg(text) {
        var bytes = [];
        try {
            var enc = new TextEncoder().encode(String(text || ''));
            for (var bi = 0; bi < enc.length; bi++) {
                bytes.push(enc[bi]);
            }
        } catch (err) {
            return '';
        }
        var VERS = [
            [21, 19, 7, []],
            [25, 34, 10, [6, 18]],
            [29, 55, 15, [6, 22]],
            [33, 80, 20, [6, 26]],
            [37, 108, 26, [6, 30]]
        ];
        var v = -1;
        for (var vi = 0; vi < VERS.length; vi++) {
            if (bytes.length + 2 <= VERS[vi][1]) {
                v = vi;
                break;
            }
        }
        if (v < 0) {
            return '';
        }
        var sz = VERS[v][0], dcLen = VERS[v][1], ecLen = VERS[v][2], align = VERS[v][3];
        var exp = new Array(512), log = new Array(256);
        var x = 1;
        for (var gi = 0; gi < 255; gi++) {
            exp[gi] = x;
            exp[gi + 255] = x;
            log[x] = gi;
            x = x << 1;
            if (x & 256) {
                x ^= 0x11d;
            }
        }
        function rsGen(deg) {
            var p = [1];
            for (var k = 0; k < deg; k++) {
                var np = new Array(p.length + 1);
                for (var z = 0; z < np.length; z++) { np[z] = 0; }
                for (var a = 0; a < p.length; a++) {
                    np[a] ^= p[a];
                    np[a + 1] ^= p[a] ? exp[log[p[a]] + k] : 0;
                }
                p = np;
            }
            return p;
        }
        var bits = [];
        function pushBits(val, len) {
            for (var k = len - 1; k >= 0; k--) {
                bits.push((val >> k) & 1);
            }
        }
        pushBits(4, 4);
        pushBits(bytes.length, 8);
        bytes.forEach(function (by) { pushBits(by, 8); });
        pushBits(0, Math.min(4, dcLen * 8 - bits.length));
        while (bits.length % 8) { bits.push(0); }
        var pad = [0xec, 0x11], pi = 0;
        while (bits.length < dcLen * 8) {
            pushBits(pad[pi++ % 2], 8);
        }
        var dc = [];
        for (var ci = 0; ci < dcLen; ci++) {
            var val = 0;
            for (var kj = 0; kj < 8; kj++) { val = (val << 1) | bits[ci * 8 + kj]; }
            dc.push(val);
        }
        var gp = rsGen(ecLen);
        var rem = dc.concat(new Array(ecLen).fill(0));
        for (var ri = 0; ri < dcLen; ri++) {
            var coef = rem[ri];
            if (coef) {
                for (var rj = 0; rj < gp.length; rj++) {
                    rem[ri + rj] ^= gp[rj] ? exp[log[gp[rj]] + log[coef]] : 0;
                }
            }
        }
        var codewords = dc.concat(rem.slice(dcLen));
        var grid = [], used = [];
        for (var rr = 0; rr < sz; rr++) {
            grid.push(new Array(sz).fill(0));
            used.push(new Array(sz).fill(false));
        }
        function putFinder(top, left) {
            for (var dy = -1; dy <= 7; dy++) {
                for (var dx = -1; dx <= 7; dx++) {
                    var py = top + dy, px = left + dx;
                    if (py < 0 || py >= sz || px < 0 || px >= sz) { continue; }
                    var dark = (dy >= 0 && dy <= 6 && dx >= 0 && dx <= 6) &&
                        (dy === 0 || dy === 6 || dx === 0 || dx === 6 || (dy >= 2 && dy <= 4 && dx >= 2 && dx <= 4));
                    grid[py][px] = dark ? 1 : 0;
                    used[py][px] = true;
                }
            }
        }
        putFinder(0, 0);
        putFinder(0, sz - 7);
        putFinder(sz - 7, 0);
        if (align.length === 2) {
            for (var ay = -2; ay <= 2; ay++) {
                for (var ax = -2; ax <= 2; ax++) {
                    grid[align[1] + ay][align[1] + ax] = (Math.max(Math.abs(ay), Math.abs(ax)) !== 1) ? 1 : 0;
                    used[align[1] + ay][align[1] + ax] = true;
                }
            }
        }
        for (var ti = 8; ti < sz - 8; ti++) {
            grid[6][ti] = grid[ti][6] = (ti % 2 === 0) ? 1 : 0;
            used[6][ti] = used[ti][6] = true;
        }
        grid[sz - 8][8] = 1;
        used[sz - 8][8] = true;
        var fmt = 0x77c4; /* ECC-L, mask 0 */
        for (var fi = 0; fi < 15; fi++) {
            var fb = (fmt >> (14 - fi)) & 1;
            var r1 = fi < 6 ? fi : fi < 8 ? fi + 1 : sz - 15 + fi;
            var c1 = fi < 8 ? 8 : 14 - fi;
            grid[r1][8] = fb; used[r1][8] = true;
            if (fi < 7) {
                grid[sz - 1 - fi][8] = fb; used[sz - 1 - fi][8] = true;
                grid[8][fi < 6 ? fi : 7] = fb; used[8][fi < 6 ? fi : 7] = true;
            } else {
                grid[8][c1 === 8 ? 7 : c1] = fb; used[8][c1 === 8 ? 7 : c1] = true;
            }
            grid[8][sz - 15 + fi] = fb; used[8][sz - 15 + fi] = true;
        }
        var bitIdx = 0;
        var allBits = [];
        codewords.forEach(function (cw) {
            for (var bk = 7; bk >= 0; bk--) { allBits.push((cw >> bk) & 1); }
        });
        for (var col = sz - 1; col > 0; col -= 2) {
            if (col === 6) { col--; }
            for (var rowStep = 0; rowStep < sz; rowStep++) {
                var up = (((col + 1) >> 1) + (col < 6 ? 1 : 0)) % 2 === 1;
                var y = up ? sz - 1 - rowStep : rowStep;
                for (var dx2 = 0; dx2 < 2; dx2++) {
                    var cx = col - dx2;
                    if (!used[y][cx]) {
                        var bval = bitIdx < allBits.length ? allBits[bitIdx++] : 0;
                        if ((y + cx) % 2 === 0) { bval ^= 1; }
                        grid[y][cx] = bval;
                    }
                }
            }
        }
        var rects = '';
        for (var ry = 0; ry < sz; ry++) {
            for (var rx = 0; rx < sz; rx++) {
                if (grid[ry][rx]) {
                    rects += '<rect x="' + (rx + 2) + '" y="' + (ry + 2) + '" width="1" height="1"/>';
                }
            }
        }
        var tot = sz + 4;
        return '<svg class="usn-qr-svg" viewBox="0 0 ' + tot + ' ' + tot + '" shape-rendering="crispEdges">' +
            '<rect width="' + tot + '" height="' + tot + '" fill="#ffffff"/><g fill="#111827">' + rects + '</g></svg>';
    }

    function renderUnifiManageModal() {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        var md = S.manageData || {};
        var tab = S.manageTab || 'ssids';
        var tabs = [
            ['ssids', 'Wi-Fi / SSIDs'],
            ['aps', 'Access Points'],
            ['matrix', 'Channel Matrix'],
            ['vouchers', 'Guest Vouchers'],
            ['profiles', 'Bandwidth Profiles'],
            ['rf', 'RF Advisor'],
            ['insights', 'Insights'],
            ['site', 'Site & Sync']
        ];
        var nav = '<div class="usn-mtabs">' + tabs.map(function (tb) {
            return '<button type="button" class="usn-mtab' + (tab === tb[0] ? ' is-active' : '') + '" data-usn-umtab="' + tb[0] + '">' + esc(tb[1]) + '</button>';
        }).join('') + '</div>';
        var body = '';
        if (!md.ok) {
            body = '<p class="usn-pop-empty">' + esc(md.error || 'Could not load UniFi management data.') + '</p>';
        } else if (tab === 'ssids') {
            var wlans = md.wlans || [];
            var ugs = md.usergroups || [];
            body = wlans.length ? wlans.map(function (wl) {
                var id = wl._id || wl.id || '';
                var ugOpts = '<option value="">Default</option>' + ugs.map(function (ug) {
                    return '<option value="' + esc(ug.id) + '"' + (wl.usergroup_id === ug.id ? ' selected' : '') + '>' + esc(ug.name) + '</option>';
                }).join('');
                return '<div class="usn-mcard-item" data-usn-wlan-card="' + esc(id) + '">' +
                    '<div class="usn-mcard-head">' +
                    '  <b>' + esc(wl.name || 'SSID') + '</b>' +
                    '  <label class="usn-switch"><input type="checkbox" data-usn-wf="enabled"' + (wl.enabled !== false ? ' checked' : '') + '> <span>Enabled</span></label>' +
                    '</div>' +
                    '<div class="usn-grid-2">' +
                    '  <div class="form-group"><label>SSID Name</label><input type="text" class="form-control input-sm" data-usn-wf="name" value="' + esc(wl.name || '') + '"></div>' +
                    '  <div class="form-group"><label>New Passphrase <small>(optional / for QR)</small></label><input type="password" class="form-control input-sm" data-usn-wf="passphrase" autocomplete="new-password" placeholder="Leave blank to keep"></div>' +
                    '  <div class="form-group"><label>VLAN ID <small>(empty = untagged)</small></label><input type="number" class="form-control input-sm" min="2" max="4094" data-usn-wf="vlan" value="' + esc(wl.vlan_enabled && wl.vlan ? wl.vlan : '') + '" placeholder="None"></div>' +
                    '  <div class="form-group"><label>PMF</label><select class="form-control input-sm" data-usn-wf="pmf_mode">' +
                    '    <option value="disabled"' + (wl.pmf_mode === 'disabled' ? ' selected' : '') + '>Disabled</option>' +
                    '    <option value="optional"' + (wl.pmf_mode === 'optional' || !wl.pmf_mode ? ' selected' : '') + '>Optional</option>' +
                    '    <option value="required"' + (wl.pmf_mode === 'required' ? ' selected' : '') + '>Required</option>' +
                    '  </select></div>' +
                    (ugs.length ? '<div class="form-group"><label>Bandwidth Profile</label><select class="form-control input-sm" data-usn-wf="usergroup_id">' + ugOpts + '</select></div>' : '') +
                    '</div>' +
                    '<div class="usn-mcard-flags">' +
                    '  <label class="usn-switch"><input type="checkbox" data-usn-wf="hide_ssid"' + (wl.hide_ssid ? ' checked' : '') + '> <span>Hide SSID</span></label>' +
                    '  <label class="usn-switch"><input type="checkbox" data-usn-wf="wpa3_support"' + (wl.wpa3_support ? ' checked' : '') + '> <span>WPA3</span></label>' +
                    '  <label class="usn-switch"><input type="checkbox" data-usn-wf="fast_roaming_enabled"' + (wl.fast_roaming_enabled ? ' checked' : '') + '> <span>Fast Roaming (802.11r)</span></label>' +
                    '  <label class="usn-switch"><input type="checkbox" data-usn-wf="is_guest"' + (wl.is_guest ? ' checked' : '') + '> <span>Guest Isolation</span></label>' +
                    '  <label class="usn-switch"><input type="checkbox" data-usn-wf="schedule_enabled"' + (wl.schedule_enabled ? ' checked' : '') + '> <span>Schedule (Active Window)</span></label>' +
                    '</div>' +
                    '<div class="form-group"><label>Active Hours Window <small>(optional, e.g. 0600-2300 daily)</small></label>' +
                    '<input type="text" class="form-control input-sm" data-usn-wf="schedule_win" value="' + esc((wl.schedule && wl.schedule[0] && String(wl.schedule[0]).split('|')[1]) || '0600-2300') + '" placeholder="0600-2300"></div>' +
                    '<div class="usn-grid-2">' +
                    '  <div class="form-group"><label class="usn-switch"><input type="checkbox" data-usn-wf="mac_filter_enabled"' + (wl.mac_filter_enabled ? ' checked' : '') + '> <span>MAC Access Control</span></label>' +
                    '    <select class="form-control input-sm" data-usn-wf="mac_filter_policy">' +
                    '      <option value="deny"' + (wl.mac_filter_policy === 'deny' ? ' selected' : '') + '>Deny list (block selected)</option>' +
                    '      <option value="allow"' + (wl.mac_filter_policy !== 'deny' ? ' selected' : '') + '>Allow list (permit selected)</option>' +
                    '    </select></div>' +
                    '  <div class="form-group"><label>MAC Filter List <small>(comma-separated MACs)</small></label>' +
                    '    <input type="text" class="form-control input-sm" data-usn-wf="mac_filter_list" value="' + esc((wl.mac_filter_list || []).join(', ')) + '" placeholder="aa:bb:cc:11:22:33, ..."></div>' +
                    '</div>' +
                    '<div class="usn-mcard-head">' +
                    '  <button type="button" class="btn btn-default btn-xs" data-usn-wlan-qr="' + esc(id) + '"><i class="fa fa-qrcode"></i> Wi-Fi QR Code</button>' +
                    '  <button type="button" class="btn btn-primary btn-xs" data-usn-wlan-save="' + esc(id) + '">Save SSID</button>' +
                    '</div>' +
                    '<div class="usn-qr-box" data-usn-qr-slot hidden></div>' +
                    '</div>';
            }).join('') : '<p class="usn-pop-empty">No Wi-Fi networks returned by controller.</p>';
        } else if (tab === 'aps') {
            var aps = md.devices || [];
            var anyUpgradable = aps.some(function (a) { return !!a.upgradable; });
            var rollBanner = anyUpgradable ? '<div class="usn-unifi-banner is-warn"><i class="fa fa-arrow-up"></i><span>AP firmware update available.</span>' +
                '<button type="button" class="btn btn-primary btn-xs" data-usn-umodal="rolling-upgrade">Rolling Upgrade All</button></div>' : '';
            body = rollBanner + (aps.length ? aps.map(function (ap) {
                var mac = normMac(ap.mac) || ap.mac;
                var led = ap.led_override || 'default';
                var statsByR = {};
                (ap.radio_table_stats || []).forEach(function (rs) { if (rs && rs.radio) { statsByR[rs.radio] = rs; } });
                var radiosHtml = (ap.radios || ap.radio_table || []).map(function (rt) {
                    var band = rt.band || (rt.radio === 'ng' ? '2.4 GHz' : rt.radio === 'na' ? '5 GHz' : rt.radio === '6e' ? '6 GHz' : rt.radio);
                    var ht = String(rt.ht || '20');
                    var tx = rt.tx_power_mode || 'auto';
                    var cu = rt.cu_total !== undefined && rt.cu_total !== null ? +rt.cu_total : ((statsByR[rt.radio] || {}).cu_total !== undefined ? +statsByR[rt.radio].cu_total : null);
                    var cuHtml = cu !== null ? '<span class="usn-cu-pill' + (cu >= 75 ? ' is-crit' : cu >= 50 ? ' is-warn' : '') + '">' + cu + '% ch util</span>' : '';
                    var dfsTag = rt.dfs ? '<span class="usn-cu-pill is-warn">DFS</span>' : '';
                    return '<div class="usn-radio-row" data-usn-rrow="' + esc(rt.radio) + '">' +
                        '<span><b>' + esc(band) + '</b>' + cuHtml + dfsTag + '</span>' +
                        '<input type="text" class="form-control input-sm" data-usn-rf="channel" value="' + esc(rt.channel || 'auto') + '" placeholder="auto / ch" title="Channel">' +
                        '<select class="form-control input-sm" data-usn-rf="ht" title="Channel width">' +
                        ['20', '40', '80', '160'].map(function (w) { return '<option value="' + w + '"' + (ht === w ? ' selected' : '') + '>' + w + ' MHz</option>'; }).join('') +
                        '</select>' +
                        '<select class="form-control input-sm" data-usn-rf="tx_power_mode" title="Transmit power">' +
                        ['auto', 'low', 'medium', 'high'].map(function (m) { return '<option value="' + m + '"' + (tx === m ? ' selected' : '') + '>TX: ' + m + '</option>'; }).join('') +
                        '</select></div>';
                }).join('');
                var upBadge = ap.upgradable ? (' <span class="usn-cu-pill is-warn">v' + esc(ap.upgrade_to_firmware || 'new') + '</span>') : '';
                return '<div class="usn-mcard-item" data-usn-ap-card="' + esc(mac) + '">' +
                    '<div class="usn-mcard-head">' +
                    '  <b>' + esc(ap.name || ap.model || mac) + upBadge + ' <small class="usn-hint-inline">' + esc(ap.model || '') + ' · ' + esc(mac) + '</small></b>' +
                    '  <span class="usn-onboard-acts">' +
                    (ap.upgradable ? '<button type="button" class="btn btn-default btn-xs" data-usn-uact="upgrade" data-usn-umac="' + esc(mac) + '"><i class="fa fa-arrow-up"></i> Upgrade</button>' : '') +
                    '    <button type="button" class="btn btn-default btn-xs" data-usn-uact="rf_scan" data-usn-umac="' + esc(mac) + '"><i class="fa fa-tower-broadcast"></i> RF Scan</button>' +
                    '    <button type="button" class="btn btn-primary btn-xs" data-usn-ap-save="' + esc(mac) + '">Save AP</button>' +
                    '  </span>' +
                    '</div>' +
                    '<div class="usn-grid-2">' +
                    '  <div class="form-group"><label>AP Name</label><input type="text" class="form-control input-sm" data-usn-af="name" value="' + esc(ap.name || '') + '"></div>' +
                    '  <div class="form-group"><label>LED Ring</label><select class="form-control input-sm" data-usn-af="led_override">' +
                    '    <option value="default"' + (led === 'default' ? ' selected' : '') + '>Site default</option>' +
                    '    <option value="on"' + (led === 'on' ? ' selected' : '') + '>On</option>' +
                    '    <option value="off"' + (led === 'off' ? ' selected' : '') + '>Off</option>' +
                    '  </select></div>' +
                    '</div>' + radiosHtml + '</div>';
            }).join('') : '<p class="usn-pop-empty">No UniFi access points found.</p>');
        } else if (tab === 'matrix') {
            var mAps = (md.devices || []).filter(function (a) { return a.kind !== 'switch'; });
            var spec = md.spectrum || [];
            body = '<div class="usn-mcard-item">' +
                '<div class="usn-mcard-head"><b>AP Radio &amp; Airtime Matrix</b>' +
                '<button type="button" class="btn btn-primary btn-xs" data-usn-umodal="auto-optimize"><i class="fa fa-wand-magic-sparkles"></i> Auto-Optimize Channels</button></div>' +
                (mAps.length ? mAps.map(function (ap) {
                    var cols = (ap.radios || []).map(function (rt) {
                        var cu = rt.cu_total !== undefined && rt.cu_total !== null ? +rt.cu_total : 0;
                        var chNow = rt.cur_channel || rt.channel || 'auto';
                        return '<div class="usn-mtx-cell"><b>' + esc(rt.band || rt.radio) + '</b><span>ch ' + esc(chNow) + ' (' + esc(rt.ht || 20) + 'MHz)</span>' +
                            '<div class="usn-mtx-bar"><i style="width:' + Math.min(100, cu) + '%"></i></div><small>' + cu + '% util</small></div>';
                    }).join('');
                    return '<div class="usn-mtx-row"><b>' + esc(ap.name || ap.model || ap.mac) + '</b><div class="usn-mtx-grid">' + cols + '</div></div>';
                }).join('') : '<p class="usn-pop-empty">No UniFi radios reported.</p>') + '</div>' +
                '<div class="usn-mcard-item"><b>RF Neighbor Spectrum Scan</b>' +
                (spec.length ? '<div class="usn-spec-list">' + spec.slice(0, 12).map(function (sp) {
                    return '<div class="usn-rf-item"><span><b>' + esc(sp.band || '') + ' ch ' + esc(sp.channel) + '</b> <small>' +
                        esc(sp.bss_count + ' neighbor BSS · ' + sp.interference + '% interference') + '</small></span>' +
                        '<span class="usn-cu-pill' + (sp.utilization >= 60 ? ' is-warn' : '') + '">' + esc(sp.utilization) + '% busy</span></div>';
                }).join('') + '</div>' : '<p class="usn-pop-empty">Run <b>RF Scan</b> on any AP to populate neighbor channel utilization.</p>') + '</div>';
        } else if (tab === 'vouchers') {
            var vlist = md.vouchers || [];
            body = '<div class="usn-mcard-item" data-usn-vform>' +
                '<div class="usn-mcard-head"><b>Create Guest Hotspot Vouchers</b>' +
                '<button type="button" class="btn btn-primary btn-xs" data-usn-umodal="voucher-create"><i class="fa fa-ticket"></i> Generate Vouchers</button></div>' +
                '<div class="usn-grid-2">' +
                '  <div class="form-group"><label>Count</label><input type="number" class="form-control input-sm" id="usn-v-cnt" min="1" max="20" value="3"></div>' +
                '  <div class="form-group"><label>Duration (minutes)</label><input type="number" class="form-control input-sm" id="usn-v-exp" min="5" value="1440"></div>' +
                '  <div class="form-group"><label>Quota (0 = unlimited uses, 1 = single)</label><input type="number" class="form-control input-sm" id="usn-v-quo" min="1" value="1"></div>' +
                '  <div class="form-group"><label>Note</label><input type="text" class="form-control input-sm" id="usn-v-note" placeholder="e.g. Weekend Guests"></div>' +
                '</div></div>' +
                '<div class="usn-mcard-item"><b>Active Guest Vouchers (' + vlist.length + ')</b>' +
                (vlist.length ? vlist.map(function (v) {
                    var hrs = Math.round((v.duration || 0) / 60);
                    return '<div class="usn-rf-item"><span><code class="usn-v-code">' + esc(v.code) + '</code> <small>' +
                        esc((hrs ? hrs + 'h' : v.duration + 'm') + ' · used ' + v.used + '/' + (v.quota || '∞') + (v.note ? ' · ' + v.note : '')) + '</small></span>' +
                        '<button type="button" class="btn btn-default btn-xs" data-usn-vdel="' + esc(v.id) + '">Revoke</button></div>';
                }).join('') : '<p class="usn-pop-empty">No active guest vouchers on this site.</p>') + '</div>';
        } else if (tab === 'profiles') {
            var ugroups = md.usergroups || [];
            body = ugroups.map(function (ug) {
                return '<div class="usn-mcard-item" data-usn-ug-card="' + esc(ug.id) + '">' +
                    '<div class="usn-mcard-head"><b>' + esc(ug.name) + '</b>' +
                    '<button type="button" class="btn btn-primary btn-xs" data-usn-ug-save="' + esc(ug.id) + '">Save Profile</button></div>' +
                    '<div class="usn-grid-2">' +
                    '  <div class="form-group"><label>Name</label><input type="text" class="form-control input-sm" data-usn-ugf="name" value="' + esc(ug.name) + '"></div>' +
                    '  <div class="form-group"><label>Down / Up Limit (Kbps, -1 = Unlimited)</label>' +
                    '    <div class="usn-url-row"><input type="number" class="form-control input-sm" data-usn-ugf="down" value="' + esc(ug.qos_rate_max_down) + '">' +
                    '    <input type="number" class="form-control input-sm" data-usn-ugf="up" value="' + esc(ug.qos_rate_max_up) + '"></div></div>' +
                    '</div></div>';
            }).join('') +
            '<div class="usn-mcard-item" data-usn-ug-card="">' +
            '<div class="usn-mcard-head"><b>+ New Bandwidth Profile</b>' +
            '<button type="button" class="btn btn-default btn-xs" data-usn-ug-save="">Create Profile</button></div>' +
            '<div class="usn-grid-2">' +
            '  <div class="form-group"><label>Name</label><input type="text" class="form-control input-sm" data-usn-ugf="name" placeholder="e.g. Guest 25 Mbps"></div>' +
            '  <div class="form-group"><label>Down / Up Limit (Kbps)</label>' +
            '    <div class="usn-url-row"><input type="number" class="form-control input-sm" data-usn-ugf="down" value="25000">' +
            '    <input type="number" class="form-control input-sm" data-usn-ugf="up" value="10000"></div></div>' +
            '</div></div>';
        } else if (tab === 'insights') {
            var bands = { '5G': 0, '2.4G': 0, '6G': 0, wired: 0 };
            var wifiList = [];
            var topTalkers = [];
            Object.keys(S.devices).forEach(function (mk) {
                var dv = S.devices[mk];
                var du = dv && dv.unifi;
                if (!dv || !dv.online) { return; }
                if (du && du.link === 'wifi') {
                    if (du.band === '6G') { bands['6G']++; }
                    else if (du.band === '5G') { bands['5G']++; }
                    else { bands['2.4G']++; }
                    wifiList.push(dv);
                } else if (!du || du.kind === 'client') {
                    bands.wired++;
                }
                if (S.usage && S.usage[mk] && Array.isArray(S.usage[mk].day)) {
                    var btot = (+S.usage[mk].day[0] || 0) + (+S.usage[mk].day[1] || 0);
                    if (btot > 0) {
                        topTalkers.push({ d: dv, bytes: btot });
                    }
                }
            });
            wifiList.sort(function (a, b) { return (+(a.unifi.signal || 0)) - (+(b.unifi.signal || 0)); });
            topTalkers.sort(function (a, b) { return b.bytes - a.bytes; });
            body = '<div class="usn-mcard-item"><b>Connected Clients by Band</b>' +
                '<div class="usn-band-chips">' +
                '  <span class="usn-sig-pill is-good">5 GHz: ' + bands['5G'] + '</span>' +
                '  <span class="usn-sig-pill">2.4 GHz: ' + bands['2.4G'] + '</span>' +
                (bands['6G'] ? '<span class="usn-sig-pill is-good">6 GHz: ' + bands['6G'] + '</span>' : '') +
                '  <span class="usn-sig-pill">Wired: ' + bands.wired + '</span>' +
                '</div></div>' +
                '<div class="usn-mcard-item"><b>Top 24h Data Consumers</b>' +
                (topTalkers.length ? topTalkers.slice(0, 5).map(function (tk) {
                    return '<div class="usn-rf-item"><span><b>' + esc(label(tk.d)) + '</b> <small>' + esc((tk.d.unifi && tk.d.unifi.essid) || tk.d.ifname || '') + '</small></span>' +
                        '<b>' + esc(fmtBytesLong(tk.bytes)) + '</b></div>';
                }).join('') : '<p class="usn-pop-empty">24h per-device usage will appear once sampled.</p>') + '</div>' +
                '<div class="usn-mcard-item"><b>Weakest Wi-Fi Clients</b>' +
                (wifiList.length ? wifiList.slice(0, 5).map(function (wc) {
                    return '<div class="usn-rf-item"><span><b>' + esc(label(wc)) + '</b> <small>' + esc(wc.unifi.essid || '') + ' · ' + esc(wc.unifi.band || '') + '</small></span>' +
                        '<span>' + esc(wc.unifi.signal ? wc.unifi.signal + ' dBm' : '–') + '</span></div>';
                }).join('') : '<p class="usn-pop-empty">No online Wi-Fi clients reported.</p>') + '</div>';
        } else if (tab === 'rf') {
            var issues = computeRfIssues(md.devices);
            body = issues.length ? issues.map(function (iss) {
                return '<div class="usn-rf-item is-' + iss.sev + '">' +
                    '<div><b>' + esc(iss.title) + '</b><div><small>' + esc(iss.sub) + '</small></div></div>' +
                    (iss.mac ? '<button type="button" class="btn btn-default btn-xs" data-usn-umodal="rf-reconnect" data-usn-umac="' + esc(iss.mac) + '"><i class="fa fa-arrows-rotate"></i> Reconnect</button>' : '') +
                    '</div>';
            }).join('') : '<div class="usn-unifi-banner is-ok"><i class="fa fa-circle-check"></i><span>No channel overlaps, saturated radios, or weak/sticky Wi-Fi clients detected.</span></div>';
        } else if (tab === 'site') {
            var ss = md.site_settings || {};
            body = '<div class="usn-mcard-item">' +
                '<div class="usn-mcard-head"><b>Site Settings</b>' +
                '<button type="button" class="btn btn-primary btn-xs" data-usn-umodal="site-save">Save Site Settings</button></div>' +
                '<label class="usn-switch"><input type="checkbox" id="usn-site-led"' + (ss.led_enabled !== false ? ' checked' : '') + '> <span>Site status LED enabled on UniFi hardware</span></label>' +
                '<label class="usn-switch"><input type="checkbox" id="usn-site-up"' + (ss.auto_upgrade ? ' checked' : '') + '> <span>Auto-upgrade UniFi device firmware</span></label>' +
                '<label class="usn-switch"><input type="checkbox" id="usn-site-mesh"' + (ss.mesh_enabled ? ' checked' : '') + '> <span>Wireless Meshing (uplink connectivity monitor)</span></label>' +
                '</div>' +
                '<div class="usn-mcard-item">' +
                '<div class="usn-mcard-head"><b>Two-Way Name Sync (OPNsense &harr; UniFi)</b></div>' +
                '<p class="usn-hint">Keep custom device names aligned between OPNsense Network Map labels and UniFi aliases.</p>' +
                '<div class="usn-onboard-acts">' +
                '  <button type="button" class="btn btn-default btn-sm" data-usn-umodal="sync-push"><i class="fa fa-upload"></i> Push OPNsense names &rarr; UniFi</button>' +
                '  <button type="button" class="btn btn-default btn-sm" data-usn-umodal="sync-pull"><i class="fa fa-download"></i> Pull UniFi names &rarr; OPNsense</button>' +
                '</div></div>' +
                '<div class="usn-mcard-item">' +
                '<div class="usn-mcard-head"><b>Backups &amp; Snapshots</b>' +
                '<button type="button" class="btn btn-default btn-xs" data-usn-umodal="unifi-backup"><i class="fa fa-floppy-disk"></i> Create UniFi Backup</button></div>' +
                '<div class="usn-onboard-acts">' +
                '  <a class="btn btn-default btn-xs" href="/diag_backup.php" target="_blank" rel="noopener">OPNsense XML Backups</a>' +
                (menuLink('/ui/core/snapshots') ? '  <a class="btn btn-default btn-xs" href="' + esc(menuLink('/ui/core/snapshots')) + '" target="_blank" rel="noopener">ZFS Boot Snapshots</a>' : '') +
                '</div></div>';
        }
        el.innerHTML = '<div class="usn-modal-card is-wide">' +
            '<header class="usn-modal-head"><span><i class="fa fa-sliders" aria-hidden="true"></i> <b>Manage UniFi</b></span>' +
            '<button type="button" class="usn-p-close" data-usn-umodal="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
            nav +
            '<div class="usn-modal-body">' + body + '<div class="usn-dialog-msg" data-usn-umodal="msg" role="alert"></div></div>' +
            '<footer class="usn-modal-foot"><button type="button" class="btn btn-default" data-usn-umodal="open-settings"><i class="fa fa-gear"></i> Connection Settings</button>' +
            '<button type="button" class="btn btn-default" data-usn-umodal="close">Close</button></footer></div>';
    }

    function openUnifiManageModal(tab) {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        S.manageTab = tab || S.manageTab || 'ssids';
        el.hidden = false;
        el.innerHTML = '<div class="usn-modal-card is-wide"><div class="usn-loading"><i class="fa fa-spinner fa-pulse"></i></div></div>';
        fetchJson('/api/unisense/networkmap/unifi_manage', 20000).then(function (res) {
            S.manageData = res || { ok: false, error: 'No response from UniFi management endpoint.' };
            renderUnifiManageModal();
        });
    }

    function rssiToDistPct(dbm, minPct, maxPct) {
        var r = Math.max(-90, Math.min(-30, +dbm || -65));
        var ratio = (-30 - r) / 60;
        return minPct + ratio * (maxPct - minPct);
    }

    function isFloorplanWifi(d, apSet) {
        var up = parentOf(d.mac);
        var u = d.unifi || {};
        return !!(up && (!apSet || apSet[up]) && (u.link === 'wifi' || linkType(d.mac, up) === 'wifi'));
    }

    function autoPlaceFloorplan(list, includeWired) {
        var pos = {};
        var aps = [];
        var switches = [];
        var wifiByAp = {};
        var wired = [];
        var apSet = {};
        (list || []).forEach(function (d) {
            if (iconKey(d) === 'ap') {
                aps.push(d);
                apSet[d.mac] = d;
            }
        });
        (list || []).forEach(function (d) {
            if (apSet[d.mac]) { return; }
            var ik = iconKey(d);
            if (ik === 'switch') {
                switches.push(d);
                return;
            }
            var up = parentOf(d.mac);
            if (isFloorplanWifi(d, apSet)) {
                (wifiByAp[up] = wifiByAp[up] || []).push(d);
            } else {
                wired.push(d);
            }
        });

        var showWired = includeWired !== false;
        var wiredAll = showWired ? switches.concat(wired) : [];
        var rfMaxY = wiredAll.length ? 69 : 88;
        var apCenterY = wiredAll.length ? 38 : 47;
        var apMinY = wiredAll.length ? 14 : 16;
        var apMaxY = wiredAll.length ? 56 : 78;

        /* 1. Place APs via pairwise spring relaxation from mutual AP-to-AP neighbor RSSI */
        var nAp = aps.length;
        if (nAp === 1) {
            pos[aps[0].mac] = { x: 50, y: apCenterY };
        } else if (nAp > 1) {
            aps.sort(function (a, b) {
                var ca = (wifiByAp[a.mac] || []).length;
                var cb = (wifiByAp[b.mac] || []).length;
                return cb - ca || label(a).localeCompare(label(b));
            });
            aps.forEach(function (ap, idx) {
                if (idx === 0) {
                    pos[ap.mac] = { x: 38, y: apCenterY };
                } else {
                    var ang = (idx - 1) * 2.39996;
                    var n0 = (aps[0].unifi && aps[0].unifi.neighbors && aps[0].unifi.neighbors[ap.mac]) ||
                        (ap.unifi && ap.unifi.neighbors && ap.unifi.neighbors[aps[0].mac]) ||
                        (ap.unifi && ap.unifi.uplink_rssi);
                    var d0 = typeof n0 === 'number' ? rssiToDistPct(n0, 18, 48) : 28;
                    pos[ap.mac] = {
                        x: Math.max(16, Math.min(84, 38 + Math.cos(ang) * d0)),
                        y: Math.max(apMinY, Math.min(apMaxY, apCenterY + Math.sin(ang) * d0 * 0.65))
                    };
                }
            });
            for (var it = 0; it < 45; it++) {
                for (var i = 0; i < nAp; i++) {
                    for (var j = i + 1; j < nAp; j++) {
                        var a = aps[i], b = aps[j];
                        var pa = pos[a.mac], pb = pos[b.mac];
                        var dx = pb.x - pa.x, dy = (pb.y - pa.y) * 1.2;
                        var dist = Math.hypot(dx, dy) || 0.1;
                        var na = a.unifi && a.unifi.neighbors && a.unifi.neighbors[b.mac];
                        var nb = b.unifi && b.unifi.neighbors && b.unifi.neighbors[a.mac];
                        var sig = typeof na === 'number' ? na : (typeof nb === 'number' ? nb : null);
                        var target = sig !== null ? rssiToDistPct(sig, 18, 50) : Math.max(25, dist);
                        var force = (dist - target) * 0.18;
                        var ux = dx / dist, uy = dy / dist;
                        pa.x += ux * force; pa.y += (uy * force) / 1.2;
                        pb.x -= ux * force; pb.y -= (uy * force) / 1.2;
                    }
                }
                var cx = 0, cy = 0;
                aps.forEach(function (apItem) { cx += pos[apItem.mac].x; cy += pos[apItem.mac].y; });
                cx /= nAp; cy /= nAp;
                aps.forEach(function (apItem) {
                    pos[apItem.mac].x = Math.max(15, Math.min(85, pos[apItem.mac].x + (50 - cx) * 0.35));
                    pos[apItem.mac].y = Math.max(apMinY, Math.min(apMaxY, pos[apItem.mac].y + (apCenterY - cy) * 0.35));
                });
            }
        }

        /* 2. Place Wi-Fi clients around their parent AP proportionally to RSSI (strong = inner ring, weak = outer) */
        var rfMacs = [];
        Object.keys(wifiByAp).forEach(function (apMac) {
            var apP = pos[apMac] || { x: 50, y: apCenterY };
            var kids = wifiByAp[apMac].slice().sort(function (ca, cb) {
                var sa = (ca.unifi && typeof ca.unifi.signal === 'number') ? ca.unifi.signal : -70;
                var sb = (cb.unifi && typeof cb.unifi.signal === 'number') ? cb.unifi.signal : -70;
                return sb - sa;
            });
            var maxRad = wiredAll.length ? 23.0 : 28.0;
            kids.forEach(function (c, idx) {
                var csig = c.unifi && typeof c.unifi.signal === 'number' ? c.unifi.signal : null;
                var rad = csig !== null ? rssiToDistPct(csig, 7.5, maxRad) : (11 + (idx % 3) * 3.5);
                var theta = idx * 2.399963 + 0.4;
                pos[c.mac] = {
                    x: Math.max(7, Math.min(91, apP.x + Math.cos(theta) * rad)),
                    y: Math.max(9, Math.min(rfMaxY, apP.y + Math.sin(theta) * rad * 1.05))
                };
                rfMacs.push(c.mac);
            });
        });

        /* 3. Non-overlap pass among wireless pins + APs (stays above wired dock zone) */
        var rfAndAps = aps.map(function (apItem) { return apItem.mac; }).concat(rfMacs);
        for (var pass = 0; pass < 10; pass++) {
            for (var p1 = 0; p1 < rfMacs.length; p1++) {
                var m1 = rfMacs[p1];
                for (var p2 = 0; p2 < rfAndAps.length; p2++) {
                    var m2 = rfAndAps[p2];
                    if (m1 === m2) { continue; }
                    var dxp = pos[m1].x - pos[m2].x;
                    var dyp = (pos[m1].y - pos[m2].y) * 1.25;
                    var dd = Math.hypot(dxp, dyp);
                    if (dd < 9.5) {
                        var angR = dd > 0.05 ? Math.atan2(dyp, dxp) : (p1 * 1.7);
                        var push = (9.5 - dd) * 0.48;
                        pos[m1].x = Math.max(7, Math.min(91, pos[m1].x + Math.cos(angR) * push));
                        pos[m1].y = Math.max(9, Math.min(rfMaxY, pos[m1].y + Math.sin(angR) * push / 1.25));
                    }
                }
            }
        }

        /* 4. Place switches & wired LAN devices cleanly inside bottom dock band (never clipping bottom edge) */
        var wiredCols = Math.min(7, Math.max(1, wiredAll.length));
        var wiredRows = Math.ceil(wiredAll.length / 7);
        wiredAll.forEach(function (wItem, idx) {
            var col = idx % 7;
            var row = Math.floor(idx / 7);
            var rowCols = (row === wiredRows - 1 && wiredAll.length % 7 !== 0) ? (wiredAll.length % 7) : wiredCols;
            var xStep = rowCols > 1 ? (76 / (rowCols - 1)) : 0;
            var xPos = rowCols > 1 ? (10 + col * xStep) : 50;
            var yPos = wiredRows > 1 ? (83 + row * 8) : 89;
            pos[wItem.mac] = {
                x: Math.max(8, Math.min(90, xPos)),
                y: Math.max(80, Math.min(93, yPos))
            };
        });

        Object.keys(pos).forEach(function (macKey) {
            pos[macKey].x = Math.round(pos[macKey].x * 10) / 10;
            pos[macKey].y = Math.round(pos[macKey].y * 10) / 10;
        });
        return pos;
    }

    function buildFloorplanSvgContent(list, effectivePos, aspect) {
        var asp = (aspect && aspect > 0.3 && aspect < 4) ? aspect : 1.75;
        var svgRings = [];
        var svgEdges = [];
        var seenApPairs = {};
        (list || []).forEach(function (d) {
            var u = d.unifi || {};
            var p1 = effectivePos[d.mac];
            if (!p1) { return; }
            if (iconKey(d) === 'ap') {
                if (d.online) {
                    [
                        { r: 8, cls: 'is-inner' },
                        { r: 16, cls: '' },
                        { r: 24, cls: 'is-outer' }
                    ].forEach(function (ring) {
                        svgRings.push('<ellipse class="usn-fp-ring ' + ring.cls + '" cx="' + p1.x + '" cy="' + p1.y +
                            '" rx="' + ring.r + '" ry="' + (Math.round(ring.r * asp * 10) / 10) + '"/>');
                    });
                }
                if (u.neighbors) {
                    Object.keys(u.neighbors).forEach(function (om) {
                        var keyPair = d.mac < om ? (d.mac + '|' + om) : (om + '|' + d.mac);
                        var p2 = effectivePos[om];
                        if (seenApPairs[keyPair] || !p2) { return; }
                        seenApPairs[keyPair] = true;
                        var dbm = u.neighbors[om];
                        svgEdges.push('<line class="usn-fp-link-ap" x1="' + p1.x + '" y1="' + p1.y + '" x2="' + p2.x + '" y2="' + p2.y + '"/>' +
                            '<text class="usn-fp-rftag" x="' + ((p1.x + p2.x) / 2) + '" y="' + (((p1.y + p2.y) / 2) - 1) + '">' + esc(dbm) + ' dBm</text>');
                    });
                }
            }
            var up = parentOf(d.mac);
            if (up && effectivePos[up] && isFloorplanWifi(d)) {
                var pUp = effectivePos[up];
                var sCls = typeof u.signal === 'number' ? (u.signal <= -71 ? 'is-crit' : u.signal <= -55 ? 'is-warn' : 'is-ok') : '';
                svgEdges.push('<line class="usn-fp-link-cli ' + sCls + '" data-fp-edge-mac="' + esc(d.mac) + '" x1="' + pUp.x + '" y1="' + pUp.y + '" x2="' + p1.x + '" y2="' + p1.y + '"/>');
            }
        });
        return svgRings.join('') + svgEdges.join('');
    }

    function downscaleFloorplanImage(file, cb) {
        if (!file) { return; }
        var rd = new window.FileReader();
        rd.onload = function () {
            var dataUrl = String(rd.result || '');
            if (!dataUrl || dataUrl.length < 360000 || file.type === 'image/svg+xml') {
                cb(dataUrl);
                return;
            }
            var img = new window.Image();
            img.onload = function () {
                try {
                    var maxW = 1600, maxH = 1200;
                    var scale = Math.min(1, maxW / (img.width || maxW), maxH / (img.height || maxH));
                    var cnv = document.createElement('canvas');
                    cnv.width = Math.max(1, Math.round((img.width || maxW) * scale));
                    cnv.height = Math.max(1, Math.round((img.height || maxH) * scale));
                    cnv.getContext('2d').drawImage(img, 0, 0, cnv.width, cnv.height);
                    cb(cnv.toDataURL('image/jpeg', 0.82));
                } catch (err) {
                    cb(dataUrl);
                }
            };
            img.onerror = function () { cb(dataUrl); };
            img.src = dataUrl;
        };
        rd.readAsDataURL(file);
    }

    function clampFpZoom(k) {
        return Math.max(0.5, Math.min(4.0, k));
    }

    function applyFloorplanTransform(wrap, glide) {
        var stage = wrap && wrap.querySelector('[data-fp-stage]');
        var world = wrap && wrap.querySelector('[data-fp-world]');
        if (!stage || !world) {
            return;
        }
        S.fpView.k = clampFpZoom(S.fpView.k || 1);
        world.classList.toggle('is-gliding', !!glide);
        world.style.transform = 'translate3d(' + Math.round(S.fpView.x * 10) / 10 + 'px,' +
            Math.round(S.fpView.y * 10) / 10 + 'px,0) scale(' + (Math.round(S.fpView.k * 1000) / 1000) + ')';
        stage.style.backgroundPosition = Math.round(S.fpView.x) + 'px ' + Math.round(S.fpView.y) + 'px';
        stage.style.backgroundSize = (24 * S.fpView.k).toFixed(1) + 'px ' + (24 * S.fpView.k).toFixed(1) + 'px';
        var zBtn = wrap.querySelector('[data-fp-zreset]');
        if (zBtn) {
            zBtn.textContent = Math.round(S.fpView.k * 100) + '%';
        }
    }

    function zoomFloorplanAt(wrap, factor, originX, originY, glide) {
        var stage = wrap && wrap.querySelector('[data-fp-stage]');
        if (!stage) {
            return;
        }
        var oldK = S.fpView.k || 1;
        var nextK = clampFpZoom(oldK * factor);
        if (nextK === oldK) {
            return;
        }
        var ox = typeof originX === 'number' ? originX : stage.clientWidth / 2;
        var oy = typeof originY === 'number' ? originY : stage.clientHeight / 2;
        var ratio = nextK / oldK;
        S.fpView.x = ox - (ox - S.fpView.x) * ratio;
        S.fpView.y = oy - (oy - S.fpView.y) * ratio;
        S.fpView.k = nextK;
        applyFloorplanTransform(wrap, glide);
    }

    function renderFloorplanView(wrap) {
        if (!wrap) {
            return;
        }
        var IMG_KEY = 'unisense.floorplan.img';
        var POS_KEY = 'unisense.floorplan.pos';
        var bgImg = '';
        var savedMap = {};
        try {
            bgImg = window.localStorage.getItem(IMG_KEY) || '';
            if (bgImg && bgImg.indexOf('data:image/') !== 0) { bgImg = ''; }
            savedMap = JSON.parse(window.localStorage.getItem(POS_KEY) || '{}') || {};
        } catch (err) { /* ignore */ }
        var allMatched = sortDevices(Object.keys(S.devices).filter(function (m) { return matches(S.devices[m]); }).map(function (m) { return S.devices[m]; }));
        var apSet = {};
        allMatched.forEach(function (d) { if (iconKey(d) === 'ap') { apSet[d.mac] = true; } });
        var wiredCount = 0;
        var list = allMatched.filter(function (d) {
            var isRf = iconKey(d) === 'ap' || isFloorplanWifi(d, apSet);
            if (!isRf) { wiredCount++; }
            return S.fpShowWired || isRf;
        });

        var autoPos = autoPlaceFloorplan(list, S.fpShowWired);
        var effectivePos = {};
        list.forEach(function (d) {
            effectivePos[d.mac] = (!S.fpAutoFollow && savedMap[d.mac]) ? savedMap[d.mac] : (autoPos[d.mac] || { x: 50, y: 50 });
        });

        var prevStage = wrap.querySelector('[data-fp-stage]');
        var stageAspect = 1.75;
        if (prevStage && prevStage.clientWidth > 0 && prevStage.clientHeight > 0) {
            stageAspect = prevStage.clientWidth / prevStage.clientHeight;
        }

        var rfSvg = '<svg class="usn-fp-svg" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">' +
            buildFloorplanSvgContent(list, effectivePos, stageAspect) + '</svg>';

        var pinsHtml = list.map(function (d) {
            var p = effectivePos[d.mac];
            var u = d.unifi || {};
            var isAp = iconKey(d) === 'ap';
            var isPinned = !!(!S.fpAutoFollow && savedMap[d.mac]);
            return '<div class="usn-fp-pin' + (isAp ? ' is-ap' : '') + (d.online ? '' : ' is-offline') +
                (S.selected === d.mac ? ' is-selected' : '') + (isPinned ? ' is-pinned' : '') +
                '" data-fp-mac="' + esc(d.mac) + '" title="' + esc(isPinned ? 'Pinned manually (double-click to unpin)' : 'Auto-positioned by RF signal (drag to pin)') +
                '" style="left:' + p.x + '%;top:' + p.y + '%">' +
                '<span class="usn-fp-dot"><i class="fa ' + ICONS[iconKey(d)] + '" aria-hidden="true"></i></span>' +
                '<span class="usn-fp-lbl">' + esc(label(d)) + (u.signal ? ' <small>' + esc(u.signal) + 'dBm</small>' : '') +
                '<button type="button" class="usn-fp-unpin" data-fp-unpin="' + esc(d.mac) + '" title="Unpin back to live RF position"><i class="fa fa-thumbtack" aria-hidden="true"></i></button></span></div>';
        }).join('');

        var pinnedCount = Object.keys(savedMap).length;
        wrap.innerHTML =
            '<div class="usn-fp-bar">' +
            '  <span><b>RF Signal Floorplan</b> <small>Scroll to zoom, drag background to move around, drag pins to customize.</small></span>' +
            '  <span class="usn-onboard-acts">' +
            '    <label class="usn-switch"><input type="checkbox" data-fp-wired' + (S.fpShowWired ? ' checked' : '') + '> <span>Show Wired' + (wiredCount ? ' (' + wiredCount + ')' : '') + '</span></label>' +
            '    <label class="usn-switch"><input type="checkbox" data-fp-follow' + (S.fpAutoFollow ? ' checked' : '') + '> <span>Follow Live Signal</span></label>' +
            '    <button type="button" class="btn btn-default btn-xs" data-fp-auto><i class="fa fa-wand-magic-sparkles"></i> Auto-Arrange' + (pinnedCount && !S.fpAutoFollow ? ' (' + pinnedCount + ' pinned)' : '') + '</button>' +
            '    <label class="btn btn-default btn-xs usn-fp-upload"><i class="fa fa-image"></i> Upload Floorplan<input type="file" accept="image/*" data-fp-file></label>' +
            (bgImg ? '<button type="button" class="btn btn-default btn-xs" data-fp-clearimg>Clear Image</button>' : '') +
            '  </span>' +
            '</div>' +
            '<div class="usn-fp-legend">' +
            '  <span class="usn-fp-leg-item"><i class="usn-fp-leg-dot is-ok"></i> Strong (&ge; -55 dBm)</span>' +
            '  <span class="usn-fp-leg-item"><i class="usn-fp-leg-dot is-warn"></i> Good (-56..-70 dBm)</span>' +
            '  <span class="usn-fp-leg-item"><i class="usn-fp-leg-dot is-crit"></i> Weak (&lt; -70 dBm)</span>' +
            '  <span class="usn-fp-leg-item"><i class="usn-fp-leg-ap"></i> AP &harr; AP Neighbor RF</span>' +
            '  <span class="usn-fp-leg-item"><i class="fa fa-thumbtack usn-fp-leg-pin" aria-hidden="true"></i> Pinned (double-click to reset)</span>' +
            '</div>' +
            '<div class="usn-fp-stage" data-fp-stage>' +
            '  <div class="usn-fp-world" data-fp-world>' +
            (bgImg ? '<img class="usn-fp-img" src="' + bgImg + '" alt="Floorplan">' : '') +
            ((S.fpShowWired && wiredCount > 0) ? '<div class="usn-fp-wired-band"><span>Wired / Infrastructure</span></div>' : '') +
            rfSvg + pinsHtml +
            '  </div>' +
            '  <div class="usn-fp-zoom" data-fp-zoom>' +
            '    <div class="usn-zoom-pair">' +
            '      <button type="button" data-fp-zin title="Zoom in" aria-label="Zoom in"><i class="fa fa-plus" aria-hidden="true"></i></button>' +
            '      <button type="button" data-fp-zout title="Zoom out" aria-label="Zoom out"><i class="fa fa-minus" aria-hidden="true"></i></button>' +
            '    </div>' +
            '    <button type="button" data-fp-zreset title="Reset zoom and pan" aria-label="Reset view">100%</button>' +
            '  </div>' +
            '</div>';

        applyFloorplanTransform(wrap, false);

        wrap.__usnFpState = {
            list: list,
            effectivePos: effectivePos,
            stageAspect: stageAspect,
            IMG_KEY: IMG_KEY,
            POS_KEY: POS_KEY
        };

        if (!wrap.__usnFpBound) {
            wrap.__usnFpBound = true;
            var dragMac = null, startX = 0, startY = 0, dragging = false;
            var panning = false, panStartX = 0, panStartY = 0, panBaseX = 0, panBaseY = 0;
            var pinchPts = {}, lastPinchDist = 0;
            var lastTapMac = '', lastTapTs = 0;
            function unpinMac(macToUnpin) {
                var st = wrap.__usnFpState || {};
                try {
                    var saved = JSON.parse(window.localStorage.getItem(st.POS_KEY || 'unisense.floorplan.pos') || '{}') || {};
                    if (saved[macToUnpin]) {
                        delete saved[macToUnpin];
                        window.localStorage.setItem(st.POS_KEY || 'unisense.floorplan.pos', JSON.stringify(saved));
                    }
                } catch (unpinErr) { /* ignore */ }
                if (S.selected === macToUnpin) {
                    closePanel();
                } else {
                    renderFloorplanView(wrap);
                }
            }
            wrap.addEventListener('change', function (ev) {
                var st = wrap.__usnFpState || {};
                if (ev.target && ev.target.hasAttribute('data-fp-file') && ev.target.files && ev.target.files[0]) {
                    downscaleFloorplanImage(ev.target.files[0], function (scaled) {
                        try { window.localStorage.setItem(st.IMG_KEY || 'unisense.floorplan.img', scaled); } catch (storageErr) { /* quota */ }
                        renderFloorplanView(wrap);
                    });
                } else if (ev.target && ev.target.hasAttribute('data-fp-follow')) {
                    S.fpAutoFollow = !!ev.target.checked;
                    savePrefs();
                    renderFloorplanView(wrap);
                } else if (ev.target && ev.target.hasAttribute('data-fp-wired')) {
                    S.fpShowWired = !!ev.target.checked;
                    savePrefs();
                    renderFloorplanView(wrap);
                }
            });
            wrap.addEventListener('click', function (ev) {
                var st = wrap.__usnFpState || {};
                var unpinBtn = ev.target.closest ? ev.target.closest('[data-fp-unpin]') : null;
                if (unpinBtn) {
                    ev.stopPropagation();
                    unpinMac(unpinBtn.getAttribute('data-fp-unpin'));
                } else if (ev.target.closest('[data-fp-zin]')) {
                    zoomFloorplanAt(wrap, 1.28, null, null, true);
                } else if (ev.target.closest('[data-fp-zout]')) {
                    zoomFloorplanAt(wrap, 1 / 1.28, null, null, true);
                } else if (ev.target.closest('[data-fp-zreset]')) {
                    S.fpView = { x: 0, y: 0, k: 1 };
                    applyFloorplanTransform(wrap, true);
                } else if (ev.target.closest('[data-fp-clearimg]')) {
                    try { window.localStorage.removeItem(st.IMG_KEY || 'unisense.floorplan.img'); } catch (clearErr) { /* ignore */ }
                    renderFloorplanView(wrap);
                } else if (ev.target.closest('[data-fp-auto]')) {
                    try { window.localStorage.removeItem(st.POS_KEY || 'unisense.floorplan.pos'); } catch (autoErr) { /* ignore */ }
                    S.fpView = { x: 0, y: 0, k: 1 };
                    renderFloorplanView(wrap);
                }
            });
            wrap.addEventListener('dblclick', function (ev) {
                var stage = ev.target.closest ? ev.target.closest('[data-fp-stage]') : null;
                if (!stage || (ev.target.closest && (ev.target.closest('[data-fp-mac]') || ev.target.closest('[data-fp-zoom]')))) {
                    return;
                }
                S.fpView = { x: 0, y: 0, k: 1 };
                applyFloorplanTransform(wrap, true);
            });
            wrap.addEventListener('wheel', function (ev) {
                var stage = ev.target.closest ? ev.target.closest('[data-fp-stage]') : null;
                if (!stage) { return; }
                ev.preventDefault();
                var sr = stage.getBoundingClientRect();
                var factor = ev.deltaY < 0 ? 1.14 : (1 / 1.14);
                zoomFloorplanAt(wrap, factor, ev.clientX - sr.left, ev.clientY - sr.top, false);
            }, { passive: false });
            wrap.addEventListener('pointerdown', function (ev) {
                if (ev.button && ev.button !== 0) { return; }
                if (ev.target.closest && (ev.target.closest('[data-fp-unpin]') || ev.target.closest('[data-fp-zoom]'))) { return; }
                var pin = ev.target.closest ? ev.target.closest('[data-fp-mac]') : null;
                if (pin) {
                    var hitMac = pin.getAttribute('data-fp-mac');
                    var nowTs = Date.now();
                    if (pin.classList.contains('is-pinned') && lastTapMac === hitMac && (nowTs - lastTapTs) < 450) {
                        lastTapMac = '';
                        lastTapTs = 0;
                        dragMac = null;
                        dragging = false;
                        unpinMac(hitMac);
                        return;
                    }
                    lastTapMac = hitMac;
                    lastTapTs = nowTs;
                    dragMac = hitMac;
                    startX = ev.clientX;
                    startY = ev.clientY;
                    dragging = false;
                    return;
                }
                var stage = ev.target.closest ? ev.target.closest('[data-fp-stage]') : null;
                if (!stage) { return; }
                pinchPts[ev.pointerId] = { x: ev.clientX, y: ev.clientY };
                var pIds = Object.keys(pinchPts);
                if (pIds.length >= 2) {
                    panning = false;
                    var ptA = pinchPts[pIds[0]], ptB = pinchPts[pIds[1]];
                    lastPinchDist = Math.hypot(ptB.x - ptA.x, ptB.y - ptA.y) || 1;
                    return;
                }
                panning = true;
                panStartX = ev.clientX;
                panStartY = ev.clientY;
                panBaseX = S.fpView.x;
                panBaseY = S.fpView.y;
                stage.classList.add('is-panning');
            });
            window.addEventListener('pointermove', function (ev) {
                var stage = wrap.querySelector('[data-fp-stage]');
                if (pinchPts[ev.pointerId]) {
                    pinchPts[ev.pointerId] = { x: ev.clientX, y: ev.clientY };
                    var pIds = Object.keys(pinchPts);
                    if (pIds.length >= 2 && stage) {
                        var ptA = pinchPts[pIds[0]], ptB = pinchPts[pIds[1]];
                        var distNow = Math.hypot(ptB.x - ptA.x, ptB.y - ptA.y) || 1;
                        if (lastPinchDist > 0) {
                            var sr = stage.getBoundingClientRect();
                            var midX = ((ptA.x + ptB.x) / 2) - sr.left;
                            var midY = ((ptA.y + ptB.y) / 2) - sr.top;
                            zoomFloorplanAt(wrap, distNow / lastPinchDist, midX, midY, false);
                        }
                        lastPinchDist = distNow;
                        return;
                    }
                }
                if (panning && stage) {
                    S.fpView.x = panBaseX + (ev.clientX - panStartX);
                    S.fpView.y = panBaseY + (ev.clientY - panStartY);
                    applyFloorplanTransform(wrap, false);
                    return;
                }
                if (!dragMac) { return; }
                if (!dragging && Math.hypot(ev.clientX - startX, ev.clientY - startY) < 5) { return; }
                dragging = true;
                var pin = wrap.querySelector('[data-fp-mac="' + dragMac + '"]');
                if (!stage || !pin) { return; }
                pin.classList.add('is-dragging');
                pin.classList.add('is-pinned');
                var r = stage.getBoundingClientRect();
                var vk = S.fpView.k || 1;
                var px = Math.max(3, Math.min(97, Math.round(((ev.clientX - r.left - S.fpView.x) / vk) / r.width * 1000) / 10));
                var py = Math.max(4, Math.min(95, Math.round(((ev.clientY - r.top - S.fpView.y) / vk) / r.height * 1000) / 10));
                pin.style.left = px + '%';
                pin.style.top = py + '%';
                var st = wrap.__usnFpState;
                if (st) {
                    st.effectivePos[dragMac] = { x: px, y: py };
                    var svgEl = stage.querySelector('.usn-fp-svg');
                    if (svgEl) {
                        var liveAspect = r.height > 0 ? (r.width / r.height) : st.stageAspect;
                        svgEl.innerHTML = buildFloorplanSvgContent(st.list, st.effectivePos, liveAspect);
                    }
                }
            });
            function endFpPointer(ev) {
                if (ev && pinchPts[ev.pointerId]) {
                    delete pinchPts[ev.pointerId];
                    if (Object.keys(pinchPts).length < 2) { lastPinchDist = 0; }
                }
                if (panning) {
                    panning = false;
                    var stage = wrap.querySelector('[data-fp-stage]');
                    if (stage) { stage.classList.remove('is-panning'); }
                }
                if (!dragMac) { return; }
                var curMac = dragMac;
                var wasDragging = dragging;
                dragMac = null;
                dragging = false;
                var pin = wrap.querySelector('[data-fp-mac="' + curMac + '"]');
                if (pin) { pin.classList.remove('is-dragging'); }
                if (wasDragging) {
                    var upSt = wrap.__usnFpState || {};
                    if (upSt.effectivePos && upSt.effectivePos[curMac]) {
                        try {
                            var cur = JSON.parse(window.localStorage.getItem(upSt.POS_KEY || 'unisense.floorplan.pos') || '{}') || {};
                            cur[curMac] = upSt.effectivePos[curMac];
                            window.localStorage.setItem(upSt.POS_KEY || 'unisense.floorplan.pos', JSON.stringify(cur));
                        } catch (saveErr) { /* ignore */ }
                    }
                    renderFloorplanView(wrap);
                } else {
                    openDevice(curMac, 'overview');
                }
            }
            window.addEventListener('pointerup', endFpPointer);
            window.addEventListener('pointercancel', endFpPointer);
        }
    }

    function openVpnModal() {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        el.hidden = false;
        el.innerHTML = '<div class="usn-modal-card is-wide"><div class="usn-loading"><i class="fa fa-spinner fa-pulse"></i></div></div>';
        fetchJson('/api/unisense/networkmap/vpn_status', 12000).then(function (res) {
            var gwRows = (S.gateways || []).map(function (g) {
                var st = gwState(g);
                return '<div class="usn-rf-item is-' + st + '"><span><b>' + esc(g.name) + '</b> <small>' +
                    esc([g.address || '', g.status_translated || g.status || '', g.delay && g.delay !== '~' ? 'RTT ' + g.delay : '', g.loss && g.loss !== '~' ? 'Loss ' + g.loss : ''].filter(Boolean).join(' · ')) +
                    '</small></span><a class="btn btn-default btn-xs" href="/ui/routing/configuration">Gateways</a></div>';
            }).join('') || '<p class="usn-pop-empty">No gateway telemetry reported.</p>';
            var wg = (res && res.wireguard) ? res.wireguard : { interfaces: [], peers: [] };
            var wgRows = (wg.peers || []).map(function (pr) {
                var ago = pr.handshake ? Math.max(0, Math.round(Date.now() / 1000) - pr.handshake) : -1;
                var hsTxt = ago >= 0 ? (ago < 180 ? 'Active (' + ago + 's ago)' : 'Stale (' + fmtUptimeShort(ago) + ' ago)') : 'Never';
                return '<div class="usn-rf-item"><span><b>' + esc(pr.iface + ' · ' + pr.pub) + '</b> <small>' +
                    esc([pr.endpoint || 'No endpoint', pr.allowed, hsTxt].filter(Boolean).join(' · ')) + '</small></span>' +
                    '<span class="usn-cu-pill">↓ ' + esc(fmtBytesShort(pr.rx_bytes)) + ' ↑ ' + esc(fmtBytesShort(pr.tx_bytes)) + '</span></div>';
            }).join('') || '<p class="usn-pop-empty">No active WireGuard tunnels detected on this firewall.</p>';
            el.innerHTML = '<div class="usn-modal-card is-wide">' +
                '<header class="usn-modal-head"><span><i class="fa fa-shield-halved" aria-hidden="true"></i> <b>VPN &amp; Multi-WAN Status</b></span>' +
                '<button type="button" class="usn-p-close" data-usn-umodal="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
                '<div class="usn-modal-body">' +
                '<div class="usn-mcard-item"><b>Multi-WAN Gateways (' + (S.gateways || []).length + ')</b>' + gwRows + '</div>' +
                '<div class="usn-mcard-item"><b>WireGuard Peers (' + (wg.peers || []).length + ')</b>' + wgRows + '</div>' +
                '</div></div>';
        });
    }

    function openUnifiEventsModal() {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        el.hidden = false;
        el.innerHTML = '<div class="usn-modal-card"><div class="usn-loading"><i class="fa fa-spinner fa-pulse"></i></div></div>';
        fetchJson('/api/unisense/networkmap/unifi_events', 20000).then(function (res) {
            var evs = (res && Array.isArray(res.events)) ? res.events : [];
            var body = evs.length ? '<div class="usn-events-list">' + evs.map(function (ev) {
                var when = ev.time ? new Date(ev.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
                return '<div class="usn-event-row"><span class="usn-event-time">' + esc(when) + '</span>' +
                    '<span class="usn-event-msg">' + esc(ev.msg || ev.key) + '</span></div>';
            }).join('') : '<p class="usn-pop-empty">' + esc((res && res.error) || 'No recent UniFi events.') + '</p>';
            el.innerHTML = '<div class="usn-modal-card">' +
                '<header class="usn-modal-head"><span><i class="fa fa-wave-square" aria-hidden="true"></i> <b>Recent UniFi Wi-Fi Events</b></span>' +
                '<button type="button" class="usn-p-close" data-usn-umodal="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
                '<div class="usn-modal-body">' + body + '</div></div>';
        });
    }

    /* ------------------------------------------- Crosstalk UI Toolkit Hub */
    function renderUtPulse(pData) {
        var sys = pData.system || {};
        var cnt = pData.counts || {};
        var ctl = pData.controller || {};
        var hList = Array.isArray(pData.health) ? pData.health : [];
        if (!hList.length && S.inet) {
            hList = [{
                subsystem: 'WAN (OPNsense)',
                status: S.inet.live && S.inet.live.health === 'down' ? 'error' : 'ok',
                wan_ip: (S.gateways && S.gateways[0] && S.gateways[0].address) || '',
                isp_name: (S.gateways && S.gateways[0] && S.gateways[0].name) || 'Primary Gateway',
                latency: (S.inet.live && S.inet.live.rtt) || ''
            }];
        }
        var healthHtml = hList.map(function (h) {
            var hs = String(h.status || 'ok').toLowerCase();
            var cls = hs === 'ok' ? '' : (hs === 'warning' ? ' is-warn' : ' is-err');
            var meta = [
                h.wan_ip ? ('IP ' + h.wan_ip) : '',
                h.isp_name || '',
                h.latency !== undefined && h.latency !== null && h.latency !== '' ? (h.latency + ' ms') : '',
                h.num_user ? (h.num_user + ' clients') : '',
                h.num_ap ? (h.num_ap + ' APs') : '',
                h.remote_user_num_active ? (h.remote_user_num_active + ' VPN peers') : ''
            ].filter(Boolean).join(' · ') || 'Operational';
            return '<div class="usn-ut-hcard' + cls + '"><b>' + esc(h.subsystem) + ' — ' + esc(hs.toUpperCase()) + '</b>' +
                '<small>' + esc(meta) + '</small></div>';
        }).join('');

        var infraDevs = Array.isArray(pData.devices) ? pData.devices : [];
        var devRows = infraDevs.map(function (dev) {
            var cuList = (dev.radios || []).map(function (rt) {
                return (rt.band || rt.radio) + ': ch ' + (rt.channel || 'auto') + (rt.cu !== undefined ? ' (' + rt.cu + '%)' : '');
            }).join(', ');
            return '<tr><td><b>' + esc(dev.name || dev.model || dev.mac) + '</b><br><small>' + esc(dev.model || dev.kind) + '</small></td>' +
                '<td><span class="usn-ut-sev ' + (dev.online ? 'is-ok' : 'is-crit') + '">' + (dev.online ? 'Online' : 'Offline') + '</span></td>' +
                '<td>' + esc(dev.version || '—') + '</td>' +
                '<td>' + esc(cuList || dev.ip || '—') + '</td></tr>';
        }).join('');

        return (pData.unifi_error ? '<div class="usn-unifi-banner is-err"><i class="fa fa-triangle-exclamation"></i><span>' + esc(pData.unifi_error) + '</span></div>' : '') +
            '<div class="usn-ut-health">' + (healthHtml || '<p class="usn-pop-empty">No subsystem health telemetry reported.</p>') + '</div>' +
            '<div class="usn-ut-kpis">' +
            '  <div class="usn-ut-kpi"><small>Gateway Host</small><b>' + esc(sys.hostname || 'OPNsense') + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>Firewall CPU</small><b>' + esc(sys.cpu_pct !== null && sys.cpu_pct !== undefined ? sys.cpu_pct + '%' : '—') + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>Firewall RAM</small><b>' + esc(sys.ram_pct !== null && sys.ram_pct !== undefined ? sys.ram_pct + '%' : '—') + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>Uptime</small><b>' + esc(sys.uptime_sec ? fmtUptimeShort(sys.uptime_sec) : '—') + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>Wi-Fi / Wired Clients</small><b>' + esc((cnt.wifi || 0) + ' / ' + (cnt.wired || 0)) + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>UniFi Controller</small><b>' + esc(ctl.flavor === 'unifi-os' ? 'UniFi OS' : (ctl.flavor ? 'Legacy' : (pData.unifi_connected ? 'Connected' : 'OPNsense Only'))) + '</b></div>' +
            '</div>' +
            '<div class="usn-mcard-item">' +
            '  <div class="usn-mcard-head"><b>Infrastructure &amp; Radio Telemetry (' + infraDevs.length + ')</b>' +
            '  <button type="button" class="btn btn-default btn-xs" data-usn-ut="copy-debug"><i class="fa fa-copy"></i> Copy Debug Snapshot</button></div>' +
            (infraDevs.length ? '<table class="usn-ut-tbl"><thead><tr><th>Device</th><th>State</th><th>Firmware</th><th>Radios / IP</th></tr></thead><tbody>' + devRows + '</tbody></table>' :
                '<p class="usn-pop-empty">Connect UniFi OS in settings to stream live AP firmware &amp; radio metrics.</p>') +
            '</div>';
    }

    function renderUtStalker(sData) {
        var tracked = Array.isArray(sData.tracked) ? sData.tracked : [];
        var hist = Array.isArray(sData.history) ? sData.history : [];
        var wh = sData.webhooks || {};
        var whEvs = Array.isArray(wh.events) ? wh.events : [];
        var clientOpts = Object.keys(S.devices).map(function (mk) {
            return S.devices[mk];
        }).filter(function (dv) { return dv && iconKey(dv) !== 'firewall' && iconKey(dv) !== 'ap'; })
            .sort(function (da, db) { return label(da).localeCompare(label(db)); })
            .map(function (dv) {
                return '<option value="' + esc(dv.mac) + '">' + esc(label(dv) + ' (' + dv.mac + ')') + '</option>';
            }).join('');

        var trackedHtml = tracked.length ? tracked.map(function (tr) {
            var presHtml = (tr.presence || []).map(function (cnt, hr) {
                var pCls = cnt > 4 ? 'is-hi' : (cnt > 0 ? 'is-low' : '');
                return '<i class="' + pCls + '" title="' + esc(String(hr).padStart(2, '0') + ':00 — ' + cnt + ' samples') + '"></i>';
            }).join('');
            var dwellStr = Object.keys(tr.dwell || {}).map(function (apNm) {
                return apNm + ': ' + fmtUptimeShort(tr.dwell[apNm]);
            }).join(', ') || 'Collecting samples...';
            return '<div class="usn-mcard-item">' +
                '<div class="usn-mcard-head">' +
                '  <span><span class="usn-ut-sev ' + (tr.blocked ? 'is-crit' : tr.online ? 'is-ok' : '') + '">' + (tr.blocked ? 'Blocked' : tr.online ? 'Online' : 'Offline') + '</span> ' +
                '  <b>' + esc(tr.name || tr.mac) + '</b> <small>' + esc(tr.mac + (tr.ip ? ' · ' + tr.ip : '')) + '</small></span>' +
                '  <span class="usn-onboard-acts">' +
                (tr.online ? '<button type="button" class="btn btn-default btn-xs" data-usn-uact="reconnect" data-usn-umac="' + esc(tr.mac) + '">Reconnect</button>' : '') +
                '<button type="button" class="btn btn-default btn-xs" data-usn-ut-untrack="' + esc(tr.mac) + '">Untrack</button></span>' +
                '</div>' +
                '<div><small>AP: <b>' + esc(tr.ap_name || '—') + '</b> · Fav AP: <b>' + esc(tr.favorite_ap || '—') + '</b> · ' +
                esc((tr.signal ? tr.signal + ' dBm · ' : '') + (tr.band || '') + (tr.essid ? ' (' + tr.essid + ')' : '')) +
                ' · Dwell: ' + esc(dwellStr) + '</small></div>' +
                '<div class="usn-ut-pres" title="24-hour presence activity">' + presHtml + '</div>' +
                '</div>';
        }).join('') : '<p class="usn-pop-empty">No devices tracked yet. Pick any client above or click <b>Watch in Stalker</b> on a map pin.</p>';

        var histRows = hist.slice(0, 40).map(function (ev) {
            var dt = ev.ts ? new Date(ev.ts * 1000).toLocaleString() : '';
            var evCls = (ev.type === 'block' || ev.type === 'disconnect') ? 'is-warn' : 'is-ok';
            return '<tr><td><small>' + esc(dt) + '</small></td><td><span class="usn-ut-sev ' + evCls + '">' + esc(ev.type) + '</span></td>' +
                '<td><b>' + esc(ev.name || ev.mac) + '</b></td><td>' + esc((ev.prev_ap ? ev.prev_ap + ' -> ' : '') + (ev.ap_name || '—')) + '</td>' +
                '<td><small>' + esc((ev.signal ? ev.signal + ' dBm ' : '') + (ev.band || '')) + '</small></td></tr>';
        }).join('');

        return '<div class="usn-mcard-item">' +
            '<div class="usn-mcard-head"><b>Track Client Device (Wi-Fi Stalker)</b></div>' +
            '<div class="usn-url-row">' +
            '  <select id="usn-ut-smac-sel" class="form-control input-sm"><option value="">-- Choose client or enter MAC --</option>' + clientOpts + '</select>' +
            '  <input id="usn-ut-smac-inp" type="text" class="form-control input-sm" placeholder="aa:bb:cc:dd:ee:ff">' +
            '  <button type="button" class="btn btn-primary btn-sm" data-usn-ut="stalk-add"><i class="fa fa-plus"></i> Track</button>' +
            '</div></div>' +
            trackedHtml +
            '<div class="usn-mcard-item">' +
            '  <div class="usn-mcard-head"><b>Connection &amp; Roaming Log (' + hist.length + ')</b>' +
            '  <span class="usn-onboard-acts">' +
            (hist.length ? '<button type="button" class="btn btn-default btn-xs" data-usn-ut="stalk-csv"><i class="fa fa-download"></i> Export CSV</button>' : '') +
            (hist.length ? '<button type="button" class="btn btn-default btn-xs" data-usn-ut="stalk-clear">Clear</button>' : '') +
            '  </span></div>' +
            (hist.length ? '<table class="usn-ut-tbl"><thead><tr><th>Time</th><th>Event</th><th>Device</th><th>Access Point</th><th>RF</th></tr></thead><tbody>' + histRows + '</tbody></table>' :
                '<p class="usn-pop-empty">Connect, disconnect, and AP roaming transitions will be logged automatically.</p>') +
            '</div>' +
            '<div class="usn-mcard-item">' +
            '  <div class="usn-mcard-head"><b>Alert Webhooks (Slack / Discord / n8n)</b>' +
            '  <span class="usn-onboard-acts">' +
            '    <button type="button" class="btn btn-default btn-xs" data-usn-ut="webhook-test">Test Alert</button>' +
            '    <button type="button" class="btn btn-primary btn-xs" data-usn-ut="webhook-save">Save Webhook</button></span></div>' +
            '  <div class="usn-grid-2">' +
            '    <div class="form-group"><label>Webhook URL</label><input id="usn-ut-whurl" type="url" class="form-control input-sm" value="' + esc(wh.url || '') + '" placeholder="https://hooks.slack.com/services/..."></div>' +
            '    <div class="form-group"><label>Payload Format</label><select id="usn-ut-whfmt" class="form-control input-sm">' +
            '      <option value="generic"' + (wh.format === 'generic' ? ' selected' : '') + '>Generic JSON (n8n / Home Assistant)</option>' +
            '      <option value="discord"' + (wh.format === 'discord' ? ' selected' : '') + '>Discord</option>' +
            '      <option value="slack"' + (wh.format === 'slack' ? ' selected' : '') + '>Slack</option></select></div>' +
            '  </div>' +
            '  <div class="usn-ut-checks">' +
            ['connect', 'disconnect', 'roam', 'block', 'threat'].map(function (evK) {
                return '<label class="usn-switch"><input type="checkbox" data-usn-ut-whev="' + evK + '"' + (whEvs.indexOf(evK) !== -1 ? ' checked' : '') + '> <span>' + esc(evK) + '</span></label>';
            }).join('') + '</div></div>';
    }

    function renderUtThreats(tData) {
        var allEvs = Array.isArray(tData.events) ? tData.events : [];
        var q = String(S.threatQuery || '').trim().toLowerCase();
        var filtered = allEvs.filter(function (ev) {
            if (!q) { return true; }
            return (String(ev.signature || '') + ' ' + String(ev.category || '') + ' ' + String(ev.src_ip || '') + ' ' + String(ev.dst_ip || '') + ' ' + String(ev.source || '')).toLowerCase().indexOf(q) !== -1;
        });
        var atks = Array.isArray(tData.top_attackers) ? tData.top_attackers : [];
        var cats = Array.isArray(tData.categories) ? tData.categories : [];
        var evRows = filtered.slice(0, 60).map(function (ev) {
            var dt = ev.ts ? new Date(ev.ts * 1000).toLocaleString() : '';
            var sv = Number(ev.severity || 2);
            var svCls = sv >= 3 ? 'is-crit' : (sv === 2 ? 'is-warn' : '');
            return '<tr><td><small>' + esc(dt) + '</small><br><span class="usn-ut-sev">' + esc(ev.source || 'IDS') + '</span></td>' +
                '<td><span class="usn-ut-sev ' + svCls + '">Sev ' + esc(sv) + '</span> <b>' + esc(ev.signature || ev.category) + '</b><br><small>' + esc(ev.category || '') + ' (' + esc(ev.action || 'alert') + ')</small></td>' +
                '<td><code>' + esc(ev.src_ip || '?') + '</code> &rarr; <code>' + esc(ev.dst_ip || '?') + '</code></td>' +
                '<td>' + (ev.src_ip ? '<button type="button" class="btn btn-default btn-xs" data-usn-ut-ignore="' + esc(ev.src_ip) + '">Ignore IP</button>' : '') + '</td></tr>';
        }).join('');

        return '<div class="usn-ut-kpis">' +
            '  <div class="usn-ut-kpi"><small>Active Alerts</small><b>' + esc(allEvs.length) + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>Noise Suppressed</small><b>' + esc(tData.ignored_count || 0) + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>OPNsense IDS (Suricata)</small><b>' + esc(tData.ids_enabled ? 'Active' : 'Off / No Log') + '</b></div>' +
            '  <div class="usn-ut-kpi"><small>Top Attacker IPs</small><b>' + esc(atks.length) + '</b></div>' +
            '</div>' +
            '<div class="usn-mcard-item">' +
            '  <div class="usn-mcard-head"><b>Threat Filters &amp; Noise Suppression</b>' +
            '  <button type="button" class="btn btn-primary btn-xs" data-usn-ut="threat-save">Save Filters</button></div>' +
            '  <div class="usn-grid-2">' +
            '    <div class="form-group"><label>Live Search Alerts</label><input id="usn-ut-tquery" data-usn-ut-tquery type="text" class="form-control input-sm" value="' + esc(S.threatQuery || '') + '" placeholder="Signature, IP, category..."></div>' +
            '    <div class="form-group"><label>Min Severity</label><select id="usn-ut-tminsev" class="form-control input-sm">' +
            '      <option value="1"' + (Number(tData.min_severity) <= 1 ? ' selected' : '') + '>All Severities (1+)</option>' +
            '      <option value="2"' + (Number(tData.min_severity) === 2 ? ' selected' : '') + '>Medium &amp; High (2+)</option>' +
            '      <option value="3"' + (Number(tData.min_severity) >= 3 ? ' selected' : '') + '>High Only (3)</option></select></div>' +
            '  </div>' +
            '  <div class="form-group"><label>Ignore IPs / CIDRs (comma-separated)</label><input id="usn-ut-tignore" type="text" class="form-control input-sm" value="' + esc((tData.ignore_ips || []).join(', ')) + '" placeholder="e.g. 192.168.1.50, 10.0.0.0/24"></div>' +
            '</div>' +
            (atks.length || cats.length ? '<div class="usn-mcard-item"><b>Top Attackers &amp; Categories</b><div class="usn-band-chips">' +
                atks.map(function (a) { return '<span class="usn-sig-pill is-warn">' + esc(a.ip + ' (' + a.count + ')') + '</span>'; }).join('') +
                cats.map(function (ct) { return '<span class="usn-sig-pill">' + esc(ct.name + ': ' + ct.count) + '</span>'; }).join('') +
                '</div></div>' : '') +
            '<div class="usn-mcard-item"><b>Unified IPS / IDS Feed (' + filtered.length + ')</b>' +
            (filtered.length ? '<table class="usn-ut-tbl"><thead><tr><th>Time</th><th>Threat Signature</th><th>Flow</th><th></th></tr></thead><tbody>' + evRows + '</tbody></table>' :
                '<p class="usn-pop-empty">No matching security events detected across OPNsense Suricata IDS or UniFi IPS.</p>') +
            '</div>';
    }

    function renderUtArrest(aData) {
        var matrix = Array.isArray(aData.matrix) ? aData.matrix : [];
        var arrested = aData.arrested || {};
        var netOpts = matrix.map(function (nx) {
            return '<option value="' + esc(nx.id) + '" data-cidr="' + esc(nx.cidr || '') + '">' + esc(nx.name + (nx.vlan ? ' (VLAN ' + nx.vlan + ')' : '') + ' — ' + (nx.cidr || nx.ifname)) + '</option>';
        }).join('');

        var clientOpts = Object.keys(S.devices).map(function (mk) { return S.devices[mk]; })
            .filter(function (dv) { return dv && iconKey(dv) !== 'firewall' && iconKey(dv) !== 'ap'; })
            .sort(function (da, db) { return label(da).localeCompare(label(db)); })
            .map(function (dv) {
                var ipV = (dv.ips && dv.ips[0]) || '';
                var sel = S.toolkitTargetMac === dv.mac ? ' selected' : '';
                return '<option value="' + esc(dv.mac) + '" data-ip="' + esc(ipV) + '"' + sel + '>' + esc(label(dv) + (ipV ? ' (' + ipV + ')' : '') + ' — ' + dv.mac) + '</option>';
            }).join('');

        var matrixRows = matrix.map(function (nx) {
            var ssids = (nx.wlans || []).map(function (w) {
                return w.name + (w.is_guest ? ' [Guest]' : '') + (w.l2_isolation ? ' [Isolated]' : '');
            }).join(', ') || 'Wired / Shared';
            var lk = nx.dns_lock && nx.dns_lock.enabled;
            return '<tr><td><b>' + esc(nx.name) + '</b><br><small>' + esc(nx.cidr || nx.ifname) + (nx.vlan ? ' · VLAN ' + nx.vlan : '') + '</small></td>' +
                '<td>' + esc(ssids) + '</td>' +
                '<td>' + (lk ? '<span class="usn-ut-sev is-ok">DNS &rarr; ' + esc(nx.dns_lock.dns_ip) + '</span>' : '<span class="usn-ut-sev">Standard</span>') + '</td></tr>';
        }).join('');

        var arrestedRows = Object.keys(arrested).map(function (mk) {
            var inf = arrested[mk];
            var dv = S.devices[mk];
            return '<div class="usn-rf-item is-warn">' +
                '<div><b>' + esc((dv && label(dv)) || mk) + '</b> <span class="usn-ut-sev is-crit">' + esc(inf.mode) + '</span>' +
                '<div><small>' + esc(mk + (inf.ip ? ' · ' + inf.ip : '') + (inf.note ? ' · ' + inf.note : '')) + '</small></div></div>' +
                '<button type="button" class="btn btn-default btn-xs" data-usn-ut-release="' + esc(mk) + '" data-usn-ut-rip="' + esc(inf.ip || '') + '">Release</button></div>';
        }).join('');

        var dry = S.toolkitDryRun;
        var dryHtml = dry ? ('<div class="usn-ut-plan"><b>[HouseArrest] Dry-Run Preview:</b><ul>' +
            (dry.steps || []).map(function (stLine) { return '<li>' + esc(stLine) + '</li>'; }).join('') + '</ul>' +
            ((dry.pf_rules && dry.pf_rules.length) ? '<pre>' + esc(dry.pf_rules.join('\n')) + '</pre>' : '') + '</div>') : '';

        return '<div class="usn-mcard-item"><b>Networks, VLANs &amp; Wi-Fi Audit Matrix</b>' +
            (matrix.length ? '<table class="usn-ut-tbl"><thead><tr><th>Network / Subnet</th><th>Attached Wi-Fi SSIDs</th><th>DNS Lockdown</th></tr></thead><tbody>' + matrixRows + '</tbody></table>' :
                '<p class="usn-pop-empty">No internal networks detected in configuration.</p>') +
            '</div>' +
            '<div class="usn-mcard-item">' +
            '  <div class="usn-mcard-head"><b>DNS Lockdown (Enforce Pi-hole / AdGuard / Unbound)</b>' +
            '  <span class="usn-onboard-acts">' +
            '    <button type="button" class="btn btn-default btn-xs" data-usn-ut="dns-dry">Dry-Run</button>' +
            '    <button type="button" class="btn btn-primary btn-xs" data-usn-ut="dns-apply">Apply DNS Lock</button>' +
            '    <button type="button" class="btn btn-default btn-xs" data-usn-ut="dns-clear">Remove Lock</button></span></div>' +
            '  <div class="usn-grid-2">' +
            '    <div class="form-group"><label>Network / VLAN</label><select id="usn-ut-dnet" class="form-control input-sm">' + (netOpts || '<option value="lan" data-cidr="192.168.1.0/24">LAN</option>') + '</select></div>' +
            '    <div class="form-group"><label>Allowed DNS Server IP</label><input id="usn-ut-ddns" type="text" class="form-control input-sm" value="192.168.1.1" placeholder="e.g. 192.168.1.1"></div>' +
            '  </div>' +
            '  <label class="usn-switch"><input type="checkbox" id="usn-ut-ddot" checked> <span>Block external Port 53 bypass &amp; DNS-over-TLS (TCP/853)</span></label>' +
            '</div>' +
            '<div class="usn-mcard-item">' +
            '  <div class="usn-mcard-head"><b>Device Quarantine &amp; Isolation Presets</b>' +
            '  <span class="usn-onboard-acts">' +
            '    <button type="button" class="btn btn-default btn-xs" data-usn-ut="arrest-dry">Dry-Run</button>' +
            '    <button type="button" class="btn btn-danger btn-xs" data-usn-ut="arrest-apply">Apply House Arrest</button></span></div>' +
            '  <div class="usn-grid-2">' +
            '    <div class="form-group"><label>Target Device</label><select id="usn-ut-amac" class="form-control input-sm">' + (clientOpts || '<option value="">No client devices</option>') + '</select></div>' +
            '    <div class="form-group"><label>Isolation Preset</label><select id="usn-ut-amode" class="form-control input-sm">' +
            '      <option value="quarantine">Full Quarantine (Block Wi-Fi + All Traffic)</option>' +
            '      <option value="internet_only">Internet Only (Isolate from LAN)</option>' +
            '      <option value="lan_only">LAN Only (Block Internet Egress)</option>' +
            '      <option value="release">Release House Arrest</option></select></div>' +
            '  </div>' +
            '  <div class="form-group"><label>Marker Note</label><input id="usn-ut-anote" type="text" class="form-control input-sm" placeholder="Optional reason (tagged [HouseArrest])"></div>' +
            dryHtml +
            '</div>' +
            '<div class="usn-mcard-item"><b>Active [HouseArrest] Isolations (' + Object.keys(arrested).length + ')</b>' +
            (arrestedRows || '<p class="usn-pop-empty">No devices currently under House Arrest.</p>') + '</div>';
    }

    function renderUiToolkitModal() {
        var el = unifiModalEl();
        var td = S.toolkitData;
        if (!el || !td) {
            return;
        }
        var tab = S.toolkitTab || 'pulse';
        var nav = '<nav class="usn-mtabs">' +
            [['pulse', 'Network Pulse'], ['stalker', 'Wi-Fi Stalker'], ['threats', 'Threat Watch'], ['arrest', 'House Arrest']].map(function (tb) {
                return '<button type="button" class="usn-mtab' + (tab === tb[0] ? ' is-active' : '') + '" data-usn-uttab="' + tb[0] + '">' + esc(tb[1]) + '</button>';
            }).join('') + '</nav>';
        var body = tab === 'pulse' ? renderUtPulse(td.pulse || {}) :
            tab === 'stalker' ? renderUtStalker(td.stalker || {}) :
            tab === 'threats' ? renderUtThreats(td.threats || {}) :
            renderUtArrest(td.house_arrest || {});

        el.innerHTML = '<div class="usn-modal-card is-wide">' +
            '<header class="usn-modal-head"><span><i class="fa fa-toolbox" aria-hidden="true"></i> <b>UniSense UI Toolkit</b> <small class="usn-hint-inline">(Pulse · Stalker · Threat Watch · House Arrest)</small></span>' +
            '<button type="button" class="usn-p-close" data-usn-umodal="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
            nav +
            '<div class="usn-modal-body">' + body + '<div class="usn-dialog-msg" data-usn-umodal="msg" role="alert"></div></div>' +
            '<footer class="usn-modal-foot"><button type="button" class="btn btn-default" data-usn-ut="refresh"><i class="fa fa-arrows-rotate"></i> Refresh Toolkit</button>' +
            '<button type="button" class="btn btn-default" data-usn-umodal="close">Close</button></footer></div>';
    }

    function openUiToolkitModal(tab) {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        S.toolkitTab = tab || S.toolkitTab || 'pulse';
        el.hidden = false;
        el.innerHTML = '<div class="usn-modal-card is-wide"><div class="usn-loading"><i class="fa fa-spinner fa-pulse"></i></div></div>';
        fetchJson('/api/unisense/networkmap/toolkit', 20000).then(function (res) {
            S.toolkitData = res && res.ok ? res : { ok: false, pulse: { unifi_error: (res && res.error) || 'Could not load UI Toolkit telemetry.' }, stalker: {}, threats: {}, house_arrest: {} };
            renderUiToolkitModal();
        });
    }

    function toolkitCsvExport() {
        var hist = (S.toolkitData && S.toolkitData.stalker && S.toolkitData.stalker.history) || [];
        var csvLines = ['timestamp,event,mac,name,ap_name,prev_ap,signal,band,essid'].concat(hist.map(function (ev) {
            return [ev.ts, ev.type, ev.mac, ev.name, ev.ap_name, ev.prev_ap, ev.signal, ev.band, ev.essid].map(function (v) {
                return '"' + String(v === undefined || v === null ? '' : v).replace(/"/g, '""') + '"';
            }).join(',');
        }));
        var blob = new window.Blob([csvLines.join('\n')], { type: 'text/csv;charset=utf-8' });
        var url = window.URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'wifi-stalker-history.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
    }

    function bindUnifiModal() {
        var el = unifiModalEl();
        if (!el) {
            return;
        }
        el.addEventListener('click', function (e) {
            if (e.target === el) {
                closeUnifiModal();
                return;
            }
            var pick = e.target.closest ? e.target.closest('[data-usn-pick-url]') : null;
            if (pick) {
                el.querySelector('#usn-u-url').value = pick.getAttribute('data-usn-pick-url');
                return;
            }
            var pickSite = e.target.closest ? e.target.closest('[data-usn-pick-site]') : null;
            if (pickSite) {
                el.querySelector('#usn-u-site').value = pickSite.getAttribute('data-usn-pick-site');
                return;
            }
            var mtab = e.target.closest ? e.target.closest('[data-usn-umtab]') : null;
            if (mtab) {
                S.manageTab = mtab.getAttribute('data-usn-umtab');
                renderUnifiManageModal();
                return;
            }
            var uttab = e.target.closest ? e.target.closest('[data-usn-uttab]') : null;
            if (uttab) {
                S.toolkitTab = uttab.getAttribute('data-usn-uttab');
                renderUiToolkitModal();
                return;
            }
            var utIgnore = e.target.closest ? e.target.closest('[data-usn-ut-ignore]') : null;
            if (utIgnore) {
                var igIp = utIgnore.getAttribute('data-usn-ut-ignore');
                var curIg = ((S.toolkitData && S.toolkitData.threats && S.toolkitData.threats.ignore_ips) || []).slice();
                if (curIg.indexOf(igIp) === -1) { curIg.push(igIp); }
                postJson('/api/unisense/networkmap/toolkit_cmd', { op: 'threat_filter_save', ignore_ips: curIg, min_severity: (S.toolkitData && S.toolkitData.threats && S.toolkitData.threats.min_severity) || 1 }).then(function () {
                    openUiToolkitModal('threats');
                });
                return;
            }
            var utUntrack = e.target.closest ? e.target.closest('[data-usn-ut-untrack]') : null;
            if (utUntrack) {
                postJson('/api/unisense/networkmap/toolkit_cmd', { op: 'stalk_remove', mac: utUntrack.getAttribute('data-usn-ut-untrack') }).then(function () {
                    openUiToolkitModal('stalker');
                });
                return;
            }
            var utRelease = e.target.closest ? e.target.closest('[data-usn-ut-release]') : null;
            if (utRelease) {
                postJson('/api/unisense/networkmap/toolkit_cmd', { op: 'house_arrest', mode: 'release', mac: utRelease.getAttribute('data-usn-ut-release'), ip: utRelease.getAttribute('data-usn-ut-rip') || '' }).then(function () {
                    openUiToolkitModal('arrest');
                    refresh(true);
                });
                return;
            }
            var utActBtn = e.target.closest ? e.target.closest('[data-usn-ut]') : null;
            if (utActBtn) {
                var utAct = utActBtn.getAttribute('data-usn-ut');
                var utMsg = el.querySelector('[data-usn-umodal="msg"]');
                var showUtMsg = function (txt, okFlag) {
                    if (utMsg) { utMsg.textContent = txt; utMsg.classList.toggle('is-ok', !!okFlag); }
                };
                if (utAct === 'refresh') {
                    openUiToolkitModal(S.toolkitTab);
                } else if (utAct === 'copy-debug') {
                    var dbg = JSON.stringify({ pulse: S.toolkitData && S.toolkitData.pulse, threats: S.toolkitData && S.toolkitData.threats ? { raw: S.toolkitData.threats.raw_count, ids_enabled: S.toolkitData.threats.ids_enabled } : {} }, null, 2);
                    copyText(dbg).then(function (okCopy) { showUtMsg(okCopy ? 'Debug snapshot copied to clipboard.' : 'Copy failed.', okCopy); });
                } else if (utAct === 'stalk-csv') {
                    toolkitCsvExport();
                    showUtMsg('Exported Wi-Fi Stalker CSV log.', true);
                } else if (utAct === 'stalk-add') {
                    var sMac = String((el.querySelector('#usn-ut-smac-inp') || {}).value || '').trim() || String((el.querySelector('#usn-ut-smac-sel') || {}).value || '').trim();
                    postJson('/api/unisense/networkmap/toolkit_cmd', { op: 'stalk_add', mac: sMac }).then(function (res) {
                        showUtMsg((res && res.ok) ? ('Tracking ' + sMac) : ((res && res.error) || 'Invalid MAC address.'), !!(res && res.ok));
                        if (res && res.ok) { openUiToolkitModal('stalker'); }
                    });
                } else if (utAct === 'stalk-clear') {
                    postJson('/api/unisense/networkmap/toolkit_cmd', { op: 'stalk_clear' }).then(function () { openUiToolkitModal('stalker'); });
                } else if (utAct === 'webhook-save' || utAct === 'webhook-test') {
                    var whEvList = [];
                    el.querySelectorAll('[data-usn-ut-whev]:checked').forEach(function (chk) { whEvList.push(chk.getAttribute('data-usn-ut-whev')); });
                    postJson('/api/unisense/networkmap/toolkit_cmd', {
                        op: utAct === 'webhook-test' ? 'webhook_test' : 'webhook_save',
                        url: String((el.querySelector('#usn-ut-whurl') || {}).value || '').trim(),
                        format: String((el.querySelector('#usn-ut-whfmt') || {}).value || 'generic'),
                        events: whEvList
                    }).then(function (res) {
                        showUtMsg((res && res.ok) ? (utAct === 'webhook-test' ? 'Webhook test delivered!' : 'Webhook configuration saved.') : ((res && (res.error || res.reason)) || 'Webhook action failed.'), !!(res && res.ok));
                    });
                } else if (utAct === 'threat-save') {
                    postJson('/api/unisense/networkmap/toolkit_cmd', {
                        op: 'threat_filter_save',
                        ignore_ips: String((el.querySelector('#usn-ut-tignore') || {}).value || ''),
                        min_severity: parseInt((el.querySelector('#usn-ut-tminsev') || {}).value, 10) || 1
                    }).then(function (res) {
                        showUtMsg((res && res.ok) ? 'Threat Watch filters saved.' : ((res && res.error) || 'Could not save filters.'), !!(res && res.ok));
                        if (res && res.ok) { openUiToolkitModal('threats'); }
                    });
                } else if (utAct === 'dns-dry' || utAct === 'dns-apply' || utAct === 'dns-clear') {
                    var dnetEl = el.querySelector('#usn-ut-dnet');
                    var dopt = dnetEl && dnetEl.options[dnetEl.selectedIndex];
                    postJson('/api/unisense/networkmap/toolkit_cmd', {
                        op: 'dns_lockdown',
                        network: dnetEl ? dnetEl.value : 'lan',
                        cidr: dopt ? dopt.getAttribute('data-cidr') : '',
                        dns_ip: String((el.querySelector('#usn-ut-ddns') || {}).value || '').trim(),
                        block_dot: !!(el.querySelector('#usn-ut-ddot') && el.querySelector('#usn-ut-ddot').checked),
                        enabled: utAct !== 'dns-clear',
                        dry_run: utAct === 'dns-dry'
                    }).then(function (res) {
                        if (res && res.ok && utAct === 'dns-dry') { S.toolkitDryRun = res; renderUiToolkitModal(); }
                        else {
                            S.toolkitDryRun = null;
                            showUtMsg((res && res.ok) ? (utAct === 'dns-clear' ? 'Removed DNS lock.' : 'Applied [HouseArrest] DNS lock.') : ((res && res.error) || 'DNS lockdown failed.'), !!(res && res.ok));
                            if (res && res.ok) { openUiToolkitModal('arrest'); }
                        }
                    });
                } else if (utAct === 'arrest-dry' || utAct === 'arrest-apply') {
                    var amacEl = el.querySelector('#usn-ut-amac');
                    var aopt = amacEl && amacEl.options[amacEl.selectedIndex];
                    postJson('/api/unisense/networkmap/toolkit_cmd', {
                        op: 'house_arrest',
                        mac: amacEl ? amacEl.value : '',
                        ip: aopt ? aopt.getAttribute('data-ip') : '',
                        mode: String((el.querySelector('#usn-ut-amode') || {}).value || 'quarantine'),
                        note: String((el.querySelector('#usn-ut-anote') || {}).value || '').trim(),
                        dry_run: utAct === 'arrest-dry'
                    }).then(function (res) {
                        if (res && res.ok && utAct === 'arrest-dry') { S.toolkitDryRun = res; renderUiToolkitModal(); }
                        else {
                            S.toolkitDryRun = null;
                            showUtMsg((res && res.ok) ? 'Applied [HouseArrest] policy.' : ((res && res.error) || 'House Arrest policy failed.'), !!(res && res.ok));
                            if (res && res.ok) { openUiToolkitModal('arrest'); refresh(true); }
                        }
                    });
                }
                return;
            }
            var muact = e.target.closest ? e.target.closest('[data-usn-uact]') : null;
            if (muact) {
                var mAct = muact.getAttribute('data-usn-uact');
                var mMac = muact.getAttribute('data-usn-umac');
                var mMsg = el.querySelector('[data-usn-umodal="msg"]');
                muact.disabled = true;
                postJson('/api/unisense/networkmap/unifi_action', { action: mAct, mac: mMac }).then(function (res) {
                    muact.disabled = false;
                    if (mMsg) {
                        mMsg.textContent = (res && res.ok) ? ('UniFi action "' + mAct + '" sent.') : ((res && res.error) || 'UniFi action failed.');
                        mMsg.classList.toggle('is-ok', !!(res && res.ok));
                    }
                });
                return;
            }
            var wqr = e.target.closest ? e.target.closest('[data-usn-wlan-qr]') : null;
            if (wqr) {
                var qcard = wqr.closest('[data-usn-wlan-card]');
                var qslot = qcard.querySelector('[data-usn-qr-slot]');
                var qssid = String(qcard.querySelector('[data-usn-wf="name"]').value || '').trim();
                var qpass = String(qcard.querySelector('[data-usn-wf="passphrase"]').value || '');
                var qhidden = !!qcard.querySelector('[data-usn-wf="hide_ssid"]').checked;
                var qesc = function (s) { return String(s || '').replace(/([\\;,:""])/g, '\\$1'); };
                var wifiUri = 'WIFI:T:' + (qpass ? 'WPA' : 'nopass') + ';S:' + qesc(qssid) + ';' +
                    (qpass ? ('P:' + qesc(qpass) + ';') : '') + (qhidden ? 'H:true;' : '') + ';';
                var svg = qrSvg(wifiUri);
                qslot.hidden = false;
                qslot.innerHTML = svg ? (svg + '<div class="usn-qr-meta"><b>' + esc(qssid) + '</b><small>' +
                    esc(qpass ? 'Scan with phone camera to connect.' : 'No passphrase entered above — enter passphrase if encrypted.') +
                    '</small></div>') : '<small>SSID + passphrase is too long for local QR card.</small>';
                return;
            }
            var ugsave = e.target.closest ? e.target.closest('[data-usn-ug-save]') : null;
            if (ugsave) {
                var ugId = ugsave.getAttribute('data-usn-ug-save');
                var ugCard = ugsave.closest('[data-usn-ug-card]');
                var ugMsg = el.querySelector('[data-usn-umodal="msg"]');
                ugsave.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', {
                    op: 'usergroup_save',
                    id: ugId,
                    name: String(ugCard.querySelector('[data-usn-ugf="name"]').value || '').trim(),
                    qos_rate_max_down: parseInt(ugCard.querySelector('[data-usn-ugf="down"]').value, 10),
                    qos_rate_max_up: parseInt(ugCard.querySelector('[data-usn-ugf="up"]').value, 10)
                }).then(function (res) {
                    ugsave.disabled = false;
                    if (ugMsg) {
                        ugMsg.textContent = (res && res.ok) ? 'Saved UniFi bandwidth profile.' : ((res && res.error) || 'Could not save profile.');
                        ugMsg.classList.toggle('is-ok', !!(res && res.ok));
                    }
                    if (res && res.ok) { openUnifiManageModal('profiles'); }
                });
                return;
            }
            var wsave = e.target.closest ? e.target.closest('[data-usn-wlan-save]') : null;
            if (wsave) {
                var wid = wsave.getAttribute('data-usn-wlan-save');
                var wcard = wsave.closest('[data-usn-wlan-card]');
                var wmsg = el.querySelector('[data-usn-umodal="msg"]');
                var wvlan = String(wcard.querySelector('[data-usn-wf="vlan"]').value || '').trim();
                var wpass = String(wcard.querySelector('[data-usn-wf="passphrase"]').value || '');
                var wugEl = wcard.querySelector('[data-usn-wf="usergroup_id"]');
                var wpayload = {
                    op: 'wlan_save',
                    id: wid,
                    name: String(wcard.querySelector('[data-usn-wf="name"]').value || '').trim(),
                    enabled: !!wcard.querySelector('[data-usn-wf="enabled"]').checked,
                    hide_ssid: !!wcard.querySelector('[data-usn-wf="hide_ssid"]').checked,
                    wpa3_support: !!wcard.querySelector('[data-usn-wf="wpa3_support"]').checked,
                    fast_roaming_enabled: !!wcard.querySelector('[data-usn-wf="fast_roaming_enabled"]').checked,
                    is_guest: !!wcard.querySelector('[data-usn-wf="is_guest"]').checked,
                    pmf_mode: String(wcard.querySelector('[data-usn-wf="pmf_mode"]').value || 'optional'),
                    vlan_enabled: wvlan !== '',
                    mac_filter_enabled: !!(wcard.querySelector('[data-usn-wf="mac_filter_enabled"]') && wcard.querySelector('[data-usn-wf="mac_filter_enabled"]').checked),
                    mac_filter_policy: String((wcard.querySelector('[data-usn-wf="mac_filter_policy"]') || {}).value || 'allow'),
                    mac_filter_list: String((wcard.querySelector('[data-usn-wf="mac_filter_list"]') || {}).value || '').split(/[,\s]+/).map(function (x) { return x.trim(); }).filter(Boolean),
                    schedule_enabled: !!(wcard.querySelector('[data-usn-wf="schedule_enabled"]') && wcard.querySelector('[data-usn-wf="schedule_enabled"]').checked)
                };
                var wwinEl = wcard.querySelector('[data-usn-wf="schedule_win"]');
                if (wpayload.schedule_enabled && wwinEl && /^\d{4}-\d{4}$/.test(String(wwinEl.value || '').trim())) {
                    var winVal = String(wwinEl.value).trim();
                    wpayload.schedule = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'].map(function (dy) { return dy + '|' + winVal; });
                }
                if (wugEl && wugEl.value) {
                    wpayload.usergroup_id = wugEl.value;
                }
                if (wvlan !== '') {
                    wpayload.vlan = wvlan;
                }
                if (wpass !== '') {
                    wpayload.passphrase = wpass;
                }
                wsave.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', wpayload).then(function (res) {
                    wsave.disabled = false;
                    if (wmsg) {
                        wmsg.textContent = (res && res.ok) ? 'Saved Wi-Fi SSID settings.' : ((res && res.error) || 'Could not save SSID.');
                        wmsg.classList.toggle('is-ok', !!(res && res.ok));
                    }
                    if (res && res.ok) {
                        refresh(true);
                    }
                });
                return;
            }
            var apsave = e.target.closest ? e.target.closest('[data-usn-ap-save]') : null;
            if (apsave) {
                var apmac = apsave.getAttribute('data-usn-ap-save');
                var acard = apsave.closest('[data-usn-ap-card]');
                var amsg = el.querySelector('[data-usn-umodal="msg"]');
                var radiosOut = [];
                acard.querySelectorAll('[data-usn-rrow]').forEach(function (rr) {
                    radiosOut.push({
                        radio: rr.getAttribute('data-usn-rrow'),
                        channel: String(rr.querySelector('[data-usn-rf="channel"]').value || 'auto').trim(),
                        ht: rr.querySelector('[data-usn-rf="ht"]').value,
                        tx_power_mode: rr.querySelector('[data-usn-rf="tx_power_mode"]').value
                    });
                });
                apsave.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', {
                    op: 'device_save',
                    mac: apmac,
                    name: String(acard.querySelector('[data-usn-af="name"]').value || '').trim(),
                    led_override: String(acard.querySelector('[data-usn-af="led_override"]').value || 'default'),
                    radios: radiosOut
                }).then(function (res) {
                    apsave.disabled = false;
                    if (amsg) {
                        amsg.textContent = (res && res.ok) ? 'Saved AP settings & radio config.' : ((res && res.error) || 'Could not save AP.');
                        amsg.classList.toggle('is-ok', !!(res && res.ok));
                    }
                    if (res && res.ok) {
                        refresh(true);
                    }
                });
                return;
            }
            var vdel = e.target.closest ? e.target.closest('[data-usn-vdel]') : null;
            if (vdel) {
                var vid = vdel.getAttribute('data-usn-vdel');
                var vmsg = el.querySelector('[data-usn-umodal="msg"]');
                vdel.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'delete_voucher', id: vid }).then(function (res) {
                    vdel.disabled = false;
                    if (vmsg) {
                        vmsg.textContent = (res && res.ok) ? 'Revoked guest voucher.' : ((res && res.error) || 'Could not revoke voucher.');
                        vmsg.classList.toggle('is-ok', !!(res && res.ok));
                    }
                    if (res && res.ok) { openUnifiManageModal('vouchers'); }
                });
                return;
            }
            var b = e.target.closest ? e.target.closest('[data-usn-umodal]') : null;
            if (!b) {
                return;
            }
            var act = b.getAttribute('data-usn-umodal');
            var msgEl = el.querySelector('[data-usn-umodal="msg"]');
            var setMsg = function (txt, ok) {
                if (msgEl) {
                    msgEl.textContent = txt;
                    msgEl.classList.toggle('is-ok', !!ok);
                }
            };
            if (act === 'close') {
                closeUnifiModal();
            } else if (act === 'open-manage') {
                openUnifiManageModal('ssids');
            } else if (act === 'open-settings') {
                openUnifiModal();
            } else if (act === 'rf-reconnect') {
                var rfMac = b.getAttribute('data-usn-umac');
                b.disabled = true;
                postJson('/api/unisense/networkmap/unifi_action', { action: 'reconnect', mac: rfMac }).then(function (res) {
                    b.disabled = false;
                    setMsg((res && res.ok) ? 'Reconnect requested for client.' : ((res && res.error) || 'Reconnect failed.'), !!(res && res.ok));
                });
            } else if (act === 'auto-optimize') {
                b.disabled = true;
                setMsg('Calculating least-congested non-overlapping channels...', false);
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'auto_optimize_channels' }).then(function (res) {
                    b.disabled = false;
                    var uCnt = (res && res.result && res.result.updated) || 0;
                    setMsg((res && res.ok) ? ('Auto-optimized channels on ' + uCnt + ' AP(s).') : ((res && res.error) || 'Channel optimization failed.'), !!(res && res.ok));
                    if (res && res.ok) { openUnifiManageModal('matrix'); refresh(true); }
                });
            } else if (act === 'rolling-upgrade') {
                b.disabled = true;
                setMsg('Starting rolling AP firmware upgrade...', false);
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'rolling_upgrade' }).then(function (res) {
                    b.disabled = false;
                    var upgList = (res && res.result && res.result.upgrading) || [];
                    setMsg((res && res.ok) ? ('Firmware upgrade started on ' + upgList.length + ' AP(s).') : ((res && res.error) || 'Rolling upgrade failed.'), !!(res && res.ok));
                    if (res && res.ok) { refresh(true); }
                });
            } else if (act === 'voucher-create') {
                b.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', {
                    op: 'create_voucher',
                    count: parseInt(el.querySelector('#usn-v-cnt').value, 10) || 1,
                    expire: parseInt(el.querySelector('#usn-v-exp').value, 10) || 1440,
                    quota: parseInt(el.querySelector('#usn-v-quo').value, 10) || 1,
                    note: String(el.querySelector('#usn-v-note').value || '').trim()
                }).then(function (res) {
                    b.disabled = false;
                    setMsg((res && res.ok) ? 'Created guest voucher(s).' : ((res && res.error) || 'Could not create vouchers.'), !!(res && res.ok));
                    if (res && res.ok) { openUnifiManageModal('vouchers'); }
                });
            } else if (act === 'unifi-backup') {
                b.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'backup_trigger' }).then(function (res) {
                    b.disabled = false;
                    setMsg((res && res.ok) ? 'Triggered UniFi controller backup snapshot.' : ((res && res.error) || 'Backup trigger failed.'), !!(res && res.ok));
                });
            } else if (act === 'site-save') {
                b.disabled = true;
                postJson('/api/unisense/networkmap/unifi_cmd', {
                    op: 'site_save',
                    led_enabled: !!el.querySelector('#usn-site-led').checked,
                    auto_upgrade: !!el.querySelector('#usn-site-up').checked,
                    mesh_enabled: !!el.querySelector('#usn-site-mesh').checked
                }).then(function (res) {
                    b.disabled = false;
                    setMsg((res && res.ok) ? 'Saved UniFi site settings.' : ((res && res.error) || 'Could not save site settings.'), !!(res && res.ok));
                });
            } else if (act === 'sync-push') {
                b.disabled = true;
                setMsg('Pushing OPNsense custom names to UniFi...', false);
                postJson('/api/unisense/networkmap/unifi_cmd', { op: 'sync_names', from_opnsense: true }).then(function (res) {
                    b.disabled = false;
                    var updCnt = (res && res.result && res.result.updated !== undefined) ? res.result.updated : ((res && res.updated) || 0);
                    setMsg((res && res.ok) ? ('Updated ' + updCnt + ' device name(s) in UniFi.') : ((res && res.error) || 'Name sync failed.'), !!(res && res.ok));
                });
            } else if (act === 'sync-pull') {
                var pullMacs = Object.keys(S.devices).filter(function (mk) {
                    var dv = S.devices[mk];
                    return dv && dv.unifi && dv.unifi.name && !(S.labels[mk] && S.labels[mk].name);
                });
                if (!pullMacs.length) {
                    setMsg('All UniFi device names are already in OPNsense labels.', true);
                    return;
                }
                b.disabled = true;
                var pullChain = Promise.resolve(0);
                pullMacs.forEach(function (mk) {
                    pullChain = pullChain.then(function (cnt) {
                        return putLabel(mk, { name: S.devices[mk].unifi.name }).then(function () { return cnt + 1; });
                    });
                });
                pullChain.then(function (cnt) {
                    b.disabled = false;
                    setMsg('Imported ' + cnt + ' name(s) from UniFi into OPNsense labels.', true);
                    renderAll();
                });
            } else if (act === 'clear-key') {
                el.dataset.clearKey = '1';
                el.querySelector('#usn-u-key').value = '';
                el.querySelector('#usn-u-key').placeholder = 'Cleared (save to apply)';
            } else if (act === 'clear-pass') {
                el.dataset.clearPass = '1';
                el.querySelector('#usn-u-pass').value = '';
                el.querySelector('#usn-u-pass').placeholder = 'Cleared (save to apply)';
            } else if (act === 'discover') {
                var box = el.querySelector('[data-usn-umodal="found"]');
                b.disabled = true;
                setMsg('Scanning network for UniFi instances...', false);
                fetchJson('/api/unisense/networkmap/unifi_discover', 30000).then(function (res) {
                    b.disabled = false;
                    var list = (res && Array.isArray(res.controllers)) ? res.controllers : [];
                    if (!list.length) {
                        box.hidden = true;
                        setMsg('No UniFi OS or legacy UniFi Network instances responded on the network.', false);
                        return;
                    }
                    setMsg('Found ' + list.length + ' controller(s). Click one to select it.', true);
                    box.hidden = false;
                    box.innerHTML = list.map(function (c) {
                        var kind = c.flavor === 'unifi-os' ? 'UniFi OS' : 'UniFi Network';
                        var extra = [c.name, c.hardware, c.version ? 'v' + c.version : ''].filter(Boolean).join(' · ');
                        return '<button type="button" class="usn-found-item" data-usn-pick-url="' + esc(c.url) + '">' +
                            '<b>' + esc(c.url) + '</b><span>' + esc(kind + (extra ? ' · ' + extra : '')) + '</span></button>';
                    }).join('');
                });
            } else if (act === 'sites') {
                var sbox = el.querySelector('[data-usn-umodal="sites-list"]');
                b.disabled = true;
                setMsg('Loading UniFi sites...', false);
                postJson('/api/unisense/networkmap/unifi_sites', { unifi: readUnifiForm(el) }).then(function (res) {
                    b.disabled = false;
                    var slist = (res && Array.isArray(res.sites)) ? res.sites : [];
                    if (!slist.length) {
                        sbox.hidden = true;
                        setMsg((res && res.error) || 'No sites returned by controller.', false);
                        return;
                    }
                    setMsg('Select a site below.', true);
                    sbox.hidden = false;
                    sbox.innerHTML = slist.map(function (s) {
                        return '<button type="button" class="usn-found-item" data-usn-pick-site="' + esc(s.name) + '">' +
                            '<b>' + esc(s.desc || s.name) + '</b><span>' + esc(s.name) + '</span></button>';
                    }).join('');
                });
            } else if (act === 'test') {
                b.disabled = true;
                setMsg('Testing UniFi connection...', false);
                postJson('/api/unisense/networkmap/unifi_test', { unifi: readUnifiForm(el) }).then(function (res) {
                    b.disabled = false;
                    if (res && res.ok && res.controller) {
                        var c = res.controller;
                        var n = res.counts || {};
                        var kind = c.flavor === 'unifi-os' ? 'UniFi OS' : 'UniFi Network (Legacy)';
                        setMsg('Connected to ' + kind + (c.name ? ' (' + c.name + ')' : '') + ' at ' + c.url +
                            ' via ' + c.auth + ' — ' + (n.aps || 0) + ' APs, ' + (n.clients || 0) + ' online clients.', true);
                        el.dataset.clearKey = '';
                        el.dataset.clearPass = '';
                        refresh(true);
                    } else {
                        var errText = (res && res.error) || 'Connection test failed.';
                        if (res && res.validations) {
                            errText = Object.keys(res.validations).map(function (k) { return res.validations[k]; }).join(' ');
                        }
                        setMsg(errText, false);
                    }
                });
            } else if (act === 'save') {
                b.disabled = true;
                postJson('/api/unisense/networkmap/unifi_settings', { unifi: readUnifiForm(el) }).then(function (res) {
                    b.disabled = false;
                    if (res && res.result === 'saved') {
                        el.dataset.clearKey = '';
                        el.dataset.clearPass = '';
                        closeUnifiModal();
                        refresh(true);
                    } else {
                        var errText = (res && res.error) || 'Could not save UniFi settings.';
                        if (res && res.validations) {
                            errText = Object.keys(res.validations).map(function (k) { return res.validations[k]; }).join(' ');
                        }
                        setMsg(errText, false);
                    }
                });
            }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && !el.hidden) {
                closeUnifiModal();
            }
        });
        el.addEventListener('input', function (e) {
            if (e.target && e.target.hasAttribute('data-usn-ut-tquery')) {
                S.threatQuery = e.target.value;
                renderUiToolkitModal();
                var fq = el.querySelector('[data-usn-ut-tquery]');
                if (fq) { fq.focus(); fq.setSelectionRange(fq.value.length, fq.value.length); }
            }
        });
    }

    /* ---------------------------------------------------------- lifecycle */
    var refreshTimer = null;
    var refreshing = false;

    function refresh(manual) {
        if (refreshing) {
            return;
        }
        refreshing = true;
        clearTimeout(refreshTimer);
        var btn = root.querySelector('[data-usn="refresh"] i');
        if (btn && manual) {
            btn.classList.add('fa-spin');
        }
        load().catch(function () {
            S.failed = !S.loaded;
        }).then(function () {
            refreshing = false;
            if (btn) {
                btn.classList.remove('fa-spin');
            }
            renderAll();
            if (S.live && !trafficTimer && !trafficBusy) {
                pollTraffic();
            }
            refreshTimer = setTimeout(function () { refresh(false); }, 30000);
        });
    }

    document.addEventListener('visibilitychange', function () {
        if (!document.hidden) {
            refresh(false);
            if (S.live) {
                pollTraffic();
            }
        }
    });

    function start() {
        renderShell();
        refresh(false);   /* starts live traffic once the interfaces are known */
        inetStart();
        var hsh = window.location ? window.location.hash : '';
        if (hsh === '#umanage') {
            openUnifiManageModal('ssids');
        } else if (hsh === '#toolkit' || hsh === '#pulse' || hsh === '#stalker' || hsh === '#threats' || hsh === '#arrest') {
            openUiToolkitModal(hsh === '#toolkit' ? 'pulse' : hsh.slice(1));
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }

    /* exposed for tests */
    window.UniSenseNetworkMap = { guessIcon: guessIcon, inSubnet: inSubnet, autoPlaceFloorplan: autoPlaceFloorplan, state: S };
})();
