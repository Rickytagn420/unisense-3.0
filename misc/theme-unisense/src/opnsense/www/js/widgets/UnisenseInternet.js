/*
 * UniSense for OPNsense: the UniSense Dashboard card (widget id: unisenseinternet)
 * (c) Ox1d3x3, BSD 2-Clause License
 *
 * How your Internet is doing now (a health grade from the gateway's latency,
 * jitter and loss), a live speed graph, the last 24 hours (data down and up,
 * the busiest minute, latency, loss, outages, an hour-by-hour strip), the
 * firewall (connections, new per second, blocked) and how long the box has
 * been up; and the system: CPU (live), memory, disk, swap, temperatures, load;
 * about this firewall (versions, updates, the last configuration change, the
 * clock and UniSense's own version, with a one-click update); the interfaces
 * (up or down, address, link speed, live in and out, errors); the gateways
 * (latency, loss); the services (stopped ones first) and the firewall's mbufs.
 * Sections are chosen with the card's gear (the dashboard's widget options), and
 * so is the graph's style (spikes, bars or smooth).
 * The live graph polls the core's interface counters every 2 s; the Internet
 * figures come from /api/unisense/internet/status, the system from the core's
 * own endpoints (the same ones its CPU, Memory, Disk and Thermal widgets use).
 */

const LIB = 2;              /* the speedgraph.js interface this card needs */

export default class UnisenseInternet extends BaseWidget {
    static get ALL() {
        return ['internet', 'system', 'info', 'interfaces', 'gateways', 'services', 'wifi', 'firewall'];
    }

    constructor(config) {
        super(config);
        this.tickTimeout = 30;
        this.graph = null;
        this.stopPoll = null;
        this.wanKey = '';
        this.shown = { rx: 0, tx: 0 };
        this.configurable = true;
        this.sections = UnisenseInternet.ALL.slice();
        this.ifPrev = null;
        this.ifTimer = null;
        this.infoAt = 0;
        this.style = 'spikes';
        this.cpuGraph = null;
        this.cpuType = '';
        this.unifiOk = false;
    }

    async getWidgetOptions() {
        const T = (k, f) => this.t(k, f);
        return {
            /* "parts", not 1.18's "sections": the dashboard saved 1.18's default
               (internet, system, firewall), which would hide every new section */
            parts: {
                title: T('sections', 'Show'),
                type: 'select_multiple',
                options: [['internet', T('secInternet', 'Internet')], ['system', T('secSystem', 'System: CPU, memory, disk, temperatures')],
                    ['info', T('secInfo', 'About this firewall: versions, updates, clock')], ['interfaces', T('secInterfaces', 'Interfaces')],
                    ['gateways', T('secGateways', 'Gateways')], ['services', T('secServices', 'Services')],
                    ['wifi', T('secWifi', 'Wi-Fi / Access Points (UniFi)')],
                    ['firewall', T('secFirewall', 'Firewall')]].map(([value, label]) => ({ value, label })),
                default: UnisenseInternet.ALL.slice()
            },
            graph: {
                title: T('graphStyle', 'Speed graph'),
                type: 'select',
                options: [['spikes', T('styleSpikes', 'Spikes')], ['bars', T('styleBars', 'Bars')], ['smooth', T('styleSmooth', 'Smooth')]]
                    .map(([value, label]) => ({ value, label })),
                default: 'spikes'
            }
        };
    }

    async onWidgetOptionsChanged(options) {
        this.applyConfig(options || await this.getWidgetConfig());
    }

    applyConfig(cfg) {
        const root = $(`#usi-${this.id}`);
        this.sections = UnisenseInternet.pick(cfg, (this.config && this.config.widget) || {});
        this.style = cfg.graph || 'spikes';
        root.find('[data-usd-sec]').each((i, el) => {
            const sec = el.getAttribute('data-usd-sec');
            el.hidden = this.sections.indexOf(sec) === -1 || (sec === 'wifi' && !this.unifiOk);
        });
        if (this.graph && typeof this.graph.setStyle === 'function') {
            this.graph.setStyle(this.style);
        }
        if (this.sections.indexOf('system') !== -1) {
            this.startCpu();
        } else {
            this.closeEventSource();
        }
        this.startIfRates();
        this.extrasTick();
    }

    /* the sections to show; a card saved by 1.18 keeps what it hid, and shows what is new */
    static pick(cfg, saved) {
        const all = UnisenseInternet.ALL;
        if (!(Array.isArray(saved.parts) && saved.parts.length) && Array.isArray(saved.sections) && saved.sections.length) {
            const hidden = ['internet', 'system', 'firewall'].filter((x) => saved.sections.indexOf(x) === -1);
            return all.filter((x) => hidden.indexOf(x) === -1);
        }
        return Array.isArray(cfg.parts) && cfg.parts.length ? cfg.parts : all.slice();
    }

    getGridOptions() {
        return { minW: 2, sizeToContent: 2400 };
    }

    t(key, fallback) {
        return (this.translations && this.translations[key]) || fallback;
    }

    getMarkup() {
        const T = (k, f) => this.t(k, f);
        return $(`
        <div class="widget-content usi" id="usi-${this.id}">
          <section class="usd-sec" data-usd-sec="internet">
            <a class="usi-hero" href="/ui/routing/configuration" data-usi="hero">
                <span class="usi-orb"><i class="fa fa-globe" aria-hidden="true"></i></span>
                <span class="usi-hero-main"><b class="usi-grade">…</b><small class="usi-hero-sub"></small></span>
                <span class="usi-hero-since"></span>
            </a>
            <div class="usi-live">
                <div class="usi-rate is-dl"><small><i class="fa fa-arrow-down" aria-hidden="true"></i> ${T('down', 'Download')}</small><b data-usi="rx">–</b></div>
                <div class="usi-rate is-ul"><small><i class="fa fa-arrow-up" aria-hidden="true"></i> ${T('up', 'Upload')}</small><b data-usi="tx">–</b></div>
            </div>
            <div class="usi-graph"><canvas aria-label="${T('graph', 'Live Internet speed, the last 90 seconds')}" role="img"></canvas><span class="usi-tip" hidden></span></div>
            <div class="usi-tiles">
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="data"><small>${T('data', 'Data, 24 h')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="alltime"><small>${T('allTime', 'All time')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="peak"><small>${T('peak', 'Peak')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/routing/configuration" data-usi="latency"><small>${T('latency', 'Latency')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/routing/configuration" data-usi="loss"><small>${T('loss', 'Packet loss')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="outages"><small>${T('outages', 'Outages, 24 h')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/core/dashboard" data-usi="uptime"><small>${T('uptime', 'Uptime')}</small><b>–</b><span></span></a>
            </div>
            <div class="usi-day">
                <div class="usi-day-head"><small>${T('day', 'Last 24 hours')}</small><span class="usi-day-key"><i class="is-ok"></i>${T('ok', 'OK')}<i class="is-warn"></i>${T('unstable', 'Unstable')}<i class="is-down"></i>${T('downKey', 'Down')}</span></div>
                <div class="usi-hours" role="list"></div>
            </div>
          </section>
          <section class="usd-sec usd-system" data-usd-sec="system">
            <div class="usd-head"><span><i class="fa fa-microchip" aria-hidden="true"></i>${T('system', 'System')}</span>
                <a href="/ui/core/dashboard" class="usd-chip" data-usd="uptime" hidden></a><span class="usd-chip" data-usd="load" hidden></span></div>
            <div class="usd-grid">
                <a class="usd-tile usd-cpu" href="/ui/diagnostics/activity">
                    <div class="usd-top"><small>${T('cpu', 'CPU')}</small><span class="usd-temp" data-usd="temp" hidden></span></div>
                    <b data-usd="cpu">–</b>
                    <canvas class="usd-spark" aria-hidden="true"></canvas>
                    <span data-usd="cpu-sub"></span>
                </a>
                <a class="usd-tile" href="/ui/diagnostics/activity">
                    <div class="usd-top"><small>${T('memory', 'Memory')}</small></div>
                    <b data-usd="mem">–</b>
                    <i class="usd-bar"><i data-usd="mem-used"></i><i data-usd="mem-arc" class="is-arc"></i></i>
                    <span data-usd="mem-sub"></span>
                </a>
                <a class="usd-tile" href="/ui/diagnostics/systemhealth">
                    <div class="usd-top"><small>${T('disk', 'Disk')}</small></div>
                    <b data-usd="disk">–</b>
                    <i class="usd-bar"><i data-usd="disk-used"></i></i>
                    <span data-usd="disk-sub"></span>
                </a>
                <a class="usd-tile" href="/ui/diagnostics/systemhealth" data-usd="sensors-tile">
                    <div class="usd-top"><small>${T('temps', 'Temperatures')}</small></div>
                    <div class="usd-sensors" data-usd="sensors"></div>
                    <span data-usd="swap-sub"></span>
                </a>
            </div>
          </section>
          <section class="usd-sec" data-usd-sec="info">
            <div class="usd-head"><span><i class="fa fa-circle-info" aria-hidden="true"></i>${T('about', 'About this firewall')}</span></div>
            <div class="usd-info">
                <div class="usd-kv"><small>${T('hostName', 'Name')}</small><b data-usd="host">–</b></div>
                <a class="usd-kv" href="/ui/core/firmware"><small>OPNsense</small><b data-usd="os">–</b><span data-usd="base"></span></a>
                <a class="usd-kv" href="/ui/core/firmware#checkupdate"><small>${T('updates', 'Updates')}</small><b data-usd="updates">–</b></a>
                <a class="usd-kv" href="/ui/core/backup/history/this"><small>${T('configChanged', 'Last configuration change')}</small><b data-usd="config">–</b></a>
                <div class="usd-kv"><small>${T('clock', 'Date and time')}</small><b data-usd="clock">–</b></div>
                <div class="usd-kv usd-uni" data-usd="uni"><small>UniSense</small><b data-usd="uni-ver">–</b><span data-usd="uni-sub"></span>
                    <button type="button" class="usd-uni-btn" data-usd="uni-go" hidden></button></div>
            </div>
          </section>
          <section class="usd-sec" data-usd-sec="interfaces">
            <div class="usd-head"><span><i class="fa fa-ethernet" aria-hidden="true"></i>${T('interfaces', 'Interfaces')}</span><span class="usd-chip" data-usd="if-count" hidden></span></div>
            <div class="usd-port-bar" data-usd="ports" hidden></div>
            <div class="usd-list usd-ifs" data-usd="ifs" role="list"></div>
          </section>
          <section class="usd-sec" data-usd-sec="gateways">
            <div class="usd-head"><span><i class="fa fa-route" aria-hidden="true"></i>${T('gateways', 'Gateways')}</span></div>
            <div class="usd-list usd-gws" data-usd="gws" role="list"></div>
          </section>
          <section class="usd-sec" data-usd-sec="services">
            <div class="usd-head"><span><i class="fa fa-gears" aria-hidden="true"></i>${T('services', 'Services')}</span>
                <a class="usd-chip" href="/ui/core/service" data-usd="svc-count" hidden></a></div>
            <div class="usd-svcs" data-usd="svcs"></div>
          </section>
          <section class="usd-sec" data-usd-sec="wifi" hidden>
            <div class="usd-head"><span><i class="fa fa-wifi" aria-hidden="true"></i>${T('wifi', 'Wi-Fi & Access Points')}</span>
                <span class="usd-wifi-head-right"><a class="usd-chip" href="/ui/unisense/networkmap#umanage" title="Manage SSIDs &amp; APs">Manage</a>
                <a class="usd-chip" href="/ui/unisense/networkmap" data-usd="wifi-count" hidden></a></span></div>
            <div class="usd-wifi-bands" data-usd="wifi-bands" hidden></div>
            <div class="usd-list usd-gws" data-usd="wifi" role="list"></div>
          </section>
          <section class="usd-sec" data-usd-sec="firewall">
            <div class="usi-fw">
                <span class="usi-fw-title"><i class="fa fa-fire-flame-curved" aria-hidden="true"></i>${T('firewall', 'Firewall')}</span>
                <div class="usi-fw-row">
                    <a href="/ui/diagnostics/firewall/states" data-usi="states"><b>–</b><small>${T('states', 'connections')}</small><i class="usi-meter"><i></i></i></a>
                    <a href="/ui/diagnostics/firewall/pf_top" data-usi="newps"><b>–</b><small>${T('newps', 'new / s')}</small></a>
                    <a href="/ui/diagnostics/firewall/log" data-usi="blocked"><b>–</b><small>${T('blocked24', 'blocked, 24 h')}</small></a>
                    <a href="/ui/diagnostics/systemhealth" data-usi="mbuf"><b>–</b><small>${T('mbufs', 'mbufs used')}</small><i class="usi-meter"><i></i></i></a>
                </div>
            </div>
          </section>
            <div class="usi-note" hidden></div>
        </div>`);
    }

    /* the shared graph code; never a copy the browser kept from an older UniSense
       (1.18.0 failed to load where 1.17's speedgraph.js was still cached) */
    loadLib() {
        if (window.UniSenseSpeed && window.UniSenseSpeed.v >= LIB) {
            return Promise.resolve(window.UniSenseSpeed);
        }
        if (!UnisenseInternet.lib) {
            UnisenseInternet.lib = new Promise((resolve, reject) => {
                const s = document.createElement('script');
                s.src = '/ui/js/unisense/speedgraph.js?v=' + LIB + '.' + Date.now();
                s.onload = () => (window.UniSenseSpeed && window.UniSenseSpeed.v >= LIB ?
                    resolve(window.UniSenseSpeed) : reject(new Error('speedgraph.js is out of date')));
                s.onerror = reject;
                document.head.appendChild(s);
            });
        }
        return UnisenseInternet.lib;
    }

    async onMarkupRendered() {
        let S;
        try {
            S = await this.loadLib();
        } catch (e) {
            S = null;
        }
        if (!S) {
            this.applyConfig(await this.getWidgetConfig());
            this.systemTick();
            return;
        }
        const root = $(`#usi-${this.id}`);
        const canvas = root.find('canvas')[0];
        const tip = root.find('.usi-tip');
        if (!canvas) {
            return;
        }
        const cfg = await this.getWidgetConfig();
        this.graph = new S.Graph(canvas, {
            style: cfg.graph || 'spikes',
            onHover: (p, x) => {
                if (!p) {
                    tip.prop('hidden', true);
                    return;
                }
                const ago = Math.max(0, Math.round((Date.now() - p.t) / 1000));
                tip.html(`<span class="is-dl">↓ ${S.fmtBits(p.rx)}</span><span class="is-ul">↑ ${S.fmtBits(p.tx)}</span><small>${ago ? ago + ' s ' + this.t('ago', 'ago') : this.t('now', 'now')}</small>`)
                    .prop('hidden', false);
                const tw = tip.outerWidth() || 160;
                tip.css('left', Math.max(0, Math.min(x - tw / 2, canvas.clientWidth - tw)) + 'px');
            }
        });
        this.stopPoll = S.poll(() => this.wanKey, (t, rx, tx) => {
            this.graph.push(t, rx, tx);
            this.tween('rx', rx);
            this.tween('tx', tx);
            root.find('.usi-live').addClass('is-on');
        });
        const spark = root.find('.usd-spark')[0];
        if (spark) {
            this.cpuGraph = new S.Graph(spark, { labels: false, window: 60000, lag: 1200, series: ['rx'], max: 100, style: 'spikes' });
        }
        this.applyConfig(cfg);
        this.systemTick();
    }

    /* CPU: the core's own stream, once a second: total, user, system, interrupt */
    startCpu() {
        if (this.eventSource || !this.cpuGraph) {
            return;
        }
        const root = $(`#usi-${this.id}`);
        if (!this.cpuType) {
            this.ajaxCall('/api/diagnostics/cpu_usage/getcputype').then((d) => {
                this.cpuType = String(d || '');
            }).catch(() => null);
        }
        this.openEventSource('/api/diagnostics/cpu_usage/stream', (event) => {
            if (!event) {
                this.closeEventSource();
                return;
            }
            let d;
            try {
                d = JSON.parse(event.data);
            } catch (e) {
                return;
            }
            const total = Math.max(0, Math.min(100, +d.total || 0));
            this.cpuGraph.push(Date.now(), total, 0);
            root.find('[data-usd="cpu"]').html(`${Math.round(total)}<small>%</small>`);
            root.find('[data-usd="cpu-sub"]').text(`${this.t('user', 'user')} ${d.user}% · ${this.t('sys', 'system')} ${d.sys}% · ${this.t('intr', 'interrupt')} ${d.intr}%`)
                .attr('title', this.cpuType);
            root.find('.usd-cpu').toggleClass('is-hot', total >= 85);
        });
    }

    /* memory, disk, swap, temperatures, uptime and load: the core's endpoints */
    async systemTick() {
        if (this.sections.indexOf('system') === -1) {
            return;
        }
        const root = $(`#usi-${this.id}`);
        const get = async (u) => {
            try {
                return await this.ajaxCall(u);
            } catch (e) {
                return null;
            }
        };
        const [res, disk, swap, temp, time] = await Promise.all([
            get('/api/diagnostics/system/system_resources'), get('/api/diagnostics/system/system_disk'),
            get('/api/diagnostics/system/system_swap'), get('/api/diagnostics/system/system_temperature'),
            get('/api/diagnostics/system/system_time')
        ]);
        const pct = (a, b) => b ? Math.round(a / b * 1000) / 10 : 0;
        const gb = (mb) => mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : Math.round(mb) + ' MB';
        const mem = res && res.memory;
        if (mem && mem.total_frmt) {
            const total = +mem.total_frmt, used = +mem.used_frmt, arc = +(mem.arc_frmt || 0);
            const usedOnly = Math.max(0, used - arc);
            root.find('[data-usd="mem"]').html(`${pct(used, total)}<small>%</small>`);
            root.find('[data-usd="mem-used"]').css('width', pct(usedOnly, total) + '%');
            root.find('[data-usd="mem-arc"]').css('width', pct(arc, total) + '%');
            root.find('[data-usd="mem-sub"]').text(`${gb(used)} / ${gb(total)}${arc ? ` · ARC ${gb(arc)}` : ''}`);
        }
        const devs = (disk && Array.isArray(disk.devices)) ? disk.devices : [];
        const rootfs = devs.filter((x) => x.mountpoint === '/')[0] || devs[0];
        if (rootfs) {
            root.find('[data-usd="disk"]').html(`${rootfs.used_pct}<small>%</small>`);
            root.find('[data-usd="disk-used"]').css('width', Math.max(1, +rootfs.used_pct) + '%').toggleClass('is-hot', +rootfs.used_pct >= 85);
            root.find('[data-usd="disk-sub"]').text(`${rootfs.used} / ${rootfs.blocks}`).attr('title', devs.map((x) => `${x.mountpoint}: ${x.used_pct}%`).join('\n'));
        }
        const sens = Array.isArray(temp) ? temp.filter((x) => x && x.temperature !== undefined) : [];
        const cpuT = sens.filter((x) => x.type === 'cpu').map((x) => +x.temperature);
        const hot = cpuT.length ? Math.max(...cpuT) : (sens.length ? Math.max(...sens.map((x) => +x.temperature)) : null);
        const tchip = root.find('[data-usd="temp"]');
        if (hot !== null) {
            tchip.prop('hidden', false).text(`${Math.round(hot)}°C`).toggleClass('is-hot', hot >= 80).toggleClass('is-warm', hot >= 65 && hot < 80);
        }
        const shown = sens.slice(0, 6);
        root.find('[data-usd="sensors"]').html(shown.length ? shown.map((x) => {
            const v = +x.temperature;
            const cls = v >= 80 ? 'is-hot' : v >= 65 ? 'is-warm' : '';
            const name = `${x.type_translated || x.type || ''} ${x.device_seq !== undefined ? x.device_seq : ''}`.trim();
            return `<span class="usd-sensor ${cls}" title="${$('<i>').text(x.device || name).html()}"><em>${$('<i>').text(name).html()}</em>` +
                `<i class="usd-tbar"><i style="width:${Math.max(4, Math.min(100, v))}%"></i></i><b>${Math.round(v)}°</b></span>`;
        }).join('') : `<span class="usd-none">${this.t('noSensors', 'No sensors')}</span>`);
        let st = 0, su = 0;
        ((swap && swap.swap) || []).forEach((x) => {
            st += parseInt(x.total, 10) || 0;
            su += parseInt(x.used, 10) || 0;
        });
        root.find('[data-usd="swap-sub"]').text(st ? `${this.t('swap', 'Swap')} ${pct(su, st)}% · ${gb(su / 1024)} / ${gb(st / 1024)}` : '');
        if (time && time.uptime) {
            root.find('[data-usd="uptime"]').prop('hidden', false).text(`${this.t('upFor', 'up')} ${time.uptime.replace(/ \d\d:\d\d:\d\d$/, '')}`)
                .attr('title', time.datetime || '');
        }
        if (time && time.loadavg) {
            root.find('[data-usd="load"]').prop('hidden', false).text(`${this.t('loadAvg', 'load')} ${time.loadavg}`);
        }
    }

    /* ---------------------------------------------------------------- extras
     * About this firewall, interfaces, gateways, services, mbufs: the core's own
     * endpoints (the ones its System Information, Interfaces, Gateways, Services
     * and Mbuf widgets use). A section whose endpoint is refused stays empty and
     * says so; the rest of the card carries on. */
    has(sec) {
        return this.sections.indexOf(sec) !== -1;
    }

    async get(u) {
        try {
            return await this.ajaxCall(u);
        } catch (e) {
            return null;
        }
    }

    esc(v) {
        return $('<i>').text(v === undefined || v === null ? '' : String(v)).html();
    }

    async extrasTick() {
        const root = $(`#usi-${this.id}`);
        if (!root.length) {
            return;
        }
        const jobs = [];
        if (this.has('info')) {
            jobs.push(this.infoTick(root));
        }
        if (this.has('interfaces')) {
            jobs.push(this.ifTick(root));
        }
        if (this.has('gateways')) {
            jobs.push(this.gwTick(root));
        }
        if (this.has('services')) {
            jobs.push(this.svcTick(root));
        }
        if (this.has('wifi')) {
            jobs.push(this.wifiTick(root));
        }
        if (this.has('firewall')) {
            jobs.push(this.mbufTick(root));
        }
        await Promise.all(jobs);
    }

    async infoTick(root) {
        const T = (k, f) => this.t(k, f);
        const now = Date.now();
        const [info, time] = await Promise.all([
            now - this.infoAt > 600000 ? this.get('/api/diagnostics/system/system_information') : null,
            this.get('/api/diagnostics/system/system_time')
        ]);
        if (info) {
            this.infoAt = now;
            const vers = Array.isArray(info.versions) ? info.versions : [];
            const os = vers.filter((x) => /^OPNsense/i.test(x))[0] || vers[0] || '';
            root.find('[data-usd="host"]').text(info.name || '–').attr('title', info.name || '');
            root.find('[data-usd="os"]').text(os.replace(/^OPNsense\s*/i, '') || '–');
            root.find('[data-usd="base"]').text(vers.filter((x) => x !== os).join(' · ')).attr('title', vers.join('\n'));
            const upd = String(info.updates || '');
            root.find('[data-usd="updates"]').text(upd || '–').attr('title', upd)
                .toggleClass('is-warn', /available|update[s]? to|reboot/i.test(upd) && !/check for updates/i.test(upd));
        }
        if (time) {
            root.find('[data-usd="config"]').text(time.config || '–').attr('title', time.config || '');
            root.find('[data-usd="clock"]').text(time.datetime || '–').attr('title', time.datetime || '');
        }
        this.paintUpdate(root);
        if (!info && !time && !this.infoAt) {
            root.find('[data-usd="host"]').text(T('noAccess', 'not available'));
        }
    }

    /* UniSense's own version and the one-click update (shared with the top bar) */
    paintUpdate(root) {
        const T = (k, f) => this.t(k, f);
        const U = window.UniSense && window.UniSense.update;
        const ver = root.find('[data-usd="uni-ver"]');
        const sub = root.find('[data-usd="uni-sub"]');
        const btn = root.find('[data-usd="uni-go"]');
        const box = root.find('[data-usd="uni"]');
        if (!U) {
            ver.text('–');
            return;
        }
        if (!this.updSub) {
            this.updSub = true;
            U.on(() => this.paintUpdate(root));
            btn.on('click', (e) => {
                e.preventDefault();
                if (U.view().mode === 'idle' && U.check) {
                    U.check();             // up to date or never checked: ask GitHub now
                } else {
                    U.press(e.currentTarget);
                }
            });
        }
        const st = U.state() || {};
        const v = U.view();
        ver.text((window.UniSense && window.UniSense.version) || st.current || '–');
        box.removeClass('is-new is-busy is-ok is-bad');
        btn.prop('hidden', true).prop('disabled', false).removeClass('is-confirm is-check');
        if (v.mode === 'available' || v.mode === 'confirm') {
            box.addClass('is-new');
            sub.text(`${v.version} ${T('available', 'available')}`);
            btn.prop('hidden', false).toggleClass('is-confirm', v.mode === 'confirm')
                .text(v.mode === 'confirm' ? T('confirmUpdate', 'Click again to update') : `${T('updateTo', 'Update to')} ${v.version}`);
        } else if (v.mode === 'running') {
            box.addClass('is-busy');
            sub.text(v.text || T('updating', 'Updating…'));
        } else if (v.mode === 'done') {
            box.addClass('is-ok');
            sub.text(`${T('updatedTo', 'Updated to')} ${v.version}`);
            btn.prop('hidden', false).text(T('reload', 'Reload the page')).off('click.reload').one('click.reload', () => window.location.reload());
        } else if (v.mode === 'failed') {
            box.addClass('is-bad');
            sub.text(v.text || T('updateFailed', 'Update failed'));
        } else {
            const checking = U.checking && U.checking();
            const when = U.checkedAgo ? U.checkedAgo() : '';
            sub.text(checking ? T('updChecking', 'checking…') :
                (st.error ? T('cantCheck', 'could not check for updates') : (st.current ? T('upToDate', 'up to date') : '')) +
                (when ? ' · ' + when : ''));
            sub.attr('title', st.error || '');
            if (st.current && U.check) {
                btn.prop('hidden', false).prop('disabled', !!checking).addClass('is-check').text(T('checkNow', 'Check now'));
            }
        }
    }

    static speed(media) {
        const m = String(media || '');
        if (/no carrier/i.test(m)) {
            return { text: 'no cable', down: true };
        }
        const g = m.match(/(\d+(?:\.\d+)?)\s*G(?:base|bE)/i);
        if (g) {
            return { text: `${+g[1]} Gbps` };
        }
        const b = m.match(/(\d+)base/i);
        if (b) {
            const n = +b[1];
            return { text: n >= 1000 ? `${n / 1000} Gbps` : `${n} Mbps` };
        }
        return { text: m.replace(/\s*<.*$/, '').replace(/^Ethernet\s+/i, '').trim() };
    }

    async ifTick(root) {
        const T = (k, f) => this.t(k, f);
        const d = await this.get('/api/interfaces/overview/interfaces_info');
        const rows = d && Array.isArray(d.rows) ? d.rows : null;
        const list = root.find('[data-usd="ifs"]');
        if (!rows) {
            list.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const shown = rows.filter((x) => x && x.config && x.enabled !== false && !(x.config.virtual === '1') &&
            x.identifier !== 'lo0' && !/^lo\d/.test(x.device || ''));
        const up = shown.filter((x) => x.status === 'up').length;
        root.find('[data-usd="if-count"]').prop('hidden', !shown.length).text(`${up} / ${shown.length} ${T('up_', 'up')}`);
        const keep = {};
        list.children('[data-if]').each((i, el) => {
            keep[el.getAttribute('data-if')] = el;
        });
        const frag = shown.map((x) => {
            const sp = UnisenseInternet.speed(x.media || x.cell_mode);
            const isUp = x.status === 'up' && !sp.down;
            const addr = [x.addr4, x.addr6].filter(Boolean);
            const html = `<a class="usd-row usd-if ${isUp ? 'is-up' : 'is-down'}" role="listitem" data-if="${this.esc(x.identifier)}" href="/interfaces.php?if=${encodeURIComponent(x.identifier)}">` +
                `<i class="usd-dot" title="${this.esc(x.status)}"></i>` +
                `<span class="usd-name"><b>${this.esc(x.description || x.identifier)}</b><small>${this.esc(x.device || '')}${x.vlan_tag ? ' · VLAN ' + this.esc(x.vlan_tag) : ''}</small></span>` +
                `<span class="usd-addr" title="${this.esc(addr.join('\n'))}">${this.esc(addr[0] || '–')}${addr.length > 1 ? '<small>' + this.esc(addr[1]) + '</small>' : ''}</span>` +
                `<span class="usd-speed">${this.esc(sp.text || '–')}</span>` +
                `<span class="usd-rates" data-ifr="${this.esc(x.identifier)}"><em class="is-dl">↓ –</em><em class="is-ul">↑ –</em></span>` +
                `<span class="usd-err" data-ife="${this.esc(x.identifier)}" hidden></span></a>`;
            return html;
        });
        const prevRates = {};
        list.find('[data-ifr]').each((i, el) => {
            prevRates[el.getAttribute('data-ifr')] = el.innerHTML;
        });
        list.html(frag.join('') || `<span class="usd-none">${T('noIfs', 'No interfaces')}</span>`);
        Object.keys(prevRates).forEach((k) => list.find(`[data-ifr="${k}"]`).html(prevRates[k]));
        this.portsTick(root);
        this.ifRates();
    }

    async portsTick(root) {
        const bar = root.find('[data-usd="ports"]');
        if (!bar.length) {
            return;
        }
        const pd = await this.get('/api/unisense/networkmap/ports');
        const plist = pd && pd.ok && Array.isArray(pd.ports) ? pd.ports : [];
        if (!plist.length) {
            bar.prop('hidden', true).empty();
            return;
        }
        bar.prop('hidden', false).html(plist.map((p) => {
            const media = String(p.speed || p.media || '').toLowerCase();
            const isUp = p.status === 'active' || p.status === 'up' || p.up === true;
            const fast = /2500|5000|10g|25g|40g|100g/.test(media);
            const gbe = /1000/.test(media);
            const cls = !isUp ? '' : fast ? 'is-fast' : gbe ? 'is-gbe' : 'is-amber';
            const title = `${p.name || ''} (${p.device || ''}) · ${isUp ? (p.speed || p.media || 'up') : 'down'}`;
            return `<span class="usd-port-slot ${cls}" title="${this.esc(title)}"><i class="usd-port-led" aria-hidden="true"></i>${this.esc(p.name || p.device || '')}</span>`;
        }).join(''));
    }

    startIfRates() {
        const want = this.has('interfaces') && this.visible !== false;
        if (want && !this.ifTimer) {
            this.ifTimer = setInterval(() => this.ifRates(), 3000);
        } else if (!want && this.ifTimer) {
            clearInterval(this.ifTimer);
            this.ifTimer = null;
            this.ifPrev = null;
        }
    }

    /* live in and out per interface, from the core's interface counters */
    async ifRates() {
        const root = $(`#usi-${this.id}`);
        const d = await this.get('/api/diagnostics/traffic/interface');
        if (!d || !d.interfaces) {
            return;
        }
        const S = window.UniSenseSpeed;
        const fmt = (b) => (S ? S.fmtBits(b) : Math.round(b) + ' b/s');
        const now = Date.now();
        const prev = this.ifPrev;
        this.ifPrev = { t: now, v: d.interfaces };
        Object.keys(d.interfaces).forEach((k) => {
            const c = d.interfaces[k] || {};
            const errs = (parseInt(c['input errors'], 10) || 0) + (parseInt(c['output errors'], 10) || 0);
            root.find(`[data-ife="${k}"]`).prop('hidden', !errs).text(errs ? `${errs.toLocaleString()} ${this.t('errors', 'errors')}` : '')
                .attr('title', errs ? `${this.t('inErr', 'in')} ${c['input errors']} · ${this.t('outErr', 'out')} ${c['output errors']}` : '');
            if (!prev || !prev.v[k]) {
                return;
            }
            const dt = Math.max(0.5, (now - prev.t) / 1000);
            const p = prev.v[k];
            const rate = (a, b) => {
                const x = (+a || 0) - (+b || 0);
                return x >= 0 ? x * 8 / dt : 0;
            };
            const rx = rate(c['bytes received'], p['bytes received']);
            const tx = rate(c['bytes transmitted'], p['bytes transmitted']);
            root.find(`[data-ifr="${k}"]`).html(`<em class="is-dl">↓ ${fmt(rx)}</em><em class="is-ul">↑ ${fmt(tx)}</em>`);
        });
    }

    async gwTick(root) {
        const T = (k, f) => this.t(k, f);
        const d = await this.get('/api/routing/settings/search_gateway');
        const list = root.find('[data-usd="gws"]');
        const rows = d && Array.isArray(d.rows) ? d.rows : null;
        if (!rows) {
            list.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        if (!rows.length) {
            list.html(`<a class="usd-none" href="/ui/routing/configuration">${T('noGws', 'No gateways set up')}</a>`);
            return;
        }
        list.html(rows.map((g) => {
            const st = String(g.status || '').toLowerCase();
            const cls = st.includes('offline') || st === 'down' ? 'is-down' : (st.startsWith('online') || st === 'none' ? 'is-up' : 'is-warn');
            const delay = g.delay && g.delay !== '~' ? g.delay : '–';
            const loss = g.loss && g.loss !== '~' ? g.loss : '–';
            return `<a class="usd-row usd-gw ${cls}" role="listitem" href="/ui/routing/configuration" title="${this.esc(g.status)}">` +
                `<i class="usd-dot"></i><span class="usd-name"><b>${this.esc(g.name)}${g.defaultgw ? ` <em class="usd-tag">${T('default', 'default')}</em>` : ''}</b>` +
                `<small>${this.esc(g.gateway || g.address || '')}</small></span>` +
                `<span class="usd-num"><b>${this.esc(delay)}</b><small>${T('latencyShort', 'latency')}</small></span>` +
                `<span class="usd-num"><b>${this.esc(loss)}</b><small>${T('lossShort', 'loss')}</small></span>` +
                `<span class="usd-state">${this.esc(g.status || '')}</span></a>`;
        }).join(''));
    }

    async svcTick(root) {
        const T = (k, f) => this.t(k, f);
        const d = await this.get('/api/core/service/search');
        const box = root.find('[data-usd="svcs"]');
        const rows = d && Array.isArray(d.rows) ? d.rows.slice() : null;
        if (!rows) {
            box.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const stopped = rows.filter((x) => !x.running);
        rows.sort((a, b) => (a.running ? 1 : 0) - (b.running ? 1 : 0) || String(a.description).localeCompare(String(b.description)));
        root.find('[data-usd="svc-count"]').prop('hidden', !rows.length).toggleClass('is-bad', stopped.length > 0)
            .text(stopped.length ? `${stopped.length} ${T('stopped', 'stopped')}` : `${rows.length} ${T('running', 'running')}`);
        box.html(rows.map((x) => `<a class="usd-svc ${x.running ? 'is-up' : 'is-down'}" href="/ui/core/service" title="${this.esc(x.description)} (${x.running ? T('running', 'running') : T('stopped', 'stopped')})">` +
            `<i class="usd-dot"></i>${this.esc(x.description || x.name)}</a>`).join('') || `<span class="usd-none">${T('noSvcs', 'No services')}</span>`);
    }

    async wifiTick(root) {
        const T = (k, f) => this.t(k, f);
        const sec = root.find('[data-usd-sec="wifi"]');
        const d = await this.get('/api/unisense/networkmap/unifi');
        if (!d || !d.enabled || !d.ok || !d.devices) {
            this.unifiOk = false;
            sec.prop('hidden', true);
            return;
        }
        const devs = Object.values(d.devices);
        const aps = devs.filter((x) => x && (x.kind === 'ap' || x.kind === 'switch'));
        const wifiClients = devs.filter((x) => x && x.kind === 'client' && !x.known_only && x.link === 'wifi' && x.online);
        const weakClients = wifiClients.filter((x) => x.signal && +x.signal < -75).length;
        this.unifiOk = true;
        sec.prop('hidden', !this.has('wifi'));
        const upAps = aps.filter((x) => x.online).length;
        root.find('[data-usd="wifi-count"]').prop('hidden', !aps.length && !wifiClients.length)
            .text(`${upAps} / ${aps.length} ${T('up_', 'up')} · ${wifiClients.length} ${T('clientsShort', 'clients')}${weakClients ? ` · ${weakClients} weak` : ''}`);
        const bCounts = { '5G': 0, '2.4G': 0, '6G': 0 };
        wifiClients.forEach((wc) => {
            if (wc.band === '6G') { bCounts['6G']++; }
            else if (wc.band === '5G') { bCounts['5G']++; }
            else { bCounts['2.4G']++; }
        });
        const bandBar = root.find('[data-usd="wifi-bands"]');
        if (wifiClients.length) {
            bandBar.prop('hidden', false).html(
                `<span class="usd-band-tag is-5g">5 GHz: <b>${bCounts['5G']}</b></span>` +
                `<span class="usd-band-tag is-2g">2.4 GHz: <b>${bCounts['2.4G']}</b></span>` +
                (bCounts['6G'] ? `<span class="usd-band-tag is-6g">6 GHz: <b>${bCounts['6G']}</b></span>` : '') +
                (weakClients ? `<span class="usd-band-tag is-weak">Weak (&lt;-75 dBm): <b>${weakClients}</b></span>` : '')
            );
        } else {
            bandBar.prop('hidden', true).empty();
        }
        const list = root.find('[data-usd="wifi"]');
        aps.sort((a, b) => (b.online ? 1 : 0) - (a.online ? 1 : 0) || String(a.name || '').localeCompare(String(b.name || '')));
        list.html(aps.map((ap) => {
            const radios = Array.isArray(ap.radios) ? ap.radios.map((r) => [r.band, r.channel ? `ch ${r.channel}` : ''].filter(Boolean).join(' ')).join(' · ') : '';
            const ssids = Array.isArray(ap.ssids) && ap.ssids.length ? ap.ssids.join(', ') : (ap.model || '');
            return `<a class="usd-row usd-gw ${ap.online ? 'is-up' : 'is-down'}" role="listitem" href="/ui/unisense/networkmap">` +
                `<i class="usd-dot"></i><span class="usd-name"><b>${this.esc(ap.name || ap.mac)}</b><small>${this.esc(ssids)}</small></span>` +
                `<span class="usd-num"><b>${this.esc(ap.clients || 0)}</b><small>${T('clientsShort', 'clients')}</small></span>` +
                `<span class="usd-num"><b>${this.esc(ap.ip || '–')}</b><small>${this.esc(radios || ap.model || '')}</small></span>` +
                `<span class="usd-state">${this.esc(ap.online ? T('up_', 'up') : 'offline')}</span></a>`;
        }).join('') || `<span class="usd-none">${T('noDevices', 'No access points')}</span>`);
    }

    async mbufTick(root) {
        const d = await this.get('/api/diagnostics/system/system_mbuf');
        const m = d && d['mbuf-statistics'];
        const el = root.find('[data-usi="mbuf"]');
        if (!m) {
            el.prop('hidden', true);
            return;
        }
        const cur = parseInt(m['cluster-total'], 10) || 0;
        const max = parseInt(m['cluster-max'], 10) || 0;
        const pct = max ? cur / max * 100 : 0;
        el.prop('hidden', false).attr('title', `${cur.toLocaleString()} / ${max.toLocaleString()} ${this.t('clusters', 'clusters')}`);
        el.find('b').text(max ? `${pct < 1 ? pct.toFixed(1) : Math.round(pct)}%` : '–');
        el.find('.usi-meter > i').css('width', Math.min(100, Math.max(pct, 1.5)) + '%');
        el.toggleClass('is-hot', pct >= 80);
    }

    /* the big numbers glide to their new value */
    tween(key, to) {
        const S = window.UniSenseSpeed;
        const el = $(`#usi-${this.id} [data-usi="${key}"]`)[0];
        if (!el || !S) {
            return;
        }
        const from = this.shown[key] || 0;
        this.shown[key] = to;
        const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        if (reduce || document.hidden) {
            el.textContent = S.fmtBits(to);
            return;
        }
        const t0 = performance.now();
        const step = (now) => {
            const u = Math.min(1, (now - t0) / 700);
            const e = 1 - Math.pow(1 - u, 3);
            el.textContent = S.fmtBits(from + (to - from) * e);
            if (u < 1 && this.shown[key] === to) {
                requestAnimationFrame(step);
            }
        };
        requestAnimationFrame(step);
    }

    async onWidgetTick() {
        this.systemTick();
        this.extrasTick();
        if (this.sections.indexOf('internet') === -1 && this.sections.indexOf('firewall') === -1) {
            return;
        }
        let d = null;
        try {
            d = await this.ajaxCall('/api/unisense/internet/status');
        } catch (e) {
            d = null;
        }
        const root = $(`#usi-${this.id}`);
        const T = (k, f) => this.t(k, f);
        const S = window.UniSenseSpeed || { fmtBytes: (b) => b + ' B', fmtBits: (b) => b + ' b/s', fmtDur: (s) => s + ' s' };
        const esc = (s) => $('<i>').text(String(s)).html();
        const note = root.find('.usi-note');
        if (!d || !d.ok) {
            note.text(T('unavailable', 'Internet health is not available') + (d && d.error ? ': ' + d.error : '')).prop('hidden', false);
            root.find('.usi-grade').text('–');
            return;
        }
        note.prop('hidden', !(d.note || d.collecting)).text(d.note || T('collecting', 'Collecting: the 24-hour figures fill in over the next hours.'));
        const wan = d.wan || {};
        this.wanKey = wan.if || '';
        const h = d.health || {};
        const grade = h.grade || 'unknown';
        const hero = root.find('.usi-hero');
        hero.removeClass('is-excellent is-good is-online is-unstable is-down is-unknown').addClass('is-' + grade);
        root.find('.usi-grade').text(grade === 'unknown' ? T('checking', 'Checking…') : T('g_' + grade, (S.GRADES || {})[grade] || grade));
        const bits = [wan.name || wan.dev || ''];
        if (wan.gateway && wan.gateway !== wan.name) {
            bits.push(wan.gateway);
        }
        if (wan.monitored === false) {
            bits.push(T('notMonitored', 'gateway monitoring is off'));
        }
        if (h.delay !== null && h.delay !== undefined) {
            bits.push(`${h.delay} ms`);
        }
        if (h.jitter !== null && h.jitter !== undefined) {
            bits.push(`± ${h.jitter} ms`);
        }
        if (h.loss !== null && h.loss !== undefined) {
            bits.push(`${h.loss}% ${T('lossShort', 'loss')}`);
        }
        root.find('.usi-hero-sub').text(bits.filter(Boolean).join(' · '));
        root.find('.usi-hero-since').text(h.since ? `${T('for', 'for')} ${S.fmtDur(d.now - h.since)}` : '');

        const day = d.day || {};
        const set = (k, main, sub, cls) => {
            const el = root.find(`[data-usi="${k}"]`);
            el.find('b').text(main);
            el.find('span').text(sub || '');
            el.removeClass('is-warn is-crit is-good').addClass(cls || '');
        };
        const clock = (ts) => ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
        set('data', S.fmtBytes(day.rx), `↑ ${S.fmtBytes(day.tx)} ${T('upShort', 'up')}`);
        const tot = d.total;
        if (tot) {
            const day0 = tot.since ? new Date(tot.since * 1000).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : '';
            set('alltime', S.fmtBytes(tot.rx), `↑ ${S.fmtBytes(tot.tx)} ${T('upShort', 'up')} · ${T('since', 'since')} ${day0}`);
            root.find('[data-usi="alltime"]').attr('title', (tot.source === 'history' ?
                T('allTimeHistory', 'Since %s, from Reporting › Health history') : T('allTimeOwn', 'Since %s, counted by UniSense')).replace('%s', day0));
        } else {
            set('alltime', '–', T('allTimeSoon', 'starts with the next sample'));
        }
        set('peak', S.fmtBits((day.peak_rx || {}).bps), (day.peak_rx || {}).t ? `${T('at', 'at')} ${clock(day.peak_rx.t)} · ${T('minuteAvg', '1-min avg')}` : '');
        if (day.delay_avg !== null && day.delay_avg !== undefined) {
            set('latency', `${day.delay_avg} ms`, h.delay !== null && h.delay !== undefined ? `${T('now', 'now')} ${h.delay} ms · ${T('avg24', 'average, 24 h')}` : T('avg24', 'average, 24 h'));
        } else {
            set('latency', '–', wan.monitored === false ? T('turnOnMonitor', 'turn on gateway monitoring') : T('avg24', 'average, 24 h'));
        }
        const lossMin = day.loss_minutes || 0;
        set('loss', lossMin ? `${day.loss_avg}%` : T('clean', 'None'), lossMin ? `${lossMin} ${T('minWithLoss', 'min with loss')} · ${T('max', 'max')} ${day.loss_max}%` : T('noLoss', 'no packets lost'),
            lossMin ? 'is-warn' : 'is-good');
        const outs = Array.isArray(day.outages) ? day.outages : [];
        set('outages', String(outs.length), outs.length ? `${S.fmtDur(day.outage_secs)} ${T('total', 'in total')} · ${T('last', 'last')} ${clock(outs[outs.length - 1].from)}` : T('noOutage', 'always online'),
            outs.length ? 'is-crit' : 'is-good');
        const sys = d.system || {};
        set('uptime', sys.uptime ? S.fmtDur(sys.uptime) : '–', sys.boot ? `${T('since', 'since')} ${new Date(sys.boot * 1000).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}` : '');

        /* hour by hour: height = data, colour = the worst state in that hour */
        const hours = Array.isArray(day.hours) ? day.hours : [];
        const top = Math.max(1, ...hours.map((x) => x.rx + x.tx));
        root.find('.usi-hours').html(hours.map((x) => {
            const st = x.n ? (x.state === 2 ? 'down' : x.state === 1 || x.loss > 0 ? 'warn' : 'ok') : 'none';
            const pct = x.n ? Math.max(8, Math.round((x.rx + x.tx) / top * 100)) : 4;
            const when = new Date(x.t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            const title = x.n ? `${when}: ↓ ${S.fmtBytes(x.rx)} ↑ ${S.fmtBytes(x.tx)}${x.loss ? ` · ${T('max', 'max')} ${x.loss}% ${T('lossShort', 'loss')}` : ''}` : `${when}: ${T('noData', 'no data')}`;
            return `<span role="listitem" class="usi-hour is-${st}" title="${esc(title)}"><i style="height:${pct}%"></i></span>`;
        }).join(''));

        /* the firewall */
        const fw = d.firewall || {};
        const pct = fw.limit ? (fw.states / fw.limit * 100) : 0;
        root.find('[data-usi="states"] b').text(fw.states !== null && fw.states !== undefined ? Number(fw.states).toLocaleString() : '–')
            .attr('title', fw.limit ? `${pct < 0.1 ? '<0.1' : pct.toFixed(1)}% ${T('ofLimit', 'of the limit')} (${Number(fw.limit).toLocaleString()})` : '');
        root.find('[data-usi="states"] .usi-meter > i').css('width', Math.min(100, Math.max(pct, 1.5)) + '%');
        root.find('[data-usi="newps"] b').text(fw.new_per_s !== null && fw.new_per_s !== undefined ? Number(fw.new_per_s).toLocaleString(undefined, { maximumFractionDigits: 1 }) : '–');
        root.find('[data-usi="blocked"] b').text(Number(fw.blocked_24h || 0).toLocaleString());
    }

    onVisibilityChanged(visible) {
        [this.graph, this.cpuGraph].forEach((g) => {
            if (g) {
                g.visible = visible;
                g.loop();
            }
        });
        if (visible && this.sections.indexOf('system') !== -1) {
            this.startCpu();
        } else if (!visible) {
            this.closeEventSource();
        }
        this.visible = visible;
        this.startIfRates();
    }

    onWidgetClose() {
        if (this.stopPoll) {
            this.stopPoll();
        }
        [this.graph, this.cpuGraph].forEach((g) => {
            if (g) {
                g.destroy();
            }
        });
        clearInterval(this.ifTimer);
        this.ifTimer = null;
        super.onWidgetClose();
    }
}
