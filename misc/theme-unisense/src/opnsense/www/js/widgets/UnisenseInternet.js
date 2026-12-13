/*
 * UniSense for OPNsense: the UniSense Dashboard card (widget id: unisenseinternet)
 * (c) Ox1d3x3, BSD 2-Clause License
 *
 * How your Internet is doing now (a health grade from the gateway's latency,
 * jitter and loss), a live speed graph, the last 24 hours (data down and up,
 * the busiest minute, latency, loss, outages, an hour-by-hour strip), the
 * firewall (connections, new per second, blocked) and how long the box has
 * been up; and the system: CPU (live), memory, disk, swap, temperatures, load.
 * Sections are chosen with the card's gear (the dashboard's widget options), and
 * so is the graph's style (spikes, bars or smooth).
 * The live graph polls the core's interface counters every 2 s; the Internet
 * figures come from /api/unisense/internet/status, the system from the core's
 * own endpoints (the same ones its CPU, Memory, Disk and Thermal widgets use).
 */

const LIB = 2;              /* the speedgraph.js interface this card needs */

export default class UnisenseInternet extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 30;
        this.graph = null;
        this.stopPoll = null;
        this.wanKey = '';
        this.shown = { rx: 0, tx: 0 };
        this.configurable = true;
        this.sections = ['internet', 'system', 'firewall'];
        this.style = 'spikes';
        this.cpuGraph = null;
        this.cpuType = '';
    }

    async getWidgetOptions() {
        const T = (k, f) => this.t(k, f);
        return {
            sections: {
                title: T('sections', 'Show'),
                type: 'select_multiple',
                options: [['internet', T('secInternet', 'Internet')], ['system', T('secSystem', 'System: CPU, memory, disk, temperatures')],
                    ['firewall', T('secFirewall', 'Firewall')]].map(([value, label]) => ({ value, label })),
                default: ['internet', 'system', 'firewall']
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
        this.sections = Array.isArray(cfg.sections) && cfg.sections.length ? cfg.sections : ['internet', 'system', 'firewall'];
        this.style = cfg.graph || 'spikes';
        root.find('[data-usd-sec]').each((i, el) => {
            el.hidden = this.sections.indexOf(el.getAttribute('data-usd-sec')) === -1;
        });
        if (this.graph && typeof this.graph.setStyle === 'function') {
            this.graph.setStyle(this.style);
        }
        if (this.sections.indexOf('system') !== -1) {
            this.startCpu();
        } else {
            this.closeEventSource();
        }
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
                <span class="usi-live-dot" title="${T('live', 'Live')}"></span>
            </div>
            <div class="usi-graph"><canvas aria-label="${T('graph', 'Live Internet speed, the last 90 seconds')}" role="img"></canvas><span class="usi-tip" hidden></span></div>
            <div class="usi-tiles">
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="data"><small>${T('data', 'Data, 24 h')}</small><b>–</b><span></span></a>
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
          <section class="usd-sec" data-usd-sec="firewall">
            <div class="usi-fw">
                <span class="usi-fw-title"><i class="fa fa-fire-flame-curved" aria-hidden="true"></i>${T('firewall', 'Firewall')}</span>
                <div class="usi-fw-row">
                    <a href="/ui/diagnostics/firewall/states" data-usi="states"><b>–</b><small>${T('states', 'connections')}</small><i class="usi-meter"><i></i></i></a>
                    <a href="/ui/diagnostics/firewall/pf_top" data-usi="newps"><b>–</b><small>${T('newps', 'new / s')}</small></a>
                    <a href="/ui/diagnostics/firewall/log" data-usi="blocked"><b>–</b><small>${T('blocked24', 'blocked, 24 h')}</small></a>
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
        super.onWidgetClose();
    }
}
