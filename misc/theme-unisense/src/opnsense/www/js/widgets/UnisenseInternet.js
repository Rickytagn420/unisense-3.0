/*
 * UniSense for OPNsense: the Internet card for the dashboard
 * (c) Ox1d3x3, BSD 2-Clause License
 *
 * How your Internet is doing now (a health grade from the gateway's latency,
 * jitter and loss), a live speed graph, the last 24 hours (data down and up,
 * the busiest minute, latency, loss, outages, an hour-by-hour strip), the
 * firewall (connections, new per second, blocked) and how long the box has
 * been up. The live graph polls the core's interface counters every 2 s; the
 * rest comes from /api/unisense/internet/status every 30 s.
 */

export default class UnisenseInternet extends BaseWidget {
    constructor() {
        super();
        this.tickTimeout = 30;
        this.graph = null;
        this.stopPoll = null;
        this.wanKey = '';
        this.shown = { rx: 0, tx: 0 };
    }

    getGridOptions() {
        return { minW: 2, sizeToContent: 900 };
    }

    t(key, fallback) {
        return (this.translations && this.translations[key]) || fallback;
    }

    getMarkup() {
        const T = (k, f) => this.t(k, f);
        return $(`
        <div class="widget-content usi" id="usi-${this.id}">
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
            <div class="usi-fw">
                <span class="usi-fw-title"><i class="fa fa-fire-flame-curved" aria-hidden="true"></i>${T('firewall', 'Firewall')}</span>
                <div class="usi-fw-row">
                    <a href="/ui/diagnostics/firewall/states" data-usi="states"><b>–</b><small>${T('states', 'connections')}</small><i class="usi-meter"><i></i></i></a>
                    <a href="/ui/diagnostics/firewall/pf_top" data-usi="newps"><b>–</b><small>${T('newps', 'new / s')}</small></a>
                    <a href="/ui/diagnostics/firewall/log" data-usi="blocked"><b>–</b><small>${T('blocked24', 'blocked, 24 h')}</small></a>
                </div>
            </div>
            <div class="usi-note" hidden></div>
        </div>`);
    }

    loadLib() {
        if (window.UniSenseSpeed) {
            return Promise.resolve(window.UniSenseSpeed);
        }
        if (!UnisenseInternet.lib) {
            UnisenseInternet.lib = new Promise((resolve, reject) => {
                const s = document.createElement('script');
                s.src = '/ui/js/unisense/speedgraph.js';
                s.onload = () => resolve(window.UniSenseSpeed);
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
            return;
        }
        const root = $(`#usi-${this.id}`);
        const canvas = root.find('canvas')[0];
        const tip = root.find('.usi-tip');
        if (!canvas) {
            return;
        }
        this.graph = new S.Graph(canvas, {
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
        hero.removeClass('is-excellent is-good is-unstable is-down is-unknown').addClass('is-' + grade);
        root.find('.usi-grade').text(grade === 'unknown' ? T('checking', 'Checking…') : T('g_' + grade, (S.GRADES || {})[grade] || grade));
        const bits = [wan.name || wan.dev || ''];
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
        set('latency', day.delay_avg !== null && day.delay_avg !== undefined ? `${day.delay_avg} ms` : '–', T('avg24', 'average, 24 h'));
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
        if (this.graph) {
            this.graph.visible = visible;
            this.graph.loop();
        }
    }

    onWidgetClose() {
        if (this.stopPoll) {
            this.stopPoll();
        }
        if (this.graph) {
            this.graph.destroy();
        }
        super.onWidgetClose();
    }
}
