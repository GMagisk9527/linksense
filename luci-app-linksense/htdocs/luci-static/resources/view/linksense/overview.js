'use strict';
'require view';
'require form';
'require fs';
'require poll';
'require rpc';
'require uci';

const callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: ['name'],
	expect: { '': {} }
});

function fmtNum(v, unit, digits) {
	if (v === null || v === undefined || Number.isNaN(v))
		return '-';
	return Number(v).toFixed(digits === undefined ? 2 : digits) + (unit || '');
}

function renderBadge(text, ok) {
	return E('span', {
		'style': 'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;' +
			(ok ? 'background:#e6f4ea;color:#137333;' : 'background:#fce8e6;color:#c5221f;')
	}, text);
}

function renderStatusContent(running, st) {
	if (!running) {
		return E('div', { 'style': 'padding:8px 0;' }, [
			renderBadge(_('Stopped'), false),
			E('span', { 'style': 'margin-left:10px;color:#666;' },
				_('Enable LinkSense below and click Save & Apply to start shadow monitoring.'))
		]);
	}
	if (!st) {
		return E('div', { 'style': 'padding:8px 0;' }, [
			renderBadge(_('Starting / waiting for status.json'), true)
		]);
	}

	const hfoConflict = st.offload && (st.offload.hfo || st.offload.nft_hw_offload);
	const bypassAlert = st.bypass && (st.bypass.tx === 'BYPASS_SUSPECTED' || st.bypass.rx === 'BYPASS_SUSPECTED');
	const alerts = [];
	if (hfoConflict) {
		alerts.push(E('div', { 'class': 'alert-message warning' },
			_('Hardware flow offloading (HFO) is enabled — traffic may bypass tc/eBPF.')));
	}
	if (bypassAlert) {
		alerts.push(E('div', { 'class': 'alert-message error' },
			_('Active WAN traffic appears to bypass the shaping qdisc (tx=%s, rx=%s).').format(st.bypass.tx, st.bypass.rx)));
	}
	if (st.shaping && st.shaping.circuit_breaker) {
		alerts.push(E('div', { 'class': 'alert-message warning' },
			_('Shaping circuit breaker triggered (%s); fell back to shadow mode.').format(st.shaping.circuit_breaker)));
	}

	const shapeActive = st.shaping && st.shaping.active;
	const modeBadge = shapeActive ? _('Running (active shaping)') : _('Running (shadow / read-only)');
	const targets = (st.probe && Array.isArray(st.probe.targets))
		? st.probe.targets.map(function(t) { return t.ip + ' (' + t.mode + ')'; }).join(', ')
		: '-';

	const rows = [
		[_('Service / Memory'), E('span', {}, [
			renderBadge(modeBadge, true),
			'  v' + (st.version || '?') + ' · RSS ' + fmtNum(st.rss_kb, ' KiB', 0) + ' · up ' + fmtNum(st.uptime_secs, ' s', 0)
		])],
		[_('Throughput (WAN)'), 'DL ' + fmtNum(st.rates && st.rates.rx_mbps, ' Mbps', 2) + ' / UL ' + fmtNum(st.rates && st.rates.tx_mbps, ' Mbps', 2)],
		[_('Latency (Probe)'), 'RTT ' + fmtNum(st.probe && st.probe.rtt_ms, ' ms', 2) +
			' · dRTT ' + fmtNum(st.probe && st.probe.rtt_delta_ms, ' ms', 2) +
			' · dDL ' + fmtNum(st.probe && st.probe.dl_owd_delta_ms, ' ms', 2) +
			' · dUL ' + fmtNum(st.probe && st.probe.ul_owd_delta_ms, ' ms', 2)],
		[_('Reflectors'), targets],
		[_('Offloading'), 'SFO=' + (st.offload && st.offload.sfo ? 'on' : 'off') +
			' · HFO=' + (hfoConflict ? 'ON' : 'off') +
			' · bridger=' + (st.offload && st.offload.bridger ? 'on' : 'off')],
		[_('WAN / IFB Qdisc'), (st.wan_qdisc ? st.wan_qdisc.kind : '-') + ' (bl=' + (st.wan_qdisc ? st.wan_qdisc.backlog : 0) + 'B, drp+=' + (st.wan_qdisc ? st.wan_qdisc.drops_delta : 0) + ')' +
			' / ' + (st.ifb_qdisc ? st.ifb_qdisc.kind : '-') + ' · bypass=' + (st.bypass ? st.bypass.tx + '/' + st.bypass.rx : '-')],
		[_('Shadow DL State'), (st.dl ? st.dl.mode : '-') +
			' · cap=' + fmtNum(st.dl && st.dl.cap_mbps, ' Mbps', 2) +
			' · smooth=' + fmtNum(st.dl && st.dl.smooth_mbps, ' Mbps', 2) +
			' · peak=' + fmtNum(st.dl && st.dl.peak_mbps, ' Mbps', 2) +
			' · [' + (st.dl ? st.dl.reason : '-') + ']'],
		[_('Shadow UL State'), (st.ul ? st.ul.mode : '-') +
			' · cap=' + fmtNum(st.ul && st.ul.cap_mbps, ' Mbps', 2) +
			' · smooth=' + fmtNum(st.ul && st.ul.smooth_mbps, ' Mbps', 2) +
			' · peak=' + fmtNum(st.ul && st.ul.peak_mbps, ' Mbps', 2) +
			' · [' + (st.ul ? st.ul.reason : '-') + ']'],
		[_('Active Shaping'), st.shaping && st.shaping.active
			? 'DL=' + fmtNum(st.shaping.dl_applied_mbps, ' Mbps', 2) +
				' / UL=' + fmtNum(st.shaping.ul_applied_mbps, ' Mbps', 2) +
				(st.shaping.ifb_created ? ' (ifb created)' : '')
			: _('Disabled (shadow mode)')],
		[_('Logging'), 'level=' + ((st.log && st.log.level) || '-') + ' · file=' + ((st.log && st.log.file) || '-')]
	];

	const table = E('table', { 'class': 'table' },
		rows.map(function(r) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'style': 'width:26%;font-weight:600;' }, r[0]),
				E('td', { 'class': 'td left' }, r[1])
			]);
		})
	);

	return E('div', {}, alerts.concat([table]));
}

function renderLogTail(text, logPath) {
	if (logPath !== '/tmp/linksense.log') {
		return E('pre', { 'style': 'max-height:220px;overflow:auto;font-size:12px;margin:6px 0;' },
			_('Custom log path configured (%s). View it via SSH; built-in preview reads /tmp/linksense.log.').format(logPath));
	}
	if (!text || !text.trim()) {
		return E('pre', { 'style': 'max-height:220px;overflow:auto;font-size:12px;margin:6px 0;color:#666;' },
			_('No log entries yet.'));
	}
	const lines = text.trimEnd().split('\n');
	const tail = lines.slice(Math.max(0, lines.length - 30)).join('\n');
	return E('pre', { 'style': 'max-height:240px;overflow:auto;font-size:12px;margin:6px 0;white-space:pre-wrap;' }, tail);
}

function readAll(statusPath, logPath) {
	return Promise.all([
		callServiceList('linksense').then(function(res) {
			const inst = res && res.linksense && res.linksense.instances;
			if (!inst) return false;
			return Object.keys(inst).some(function(k) { return !!inst[k].running; });
		}).catch(function() { return false; }),
		fs.read_direct(statusPath).then(function(raw) {
			if (!raw) return null;
			return JSON.parse(raw);
		}).catch(function() { return null; }),
		logPath === '/tmp/linksense.log'
			? fs.read_direct('/tmp/linksense.log').catch(function() { return ''; })
			: Promise.resolve('')
	]);
}

return view.extend({
	load: function() {
		return uci.load('linksense').then(function() {
			const statusPath = uci.get('linksense', 'main', 'status_file') || '/var/run/linksense/status.json';
			const logPath = uci.get('linksense', 'main', 'log_file') || '/tmp/linksense.log';
			return readAll(statusPath, logPath);
		});
	},

	render: function(initialData) {
		const statusPath = uci.get('linksense', 'main', 'status_file') || '/var/run/linksense/status.json';
		const logPath = uci.get('linksense', 'main', 'log_file') || '/tmp/linksense.log';
		const statusBox = E('div', { 'id': 'linksense-status' }, [
			renderStatusContent(initialData[0], initialData[1])
		]);
		const logBox = E('div', { 'id': 'linksense-logs' }, [
			renderLogTail(initialData[2], logPath)
		]);

		poll.add(function() {
			return readAll(statusPath, logPath).then(function(res) {
				statusBox.replaceChildren(renderStatusContent(res[0], res[1]));
				logBox.replaceChildren(renderLogTail(res[2], logPath));
			});
		}, 2);

		const m = new form.Map('linksense', _('LinkSense'),
			_('Zero-config link-sensing AQM observer (shadow mode, read-only).'));

		const statusSection = m.section(form.NamedSection, 'main', 'linksense', _('Live Status'));
		statusSection.anonymous = true;
		const stOpt = statusSection.option(form.DummyValue, '_status');
		stOpt.rawhtml = true;
		stOpt.cfgvalue = function() { return ''; };
		stOpt.render = function() { return statusBox; };

		const logSection = m.section(form.NamedSection, 'main', 'linksense', _('Recent Logs (last 30 lines)'));
		logSection.anonymous = true;
		const lgOpt = logSection.option(form.DummyValue, '_logs');
		lgOpt.rawhtml = true;
		lgOpt.cfgvalue = function() { return ''; };
		lgOpt.render = function() { return logBox; };

		const s = m.section(form.NamedSection, 'main', 'linksense', _('Settings'));
		s.anonymous = true;

		s.option(form.Flag, 'enabled', _('Enable service')).default = '0';

		let o = s.option(form.Value, 'iface', _('WAN interface'));
		o.default = 'wan';
		o.rmempty = false;

		o = s.option(form.Value, 'ifb', _('IFB interface (optional)'));
		o.placeholder = 'ifb0';
		o.rmempty = true;

		o = s.option(form.Value, 'targets', _('ICMP reflectors'));
		o.default = '223.5.5.5,223.6.6.6,119.29.29.29';
		o.rmempty = true;

		o = s.option(form.Value, 'interval_ms', _('Sampling interval (ms)'));
		o.datatype = 'range(50,10000)';
		o.default = '250';

		o = s.option(form.Value, 'probe_timeout_ms', _('Probe timeout (ms)'));
		o.datatype = 'range(1,2000)';
		o.default = '250';

		s.option(form.Flag, 'no_probe', _('Disable ICMP probing')).default = '0';

		s.option(form.Flag, 'shape', _('Enable active shaping (V2.1)')).default = '0';

		o = s.option(form.Value, 'min_cap_mbps', _('Shaping safety floor (Mbps)'));
		o.datatype = 'range(1,10000)';
		o.default = '5';

		o = s.option(form.ListValue, 'log_level', _('Log level'));
		o.value('error', 'error');
		o.value('warn', 'warn');
		o.value('info', 'info');
		o.value('debug', 'debug');
		o.default = 'info';

		o = s.option(form.Value, 'log_file', _('Rotating log file'));
		o.default = '/tmp/linksense.log';
		o.rmempty = true;

		o = s.option(form.Value, 'log_max_kb', _('Max log size (KiB)'));
		o.datatype = 'range(16,4096)';
		o.default = '128';

		o = s.option(form.Value, 'status_file', _('Status JSON path'));
		o.default = '/var/run/linksense/status.json';
		o.rmempty = true;

		o = s.option(form.Value, 'csv_file', _('CSV log file (optional)'));
		o.placeholder = '/tmp/linksense.csv';
		o.rmempty = true;

		return m.render();
	}
});
