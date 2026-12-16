// Load once in OMP JavaScript Eval. The caller retains the cursor in memory, never in the evidence.
// The first read establishes a baseline: PT's simulated device clocks are not wall clocks.
const northstarPoll = async (plan, previous = null) => {
    async function get(name, args = {}) {
        const result = await tool['mcp__packet_tracer_pt_' + name](args);
        if (result.isError || result.details?.isError) throw Error('PT read failed: ' + name);
        const value = JSON.parse(result.details?.rawContent?.[0]?.text ?? result.content[0].text);
        if (value.ok === false) throw Error('PT read failed: ' + name);
        return value;
    }
    const nodes = new Map(plan.devices.map(d => [d.name, d]));
    const live = new Map((await get('inspect_ports')).devices.map(d => [d.name, d]));
    for (const [name, node] of nodes) {
        if (live.get(name)?.model !== node.model) throw Error('Missing or mismatched project device: ' + name);
    }
    const monitoring = [];
    function observe(node, detail, ok) {
        monitoring.push([node, detail, ok ? 'up' : 'down']);
    }
    function endpoint(device, port, peer, remote) {
        // The 2960 bridge exposes only Vlan1 here. Its cabled peer supplies physical status.
        if (nodes.get(device).model === '2960-24TT') return null;
        const p = live.get(device).ports.find(p => p.name === port);
        return !!p && p.linked === true && p.peer === peer + ':' + remote && p.up === true && p.protocol_up === true;
    }
    const adjacencies = new Map();
    const address = (node, port) => nodes.get(node).interfaces[port].split('/')[0];
    for (const {device_a: a, port_a: p, device_b: b, port_b: q} of plan.links) {
        const ends = [endpoint(a, p, b, q), endpoint(b, q, a, p)].filter(x => x !== null);
        observe(a, p + ' to ' + b, ends.length > 0 && ends.every(Boolean));
        if (b === 'ISP-A' || b === 'ISP-B') {
            for (const [d, port, other] of [[a, p, address(b, q)], [b, q, address(a, p)]]) {
                if (!adjacencies.has(d)) adjacencies.set(d, []);
                adjacencies.get(d).push(port + ':' + other);
            }
        }
    }
    const ospf = await get('read_ospf');
    for (const [name, peers] of adjacencies) {
        const processes = ospf.devices.find(d => d.device === name)?.processes ?? [];
        const area = processes[0]?.areas[0];
        const actual = (area?.neighbors ?? []).map(n => n.local_port + ':' + n.address);
        observe(name, 'OSPF 13', !ospf.duplicate_router_ids.length && processes.length === 1 &&
            processes[0].process_id === 13 && processes[0].areas.length === 1 && area.area_id === '0.0.0.0' &&
            area.neighbors.every(n => n.state === 'FULL') && actual.sort().join() === peers.sort().join());
    }
    for (const [name, node] of nodes) {
        if (node.model !== 'Server-PT') continue;
        const panel = await get('read_device_panel', {device: name});
        observe(name, 'HTTPS', panel.power === true && panel.services.HttpsServer === true);
    }
    const log = await get('server_service', {device: 'SIEM', service: 'syslog'});
    observe('SIEM', 'SYSLOG', log.enabled === true);
    const count = log.entries;
    const delta = previous === null ? 0 : count - previous.count;
    const fingerprint = message => JSON.stringify([message.dateTime, message.hostIpAddress, message.message]);
    if (!Number.isSafeInteger(count) || count < 0 || log.messages.length !== Math.min(200, count) ||
        delta < 0 || delta > log.messages.length || (previous?.count &&
            (delta === log.messages.length || fingerprint(log.messages[delta]) !== previous.head))) {
        throw Error('Unverifiable SYSLOG continuity: record the gap and start a new baseline');
    }
    const cursor = {count, head: count ? fingerprint(log.messages[0]) : null};
    const handoff = plan.links.find(l => l.device_b === 'IPS-HQ' && l.device_a === 'SW3');
    const vid = plan.access_ports.find(a => a.switch === 'SW3' && a.port === handoff.port_a).vlan_id;
    const senders = new Map([
        [address('R1', 'GigabitEthernet0/2.' + vid), 'R1'], [address('R2', 'GigabitEthernet0/2.' + vid), 'R2'],
        [address('R5', 'GigabitEthernet0/0'), 'R5'], [nodes.get('SIEM').gateway, 'IPS-HQ'],
        ...['HUB-CHI', 'HUB-DAL'].map(h => [address(h, 'GigabitEthernet0/0/0'), h])
    ]);
    const syslog = [];
    for (const {hostIpAddress, message} of log.messages.slice(0, delta).reverse()) {
        const name = senders.get(hostIpAddress);
        if (!name) continue;
        const text = message.trim();
        const change = text.match(/^%(?:LINK-\d-\w+|LINEPROTO-\d-UPDOWN): .*?Interface ((?:GigabitEthernet|FastEthernet)[\d./]+), changed state to (up|down)$/);
        if (change) syslog.push([name, change[1], 'interface_' + change[2]]);
        else if (/^%SYS-5-CONFIG_I:/.test(text)) syslog.push([name, 'configuration', 'configuration']);
        else if (/^%OSPF-5-ADJCHG:/.test(text)) syslog.push([name, 'OSPF 13', 'routing_change']);
        else if (/^%IPS-4-SIGNATURE: Sig:2004 Subsig:0\s/.test(text) && ['HUB-CHI', 'HUB-DAL', 'IPS-HQ'].includes(name)) {
            // The log does not say whether the packet arrived. Only the separate reachability test proves a drop.
            syslog.push([name, 'signature 2004', 'ips_alert']);
        }
    }
    const snapshot = {time: new Date().toISOString(), entries: count, inspected: delta, ignored: delta - syslog.length,
        monitor: monitoring, syslog};
    return {cursor, snapshot};
};
