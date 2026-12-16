// Packet Tracer Script Engine. Only run on a fresh Northstar build after the three ISRs boot.
(function () {
    var names = ['HUB-CHI', 'HUB-DAL', 'IPS-HQ'];
    var port = 'GigabitEthernet0/0/0';
    var lines = {}, saved = {}, name, index, step;

    function send(command, expected) {
        var line = lines[name], prior = String(line.getOutput());
        line.enterCommand(command);
        var output = String(line.getOutput());
        var reply = output.indexOf(prior) === 0 ? output.slice(prior.length) : output.slice(-300);
        for (var page = 0; page < 4 && /More/.test(output.slice(-22)); page++) {
            line.enterCommand(' ');
            output = String(line.getOutput());
        }
        if (/More/.test(output.slice(-22)) ||
            /invalid input|incomplete command|ambiguous command|not found|already exists|error:|failed/i.test(reply) ||
            (expected && !expected.test(reply + String(line.getPrompt())))) {
            throw new Error('unconfirmed console step');
        }
    }

    try {
        for (index = 0; index < names.length; index++) {
            name = names[index];
            step = 'preflight';
            var device = ipc.network().getDevice(name);
            if (!device || !(lines[name] = device.getConsoleLine())) throw new Error('missing sensor');
            if (String(lines[name].getPrompt()) === name + '>') send('enable');
            if (String(lines[name].getPrompt()) !== name + '#') throw new Error('unexpected console');
            send('show ip ips configuration', /Configured Config Locations:\s*-none-/);
        }
        for (index = 0; index < names.length; index++) {
            name = names[index];
            var prevent = name === 'IPS-HQ';
            step = 'signature directory';
            send('mkdir ipsdir', /Create directory filename/);
            send('', /Created dir flash:ipsdir/);
            step = 'categories';
            send('configure terminal');
            send('ip ips config location flash:ipsdir');
            send('ip ips signature-category');
            send('category all');
            send('retired true');
            send('exit');
            send('category ios_ips basic');
            send('retired false');
            send('exit');
            send('exit', /\[confirm\]/);
            send('');
            // The simulator will not install an individual signature before the engine is bound.
            step = 'attach';
            send('interface ' + port);
            send('ip ips NORTHSTAR in');
            if (!prevent) send('ip ips NORTHSTAR out');
            send('exit');
            step = 'signature 2004:0';
            send('ip ips signature-definition');
            send('signature 2004 0');
            send('status');
            send('retired false');
            send('enabled true');
            send('exit');
            send('engine');
            send('event-action produce-alert');
            if (prevent) send('event-action deny-packet-inline');
            send('exit');
            send('exit');
            send('exit', /\[confirm\]/);
            send('');
            send('end');
            step = 'save';
            send('write memory', /\[OK\]/);
            saved[name] = prevent ? 'alert and deny' : 'alert';
        }
        reportResult(JSON.stringify({ok: true, saved: saved}));
    } catch (err) {
        reportResult(JSON.stringify({ok: false, sensor: name, stage: step, saved: saved}));
    }
}());
