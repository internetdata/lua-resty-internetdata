// The InternetData API, on 9001, and two apps behind nginx that answer with the headers they got: one by HTTP, on 9002,
// and one by FastCGI, as PHP's, on 9003.
import { createServer } from 'node:http';
import { createServer as createSocketServer } from 'node:net';

const signals = ['vpn', 'tor', 'relay', 'resproxy', 'dcproxy', 'mobproxy', 'ispproxy', 'pubproxy', 'hosting', 'smtp'];
const none = Object.fromEntries(signals.map((signal) => [`is_${signal}`, false]));
const known = {
    '185.65.134.1': {
        is_vpn: true, is_hosting: true, vpn: { provider: 'mullvad' }, location: { country: 'NL', city: 'Amsterdam' },
        asn: { asn: 39351, name: '31173 Services AB', type: 'hosting' },
        company: { name: '31173 Services Netherlands', domain: '31173.se', type: 'business' },
    },
    '8.8.8.8': { is_hosting: true, location: { country: 'US' }, asn: { asn: 15169, name: 'Google LLC', type: 'hosting' } },
    '2606:4700::1111': { location: { country: 'US' }, asn: { asn: 13335, name: 'Cloudflare, Inc.', type: 'hosting' } },
    '81.2.69.142': { location: { country: 'GB', city: 'Köln' }, asn: { asn: 20712, name: 'Andrews\u0007 & Arnold', type: 'isp' } },
    '66.249.66.1': { is_hosting: true, bot: { verified: true }, location: { country: 'US' }, asn: { asn: 15169, name: 'Google LLC' } },
    '45.33.0.1': { location: { country: 'US' }, asn: { asn: 63949, name: 'Slow, Inc.' }, delay: 300 },
    '45.33.0.2': { location: { country: 'US' }, delay: 6000 },
    '45.33.0.3': { location: { country: 'US' }, delay: 600 },
    '45.33.0.4': { location: { country: 'US' }, bot: undefined },
    // Slow the first time, and out of order the next.
    '45.33.0.5': { is_vpn: true, location: { country: 'US' }, delay: 1400, fails: 800 },
    '45.33.0.6': { location: { country: 'US' }, delay: 6000 },
    '45.33.0.7': { location: { country: 'US' } },
    '45.33.0.8': { location: { country: 'US' } },
    '2606:4700::2222': { location: { country: 'US' } },
};
const asked = {};

createServer((req, res) => {
    const ip = decodeURIComponent(req.url.slice(1));
    if (ip === 'asked') {
        res.end(JSON.stringify(asked));
        return;
    }
    const caller = `${req.headers.host.split(':')[0]} ${ip}`;
    asked[caller] = (asked[caller] ?? 0) + 1;
    const allowed = req.headers.authorization === 'Bearer test-key'
        && /^internetdata-(nginx|openresty)\/\d+\.\d+\.\d+( |$)/.test(req.headers['user-agent']);
    const broken = known[ip]?.fails !== undefined && asked[caller] > 1;
    const found = broken ? undefined : known[ip];
    // Nothing of the visitor's but their address.
    const more = Object.keys(req.headers).filter((name) => !['host', 'authorization', 'accept', 'user-agent', 'connection', 'content-length'].includes(name));
    if (more.length > 0) {
        res.writeHead(400).end(`more than was asked: ${more.join(', ')}`);
        return;
    }
    setTimeout(() => {
        res.writeHead(!allowed ? 401 : (found ? 200 : 500), { 'content-type': 'application/json' });
        res.end(JSON.stringify(found ? { ip: ip, ...none, vpn: {}, bot: {}, company: { name: '', domain: '', type: '' }, ...found } : {}));
    }, broken ? known[ip].fails : (found?.delay ?? 0));
}).listen(9001);

// What reached an app, in any spelling it might read as the module's own.
const ours = (pairs) => JSON.stringify(Object.fromEntries(pairs.filter(([name]) => /^x[^a-z0-9]internetdata/.test(name))
    .map(([name, value]) => [name.replace(/^x-internetdata-/, ''), Buffer.from(value, 'latin1').toString()])));

createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk)).on('end', () => {
        res.writeHead(req.url === '/app-refuses' ? 403 : 200, { 'content-type': 'application/json', 'x-body': body });
        res.end(ours(Object.entries(req.headers)));
    });
}).listen(9002);

createSocketServer((socket) => {
    let left = Buffer.alloc(0);
    let params = Buffer.alloc(0);
    const record = (type, content) => Buffer.concat([Buffer.from([1, type, 0, 1, content.length >> 8, content.length & 255, 0, 0]), content]);
    socket.on('error', () => {}).on('data', (chunk) => {
        left = Buffer.concat([left, chunk]);
        while (left.length >= 8 && left.length >= 8 + left.readUInt16BE(4) + left[6]) {
            const type = left[1];
            const content = left.subarray(8, 8 + left.readUInt16BE(4));
            left = left.subarray(8 + left.readUInt16BE(4) + left[6]);
            if (type === 4) {
                params = Buffer.concat([params, content]);
            } else if (type === 5 && content.length === 0) {
                const pairs = pairsOf(params).filter(([name]) => name.startsWith('HTTP_'))
                    .map(([name, value]) => [name.slice(5).toLowerCase().replaceAll('_', '-'), value]);
                socket.write(record(6, Buffer.from(`Content-Type: application/json\r\n\r\n${ours(pairs)}`)));
                socket.end(Buffer.concat([record(6, Buffer.alloc(0)), record(3, Buffer.alloc(8))]));
            }
        }
    });
}).listen(9003);

function pairsOf(params) {
    const pairs = [];
    let at = 0;
    const length = () => (params[at] < 128 ? params[at++] : (at += 4, params.readUInt32BE(at - 4) & 0x7fffffff));
    while (at < params.length) {
        const [name, value] = [length(), length()];
        pairs.push([params.toString('latin1', at, at + name), params.toString('latin1', at + name, at + name + value)]);
        at += name + value;
    }
    return pairs;
}
