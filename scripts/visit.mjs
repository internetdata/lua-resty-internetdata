// Visits one server from addresses of its choosing, named in X-Forwarded-For as a proxy in front would.
import assert from 'node:assert/strict';
import { Agent, request } from 'node:http';
import { request as requestTls } from 'node:https';

const host = process.argv[2];

function visit(site, ip, headers = {}, path = '/page', body, server = host, agent = undefined) {
    return new Promise((resolve, reject) => {
        const started = performance.now();
        const options = { agent: agent, hostname: server, path: path, method: body === undefined ? 'GET' : 'POST', headers: { host: site, 'x-forwarded-for': ip, ...headers } };
        request(options, (res) => {
            let text = '';
            res.setEncoding('utf8').on('data', (chunk) => (text += chunk)).on('end', () => resolve({
                status: res.statusCode, body: text, type: res.headers['content-type'], cache: res.headers['cache-control'],
                echoed: res.headers['x-body'], ms: performance.now() - started,
            }));
        }).on('error', reject).end(body);
    });
}

for (let i = 0; ; i++) {
    if ((await visit('tag.test', '10.0.0.1').catch(() => undefined))?.status === 200) {
        break;
    }
    assert.ok(i < 100, 'the server never answered');
    await new Promise((resolve) => setTimeout(resolve, 300));
}
const app = async (site, ip, headers, path) => {
    const res = await visit(site, ip, headers, path);
    assert.equal(res.status, 200, `${site} from ${ip}: ${res.status} ${res.body.slice(0, 200)}`);
    return JSON.parse(res.body);
};
const times = async (ip) => (await (await fetch('http://stand-in:9001/asked')).json())[`api-${host} ${ip}`] ?? 0;

const vpn = {
    country: 'NL', city: 'Amsterdam', asn: '39351', 'as-name': '31173 Services AB', 'network-type': 'hosting',
    company: '31173 Services Netherlands', 'company-domain': '31173.se', 'company-type': 'business',
    vpn: '1', 'vpn-provider': 'mullvad', proxy: '0', tor: '0', relay: '0', hosting: '1',
};
const forged = {
    'x-internetdata-country': 'US', 'X-InternetData-Matched': 'x', 'X_InternetData_VPN': '0', 'X.InternetData.Tor': '0', 'X~InternetData-Relay': '1', connection: 'close, X-InternetData-VPN',
};
for (const site of ['tag.test', 'fastcgi.test']) {
    assert.deepEqual(await app(site, '185.65.134.1', forged), vpn, site);
    assert.deepEqual(await app(site, '10.9.8.7', forged), {}, site);
    // UTF-8 as it is, and no control character.
    const uk = await app(site, '81.2.69.142');
    assert.deepEqual([uk.city, uk['as-name']], ['Köln', 'Andrews  & Arnold'], site);
}
assert.equal(await times('185.65.134.1'), 1);
// An IPv4 visitor as a listener for both writes them, and one whose request carries a trace of its own.
assert.deepEqual(await app('tag.test', '::ffff:185.65.134.1'), vpn);
assert.equal(await times('185.65.134.1'), 1);
const trace = { traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01', cookie: 'session=1' };
assert.equal((await app('tag.test', '2606:4700::1111', trace))['as-name'], 'Cloudflare, Inc.');
assert.equal((await visit('tag.test', '81.2.69.142', {}, '/page', 'a body')).echoed, 'a body');

const refused = await visit('refuse.test', '185.65.134.1');
assert.deepEqual([refused.status, refused.body, refused.type, refused.cache], [403, '{"error":"access denied"}', 'application/json', 'no-store']);
// A refused request's body isn't taken for the next request on its connection.
const line = new Agent({ keepAlive: true, maxSockets: 1 });
const [post, next] = await Promise.all([
    visit('refuse.test', '185.65.134.1', {}, '/page', `GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n${'x'.repeat(20000)}`, host, line),
    visit('refuse.test', '81.2.69.142', {}, '/page', undefined, host, line),
]);
line.destroy();
assert.deepEqual([post.status, next.status, JSON.parse(next.body).country], [403, 200, 'GB']);
const page = await visit('refuse.test', '185.65.134.1', { accept: 'text/html' });
assert.deepEqual([page.status, page.type, page.cache], [403, 'text/html; charset=utf-8', 'no-store']);
assert.ok(page.body.includes('This site doesn&#39;t accept connections through a VPN. Turn it off and reload the page.'), page.body);
assert.ok(page.body.includes('<code>185.65.134.1</code>'));
assert.ok((await visit('refuse.test', '8.8.8.8', { accept: 'text/html' })).body.includes('from the network you&#39;re on'));
assert.equal((await visit('refuse.test', '203.0.113.200')).status, 200);
assert.equal((await visit('refuse.test', '66.249.66.1')).status, 200, 'a bot its operator vouches for');
assert.equal((await app('refuse.test', '81.2.69.142')).country, 'GB');
assert.equal((await visit('refuse.test', '81.2.69.142', {}, '/app-refuses')).type, 'application/json', 'the app\'s own 403');
assert.deepEqual(await app('refuse.test', '185.65.134.1', forged, '/open'), {}, 'a location that only strips');
assert.equal((await visit('refuse.test', '8.8.8.8', {}, '/login')).status, 200, 'a location with rules of its own');
assert.equal((await visit('refuse.test', '81.2.69.142', {}, '/login')).status, 403, 'a location with rules of its own');
const staff = { authorization: `Basic ${Buffer.from('staff:secret').toString('base64')}` };
assert.equal((await visit('refuse.test', '81.2.69.142', {}, '/staff')).status, 401, 'no way past a password');
assert.equal((await visit('refuse.test', '185.65.134.1', staff, '/staff')).status, 200, 'the password is enough');
assert.equal((await visit('refuse.test', '185.65.134.1', {}, '/typo')).status, 200, 'a policy setup has none of');
await visit('log.test', '45.33.0.4');
const logged = await app('log.test', '185.65.134.1');
assert.deepEqual([logged.matched, logged.vpn], ['vpn,country,company', '1']);
assert.deepEqual(await app('quiet.test', '185.65.134.1', forged), { matched: 'vpn' });
for (let i = 0; i < 4; i++) {
    const own = await visit('own.test', '10.0.0.1', {}, '/?ip=185.65.134.1');
    assert.equal(own.body.trim(), 'NL 39351 nil not an IP address nil not an IP address {}');
}
// Asked about in the log phase, where nginx makes no connection.
assert.equal(await times('45.34.0.1'), 0);

// One address is one lookup, however it's written.
const spelled = await visit('twice.test', '45.33.0.8', {}, '/?ip=45.33.0.8,::ffff:45.33.0.8,::FFFF:2d21:8');
assert.deepEqual([spelled.body.trim(), await times('45.33.0.8')], ['US US US', 1]);
const longhand = await visit('twice.test', '10.0.0.1', {}, '/?ip=2606:4700::2222,2606:4700:0:0:0:0:0:2222,2606:4700::2222');
assert.deepEqual([longhand.body.trim(), await times('2606:4700::2222')], ['US US US', 1]);

// A plugin that can't read its key lets in whom check would, without what they say of themselves.
assert.deepEqual(await app('spared.test', '203.0.113.9', forged), {});
assert.equal((await visit('spared.test', '185.65.134.1')).status, 403);

// The two phases before a location is picked.
assert.equal((await visit('early.test', '185.65.134.1')).status, 403, 'refused in server_rewrite');
assert.equal((await app('early.test', '81.2.69.142')).country, 'GB', 'told in server_rewrite');
const met = await new Promise((resolve, reject) => {
    const options = { hostname: host, servername: 'tls.test', rejectUnauthorized: false, headers: { host: 'tls.test' } };
    requestTls(options, (res) => resolve(res.resume().statusCode)).on('error', reject).end();
});
assert.deepEqual([met, await times('45.33.0.7')], [200, 1], 'looked up at the client hello');

// Requests from one address that come together share one lookup, even where no answer is kept.
for (const [server, lookups] of [[host, 1], [`${host}-fresh`, 2]]) {
    const together = await Promise.all(Array.from({ length: 30 }, () => visit('tag.test', '45.33.0.1', {}, '/', undefined, server)));
    assert.deepEqual([new Set(together.map((got) => got.body)).size, await times('45.33.0.1')], [1, lookups], server);
    assert.equal(JSON.parse(together[0].body)['as-name'], 'Slow, Inc.');
}

// A visitor who reloads during a slow lookup isn't left waiting on the one they gave up.
const given = request({ hostname: host, path: '/', headers: { host: 'tag.test', 'x-forwarded-for': '45.33.0.3' } }).on('error', () => {});
given.end();
await new Promise((resolve) => setTimeout(resolve, 100));
given.destroy();
const reloaded = await visit('tag.test', '45.33.0.3');
assert.equal(JSON.parse(reloaded.body).country, 'US');
assert.ok(reloaded.ms < 1500, `the reload took ${reloaded.ms.toFixed(0)} ms`);

const started = await visit('tag.test', '45.32.255.1');
assert.deepEqual(JSON.parse(started.body), { error: 'server_error' });
assert.equal((await visit('closed.test', '45.32.255.1', { accept: 'text/html' })).status, 403);
assert.deepEqual(await app('trial.test', '45.32.255.1'), { matched: 'unavailable', error: 'server_error' }, 'log refuses no one');
assert.equal(await times('45.32.255.1'), 1);
const late = await visit('tag.test', '45.33.0.2');
assert.deepEqual(JSON.parse(late.body), { error: 'network' });
assert.ok(late.ms > 900 && late.ms < 2500, `a slow lookup held the visitor ${late.ms.toFixed(0)} ms`);

const each = async (site, address) => {
    const begun = performance.now();
    for (let i = 0; i < 200; i++) {
        await visit(site, address);
    }
    return ((performance.now() - begun) / 200).toFixed(2);
};
await each('plain.test', '81.2.69.142');
console.log(`a request takes ${await each('plain.test', '81.2.69.142')} ms without it, ${await each('tag.test', '81.2.69.142')} for a known visitor`);

// Three failures in a row, and the next visitors aren't asked about. A success before would have counted as an end.
await visit('tag.test', '45.32.255.2');
assert.deepEqual(await app('tag.test', '45.32.255.3'), { error: 'server_error' });
assert.equal(await times('45.32.255.3'), 0);
assert.equal((await app('tag.test', '185.65.134.1')).country, 'NL', 'an answer kept from before');
