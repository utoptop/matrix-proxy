// 在项目根目录运行 node scripts/bench-loopback.cjs [--wrk] [--verify]
// 需要 Node.js 22+、OpenSSL 3 和 cargo build --release --locked 生成的本机二进制。
// 仅使用回环地址。自签证书和放宽证书检查的配置仅用于本次临时测试。
const fs = require("node:fs");
const path = require("node:path");
const net = require("node:net");
const http = require("node:http");
const h2 = require("node:http2");
const {spawn, execFileSync} = require("node:child_process");
const {once} = require("node:events");
const {setTimeout: sleep} = require("node:timers/promises");

const bin = path.resolve(process.env.MATRIX_BENCH_BIN || "target/release/matrix-proxy");
const verify = process.argv.includes("--verify");
const assert = require("node:assert/strict");
const ip = "127.0.0.1";
const api = "/_matrix/client/v3/account/whoami";
const sync = "/_matrix/client/v3/sync?timeout=800";
const times = (n, f) => Array.from({length:n}, (_, i) => f(i));
async function listen(s) {
  s.listen(0, ip);
  await once(s, "listening");
  return s.address().port;
}
function count(rows) {
  const counts = {};
  for (const {status} of rows) counts[status] = (counts[status] || 0) + 1;
  return counts;
}
function latency(rows) {
  const t = rows.map(r => r.ms).sort((a,b) => a-b);
  const percentile = p => +t[Math.ceil(t.length*p)-1].toFixed(2);
  return {p50_ms:percentile(0.5), p95_ms:percentile(0.95), max_ms:percentile(1)};
}

// 接收 PROXY v2 前缀，再将 TLS 字节流交给本机模拟上游。
function ppRelay(port, sockets) {
  function track(s) {
    sockets.add(s);
    s.on("error", () => s.destroy());
    s.once("close", () => sockets.delete(s));
  }
  return net.createServer(client => {
    track(client);
    let header = Buffer.alloc(0);
    client.on("data", function read(chunk) {
      header = Buffer.concat([header, chunk]);
      if (header.length < 16) return;
      const length = 16 + header.readUInt16BE(14);
      if (header.length < length) return;
      if (header.toString("hex",0,12) !== "0d0a0d0a000d0a515549540a") return client.destroy();
      client.off("data",read);
      const backend = net.connect(port, ip);
      track(backend);
      client.on("close", () => backend.destroy());
      backend.on("close", () => client.destroy());
      backend.write(header.subarray(length));
      client.pipe(backend).pipe(client);
    });
  });
}

async function test({limit=100, held=0, idle=16, cap=10000, pp=false, drop=0,
                     split=false, bench=0, raw=false}) {
  const sessions = new Set(), sockets = new Set(), affected = new Set(), tls = new Map();
  const agent = new http.Agent({keepAlive:true, maxSockets:500, maxFreeSockets:500});
  const data = Buffer.alloc(bench || 1024, 65);
  let connections=0, active=0, pending=drop, proxy, relay, logs="";
  const origin = h2.createSecureServer({
    key:fs.readFileSync("key.pem"), cert:fs.readFileSync("cert.pem"),
    settings:{maxConcurrentStreams:limit}
  });
  origin.on("secureConnection", sock => {
    const key = sock.remotePort;
    tls.set(key,sock);
    sock.once("close", () => tls.delete(key));
  });
  origin.on("session", s => {
    connections++;
    sessions.add(s);
    s.on("error", () => {});
    s.once("close", () => sessions.delete(s));
  });
  origin.on("stream", (stream,headers) => {
    stream.on("error", () => {});
    const url = headers[":path"];
    function send() {
      if (stream.destroyed || stream.closed) return;
      stream.respond({":status":200, "content-type":"application/octet-stream"});
      stream.end(data);
    }
    if (url.startsWith("/_matrix/client/v3/sync")) {
      active++;
      setTimeout(() => { active--; send(); }, 800);
    } else if (url.includes("drop=1") && pending) {
      affected.add(stream.session);
      if (--pending === 0) {
        for (const session of affected) {
          if (raw) tls.get(session.socket.remotePort).destroy();
          else session.destroy();
        }
      }
    } else send();
  });
  let upstream = await listen(origin);
  try {
    if (pp) {
      relay = ppRelay(upstream,sockets);
      upstream = await listen(relay);
    }
    const reserve = net.createServer();
    const edge = await listen(reserve);
    await new Promise(resolve => reserve.close(resolve));
    const cfg = "test-"+edge+".toml";
    // split 情况下用两个测试域名区分长短请求。14 秒连接超时仅用于
    // 让 SharedClientKey 不同，建立独立连接池。测试时两个池均已预热。
    fs.writeFileSync(cfg, `[server]
listen = "127.0.0.1:${edge}"
[server.reload]
enabled = false
[server.tuning]
max_concurrent_requests = ${cap}
pool_max_idle_per_host = ${idle}
[defaults]
outbound_proxy = "direct"
danger_accept_invalid_certs = true
merge_upstream_well_known = false
[[proxies]]
name = "demo"
matrix_proxy_public_url = "http://edge.test"
upstream_matrix_server_url = "https://127.0.0.1:${upstream}"
upstream_matrix_auth_url = "https://127.0.0.1:${upstream}"
upstream_matrix_proxy_protocol = "${pp?'v2':'off'}"
[[web_proxies]]
name = "web"
public_url = "http://files.test"
upstream_url = "https://127.0.0.1:${upstream}"
`);
    if (split) fs.appendFileSync(cfg, `
[[proxies]]
name = "poll"
matrix_proxy_public_url = "http://sync.test"
upstream_matrix_server_url = "https://127.0.0.1:${upstream}"
upstream_matrix_auth_url = "https://127.0.0.1:${upstream}"
connect_timeout_secs = 14
`);
    proxy = spawn(bin, ["--config",cfg], {
      stdio:["ignore","pipe","pipe"], env:{PATH:process.env.PATH,RUST_LOG:"warn"}
    });
    for (const output of [proxy.stdout,proxy.stderr]) {
      output.on("data", d => { logs = (logs+d).slice(-1600); });
    }
    function get(url, host="edge.test") {
      return new Promise(resolve => {
        const start = performance.now();
        const done = (status,bytes=0) => resolve({status,bytes,ms:performance.now()-start});
        const req = http.get({host:ip, port:edge, path:url, headers:{Host:host}, agent}, resp => {
          let bytes = 0;
          resp.on("data", b => {bytes += b.length;});
          resp.once("end", () => done(resp.statusCode,bytes));
          resp.once("error", e => done(e.code));
        });
        req.setTimeout(5000, () => req.destroy());
        req.once("error", e => done(e.code));
      });
    }
    for (let i=0; i<150; i++) {
      if (proxy.exitCode !== null) throw Error("代理启动失败");
      if ((await get("/_proxy/health")).status === 200) break;
      await sleep(20);
    }
    await sleep(80);
    async function warm(url, host) {
      const w = await get(url, host);
      if (w.status !== 200 || w.bytes !== data.length || !sessions.size) throw Error("预热失败");
    }
    await warm(api,"edge.test");
    if (split) await warm(api,"sync.test");
    if (bench) {
      await warm("/file","files.test");
      for (const n of (bench===1024 ? [32,128,256] : [1,8])) {
        console.log("Web response bytes",bench,"concurrent",n);
        const args = ["-t"+Math.min(n,2),"-c"+n,"-d5s","--latency","-H","Host: files.test",
                      "http://127.0.0.1:"+edge+"/file"];
        const [code] = await once(spawn("wrk",args,{stdio:"inherit"}),"exit");
        if (code !== 0) throw Error("wrk 执行失败");
      }
      return;
    }
    if (drop) {
      const before = connections;
      const results = await Promise.all(times(drop,i => get(api+"?drop=1&i="+i)));
      await sleep(50);
      if (pending) throw Error("未触发预定断线");
      if (verify) {
        assert.equal(affected.size,1);
        assert.equal(count(results)[200],drop);
        assert.ok(connections-before <= 2, "excessive reconnections");
      }
      console.log(JSON.stringify({drop,pp,raw,lost:affected.size,newSessions:connections-before,
                                  status:count(results),...latency(results)}));
      return;
    }
    const fast=[], slow=[], web=[], health=[];
    for (let round=0; round<3; round++) {
      const batch = times(held, () => get(sync,split ? "sync.test" : "edge.test"));
      const start = performance.now();
      while (active !== held) {
        if (performance.now()-start > 700) throw Error("模拟上游未收到全部长轮询");
        await sleep(2);
      }
      if (cap === held) {
        web.push(await get("/file","files.test"));
        health.push(await get("/_proxy/health"));
      }
      fast.push(...await Promise.all(times(8, () => get(api))));
      slow.push(...await Promise.all(batch));
      await sleep(15);
    }
    if (verify) {
      assert.equal(count(slow)[200],3*held);
      assert.equal(count(fast)[cap===held ? 503 : 200],24);
      if (cap!==held) assert.ok(latency(fast).p95_ms < 400, "API queued behind sync");
    }
    console.log(JSON.stringify({limit,held,cap,idle,split,pp,short:count(fast),sync:count(slow),
                                web:count(web),health:count(health),...latency(fast)}));
  } catch (e) {
    console.error(logs);
    throw e;
  } finally {
    agent.destroy();
    if (proxy && proxy.exitCode === null && !proxy.signalCode) {
      const done = once(proxy,"exit");
      proxy.kill("SIGTERM");
      const force = setTimeout(() => proxy.kill("SIGKILL"),1200);
      await done;
      clearTimeout(force);
    }
    for (const s of sessions) s.destroy();
    for (const s of sockets) s.destroy();
    origin.close();
    relay?.close();
  }
}
async function main() {
  console.log(execFileSync(bin,["--version"],{encoding:"utf8"}).trim(),process.version);
  const cwd = process.cwd();
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(),"matrix-loopback-"));
  try {
    process.chdir(dir);
    execFileSync("openssl",["req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
      "-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1,DNS:localhost",
      "-keyout","key.pem","-out","cert.pem"]);
    const cases = [
      {held:99}, {held:100}, {held:100,split:true},
      {limit:8,held:8}, {limit:8,held:8,pp:true}, {limit:8,held:8,idle:128}, {limit:32,held:8,cap:8},
      {drop:32}, {drop:32,raw:true}, {drop:32,pp:true}, {drop:32,pp:true,raw:true}
    ];
    if (verify) cases.push({held:128}, {held:128,pp:true});
    if (process.argv.includes("--throughput-only")) cases.length=0;
    if (process.argv.includes("--wrk") || process.argv.includes("--throughput-only")) cases.push({bench:1024},{bench:1048576});
    for (const options of cases) await test(options);
  } finally {
    process.chdir(cwd);
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
main().catch(e => {console.error(e);process.exitCode=1;});
