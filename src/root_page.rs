use crate::config::{AuthProxyMode, MatrixRtcDelegation, ProxyProfile};
use crate::rewrite::PublicContext;
use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, Method, StatusCode};

const ROOT_PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Escapes untrusted text for safe insertion into HTML text nodes and quoted attributes.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the unified "Matrix Proxy Running" Web UI landing page for Matrix proxy profiles.
///
/// Security invariants:
/// - Never discloses internal upstream URLs, internal ports (`:8443`), outbound proxies, or IPs.
/// - Escapes all dynamic values (`public_url`, `profile.name`, `server_name`) to prevent XSS.
/// - Zero external assets (inline SVG favicon, pure CSS/JS) so opening `/` never hits third-party CDNs
///   or causes stray upstream `/favicon.ico` errors.
pub fn render_matrix_root_html(profile: &ProxyProfile, public: &PublicContext) -> String {
    let public_url = public.matrix_base_str.trim_end_matches('/');
    let public_host = public
        .matrix_base
        .host_str()
        .unwrap_or(public_url)
        .to_string();

    let safe_url = escape_html(public_url);
    let safe_host = escape_html(&public_host);
    let safe_profile = escape_html(&profile.name);
    let safe_version = escape_html(env!("CARGO_PKG_VERSION"));

    let server_name_display = match profile.upstream.upstream_matrix_server_name.as_deref() {
        Some(sn) if !sn.trim().is_empty() => format!("@user:{}", escape_html(sn.trim())),
        _ => safe_host.clone(),
    };

    let auth_mode_label = match profile.discovery.auth_proxy_mode {
        AuthProxyMode::Full => "OIDC 全链路代理 (Full)",
        AuthProxyMode::TokenOnly => "Token 后台代理 (Token-Only)",
        AuthProxyMode::Direct => "源站直连认证 (Direct)",
    };

    let rtc_label = match &profile.matrix_rtc {
        MatrixRtcDelegation::Delegate(_) => "已启用高速委派",
        MatrixRtcDelegation::Upstream => "继承上游配置",
        MatrixRtcDelegation::Disabled => "未启用",
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{safe_host} · Matrix Proxy 运行中</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0' stop-color='%2310b981'/%3E%3Cstop offset='1' stop-color='%233b82f6'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='64' height='64' rx='16' fill='url(%23g)'/%3E%3Cpath d='M18 16h6v4h-2v24h2v4h-6V16zm28 0v32h-6v-4h2V20h-2v-4h6zM25 25h5l2 8 2-8h5v14h-3.6v-8.8L33.5 39h-3l-1.9-8.8V39H25V25z' fill='%23fff'/%3E%3C/svg%3E">
<style>
:root{{--bg:#f4f7fb;--surface:#ffffff;--surface-2:#f8fafc;--border:#e2e8f0;--text:#0f172a;--muted:#475569;--ok:#059669;--ok-bg:rgba(16,185,129,.12);--ok-ring:rgba(16,185,129,.28);--accent:#2563eb;--accent-h:#1d4ed8;--warn:#d97706;--err:#dc2626;--shadow:0 20px 50px -24px rgba(15,23,42,.18)}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0b1120;--surface:#111827;--surface-2:#0f172a;--border:#1e293b;--text:#f1f5f9;--muted:#94a3b8;--ok:#34d399;--ok-bg:rgba(52,211,153,.14);--ok-ring:rgba(52,211,153,.32);--accent:#3b82f6;--accent-h:#60a5fa;--warn:#fbbf24;--err:#f87171;--shadow:0 24px 60px -24px rgba(0,0,0,.65)}}}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC","Noto Sans SC",sans-serif;background:radial-gradient(circle at 18% 0%,rgba(16,185,129,.12),transparent 42%),radial-gradient(circle at 85% 15%,rgba(59,130,246,.12),transparent 44%),var(--bg);color:var(--text);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px;line-height:1.55}}
.card{{width:100%;max-width:620px;background:var(--surface);border:1px solid var(--border);border-radius:20px;padding:28px;box-shadow:var(--shadow)}}
.head{{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
.brand{{display:flex;align-items:center;gap:12px}}
.logo{{width:42px;height:42px;border-radius:12px;background:linear-gradient(135deg,#10b981,#3b82f6);display:grid;place-items:center;color:#fff;font-weight:700;font-size:18px;letter-spacing:-.5px;flex:none}}
h1{{font-size:20px;font-weight:700;letter-spacing:-.02em}}
.sub{{font-size:13px;color:var(--muted)}}
.pill{{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:var(--ok-bg);color:var(--ok);font-size:13px;font-weight:600;border:1px solid var(--ok-ring)}}
.dot{{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 0 var(--ok-ring);animation:pulse 2s infinite}}
@keyframes pulse{{0%{{box-shadow:0 0 0 0 var(--ok-ring)}}70%{{box-shadow:0 0 0 8px transparent}}100%{{box-shadow:0 0 0 0 transparent}}}}
.url-box{{background:var(--surface-2);border:1px solid var(--border);border-radius:14px;padding:14px 16px;margin-bottom:18px}}
.label{{font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:8px}}
.url-row{{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}}
.url-text{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:15px;font-weight:600;word-break:break-all;color:var(--text)}}
.btn{{appearance:none;border:0;border-radius:10px;padding:8px 14px;font-size:13px;font-weight:600;cursor:pointer;background:var(--accent);color:#fff;transition:background .15s,transform .1s;white-space:nowrap}}
.btn:hover{{background:var(--accent-h)}}
.btn:active{{transform:scale(.98)}}
.btn-ghost{{background:transparent;color:var(--muted);border:1px solid var(--border);padding:5px 10px;font-size:12px}}
.btn-ghost:hover{{background:var(--surface-2);color:var(--text)}}
.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:18px}}
@media(max-width:520px){{.grid{{grid-template-columns:1fr}}}}
.item{{background:var(--surface-2);border:1px solid var(--border);border-radius:12px;padding:12px 14px}}
.k{{font-size:12px;color:var(--muted);margin-bottom:4px}}
.v{{font-size:14px;font-weight:600;word-break:break-word}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}}
.probe{{background:var(--surface-2);border:1px solid var(--border);border-radius:12px;padding:12px 14px;margin-bottom:18px}}
.probe-head{{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}}
.probe-list{{display:flex;flex-direction:column;gap:6px;font-size:13px}}
.probe-row{{display:flex;align-items:center;justify-content:space-between;gap:8px}}
.badge{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;font-weight:600;padding:2px 8px;border-radius:999px;background:var(--border);color:var(--muted)}}
.badge.ok{{background:var(--ok-bg);color:var(--ok)}}
.badge.err{{background:rgba(220,38,38,.12);color:var(--err)}}
.guide{{font-size:13px;color:var(--muted);padding:12px 14px;border-radius:12px;border:1px dashed var(--border);margin-bottom:16px}}
.guide strong{{color:var(--text)}}
.tags{{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px}}
.tag{{font-size:11px;font-weight:600;color:var(--muted);background:var(--surface-2);border:1px solid var(--border);padding:3px 9px;border-radius:999px}}
.foot{{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;font-size:12px;color:var(--muted);padding-top:12px;border-top:1px solid var(--border)}}
</style>
</head>
<body>
<main class="card">
  <header class="head">
    <div class="brand">
      <div class="logo" aria-hidden="true">[m]</div>
      <div>
        <h1>Matrix Proxy 已就绪</h1>
        <p class="sub">{safe_host}</p>
      </div>
    </div>
    <span class="pill"><span class="dot"></span>代理运行中</span>
  </header>

  <section class="url-box" aria-label="Matrix 代理地址">
    <div class="label">Homeserver 代理地址（客户端填入此地址）</div>
    <div class="url-row">
      <code class="url-text" id="hs-url">{safe_url}</code>
      <button type="button" class="btn" id="copy-btn">复制地址</button>
    </div>
  </section>

  <section class="grid" aria-label="代理节点信息">
    <div class="item"><div class="k">代理节点</div><div class="v mono">{safe_profile}</div></div>
    <div class="item"><div class="k">Matrix 账号域</div><div class="v mono">{server_name_display}</div></div>
    <div class="item"><div class="k">认证代理模式</div><div class="v">{auth_mode_label}</div></div>
    <div class="item"><div class="k">MatrixRTC 音视频</div><div class="v">{rtc_label}</div></div>
  </section>

  <section class="probe" aria-label="实时链路状态">
    <div class="probe-head">
      <span class="label" style="margin:0">实时端点连通性</span>
      <button type="button" class="btn btn-ghost" id="retest-btn">重新检测</button>
    </div>
    <div class="probe-list">
      <div class="probe-row">
        <span class="mono">/.well-known/matrix/client</span>
        <span class="badge" id="p-wk">检测中…</span>
      </div>
      <div class="probe-row">
        <span class="mono">/_matrix/client/versions</span>
        <span class="badge" id="p-ver">检测中…</span>
      </div>
    </div>
  </section>

  <section class="guide">
    <strong>客户端接入：</strong>打开 Element / Element X / Cinny / FluffyChat → 登录页点击「编辑服务器」→ 粘贴上方代理地址即可高速同步与安全登录。
  </section>

  <div class="tags" aria-label="能力特性">
    <span class="tag">HTTP/2 多路复用</span>
    <span class="tag">WebSocket</span>
    <span class="tag">OIDC / Sliding Sync</span>
    <span class="tag">E2EE 零缓冲透传</span>
  </div>

  <footer class="foot">
    <span>matrix-proxy v{safe_version}</span>
    <span>代理转发服务正常运行</span>
  </footer>
</main>
<script>
(function(){{
  var urlEl=document.getElementById('hs-url');
  var copyBtn=document.getElementById('copy-btn');
  var retestBtn=document.getElementById('retest-btn');
  var wkEl=document.getElementById('p-wk');
  var verEl=document.getElementById('p-ver');
  var hsUrl=urlEl?urlEl.textContent:'';
  function setCopied(){{
    copyBtn.textContent='已复制 ✓';
    setTimeout(function(){{copyBtn.textContent='复制地址';}},1800);
  }}
  copyBtn.addEventListener('click',function(){{
    if(navigator.clipboard&&navigator.clipboard.writeText){{
      navigator.clipboard.writeText(hsUrl).then(setCopied,fallbackCopy);
    }}else{{fallbackCopy();}}
  }});
  function fallbackCopy(){{
    var t=document.createElement('textarea');
    t.value=hsUrl;t.style.position='fixed';t.style.opacity='0';
    document.body.appendChild(t);t.select();
    try{{document.execCommand('copy');setCopied();}}catch(_e){{}}
    document.body.removeChild(t);
  }}
  function probe(path,el,fmt){{
    el.className='badge';el.textContent='检测中…';
    var t0=performance.now();
    fetch(path,{{cache:'no-store'}}).then(function(r){{
      var ms=Math.max(1,Math.round(performance.now()-t0));
      if(!r.ok)throw new Error('HTTP '+r.status);
      return r.json().then(function(d){{
        el.className='badge ok';
        el.textContent=fmt(d,ms);
      }});
    }}).catch(function(e){{
      el.className='badge err';
      el.textContent=e&&e.message?e.message:'不可达';
    }});
  }}
  function runProbes(){{
    probe('/.well-known/matrix/client',wkEl,function(_d,ms){{return '正常 · '+ms+' ms';}});
    probe('/_matrix/client/versions',verEl,function(d,ms){{
      var vs=d&&Array.isArray(d.versions)&&d.versions.length?d.versions[d.versions.length-1]:'OK';
      return vs+' · '+ms+' ms';
    }});
  }}
  retestBtn.addEventListener('click',runProbes);
  runProbes();
}})();
</script>
</body>
</html>
"##
    )
}

pub fn build_matrix_root_response(
    profile: &ProxyProfile,
    public: &PublicContext,
    method: &Method,
) -> Response<Body> {
    let html = render_matrix_root_html(profile, public);
    let len = html.len();
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(html)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )
        .header(http::header::CONTENT_LENGTH, len.to_string())
        .header(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache"),
        )
        .header(
            http::header::HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        )
        .header(
            http::header::HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        )
        .header(
            http::header::HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        )
        .header(
            http::header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(ROOT_PAGE_CSP),
        )
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn root_page_renders_public_info_without_leaking_upstream_origin() {
        let cfg: Config = toml::from_str(
            r#"
[[proxies]]
name = "r-main"
matrix_proxy_public_url = "https://rs.example.com"
upstream_matrix_server_url = "https://secret-origin.internal:8443"
upstream_matrix_auth_url = "https://secret-auth.internal:9443"
upstream_matrix_server_name = "example.org"
matrix_rtc_url = "https://rtc.example.org"
"#,
        )
        .unwrap();
        let runtime = cfg.into_runtime().unwrap();
        let profile = &runtime.listeners[0].profiles[0];
        let public = PublicContext::from_profile_static(profile).unwrap();
        let html = render_matrix_root_html(profile, &public);

        assert!(html.contains("https://rs.example.com"));
        assert!(html.contains("@user:example.org"));
        assert!(html.contains("r-main"));
        assert!(html.contains("代理运行中"));
        assert!(html.contains("已启用高速委派"));
        // Strict zero-leakage assertions:
        assert!(!html.contains("secret-origin.internal"));
        assert!(!html.contains("secret-auth.internal"));
        assert!(!html.contains("8443"));
        assert!(!html.contains("9443"));
    }

    #[test]
    fn html_escape_blocks_xss_payloads() {
        assert_eq!(
            escape_html(r#"<script>"alert('&')"</script>"#),
            "&lt;script&gt;&quot;alert(&#39;&amp;&#39;)&quot;&lt;/script&gt;"
        );
    }
}
