use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, Method, StatusCode};

const ROOT_PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'";

/// Pure-CSS animated cartoon illustration page for the root `/` endpoint.
///
/// Strictly contains NO words referencing proxy/Matrix/services, NO dynamic profile/origin data,
/// NO version numbers, NO external requests, and NO JavaScript.
const CARTOON_ROOT_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>~</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='12' fill='%23fef3c7' stroke='%23334155' stroke-width='2.5'/%3E%3Ccircle cx='12' cy='15' r='1.8' fill='%23334155'/%3E%3Ccircle cx='20' cy='15' r='1.8' fill='%23334155'/%3E%3Cpath d='M13 19q3 2.5 6 0' fill='none' stroke='%23334155' stroke-width='2' stroke-linecap='round'/%3E%3C/svg%3E">
<style>
:root{--bg1:#eef6ff;--bg2:#fef9ef;--fur:#ffffff;--ink:#334155;--blush:#fda4af;--nose:#fb7185;--star1:#f59e0b;--star2:#38bdf8;--star3:#f472b6;--sh:rgba(51,65,85,.12)}
@media(prefers-color-scheme:dark){:root{--bg1:#0f172a;--bg2:#1e1b4b;--fur:#f8fafc;--ink:#1e293b;--blush:#fda4af;--nose:#fb7185;--star1:#fbbf24;--star2:#38bdf8;--star3:#f472b6;--sh:rgba(0,0,0,.38)}}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 50% 38%,var(--bg2),var(--bg1) 70%);overflow:hidden}
svg{width:min(260px,68vw);height:auto;display:block;user-select:none}
.bob{animation:bob 3.2s ease-in-out infinite}
.sh{transform-box:fill-box;transform-origin:center;animation:sh 3.2s ease-in-out infinite}
.eyes{transform-box:fill-box;transform-origin:center;animation:blink 4.2s ease-in-out infinite}
.paw{transform-box:fill-box;transform-origin:80% 78%;animation:wave 1.9s ease-in-out infinite}
.tail{transform-box:fill-box;transform-origin:12% 88%;animation:wag 2.4s ease-in-out infinite}
.ear-l{transform-box:fill-box;transform-origin:75% 85%;animation:ear 5.5s ease-in-out infinite}
.s1{transform-box:fill-box;transform-origin:center;animation:tw 2.6s ease-in-out infinite}
.s2{transform-box:fill-box;transform-origin:center;animation:tw 3.1s ease-in-out .8s infinite}
.s3{transform-box:fill-box;transform-origin:center;animation:tw 2.8s ease-in-out 1.5s infinite}
@keyframes bob{0%,100%{transform:translateY(0)}50%{transform:translateY(-11px)}}
@keyframes sh{0%,100%{transform:scaleX(1);opacity:.9}50%{transform:scaleX(.82);opacity:.55}}
@keyframes blink{0%,44%,48%,94%,100%{transform:scaleY(1)}46%,96%{transform:scaleY(.08)}}
@keyframes wave{0%,100%{transform:rotate(0deg)}25%{transform:rotate(-16deg)}50%{transform:rotate(6deg)}75%{transform:rotate(-12deg)}}
@keyframes wag{0%,100%{transform:rotate(0deg)}50%{transform:rotate(12deg)}}
@keyframes ear{0%,86%,100%{transform:rotate(0deg)}90%{transform:rotate(-8deg)}94%{transform:rotate(2deg)}}
@keyframes tw{0%,100%{transform:scale(.75) rotate(0deg);opacity:.45}50%{transform:scale(1.18) rotate(22deg);opacity:1}}
@media(prefers-reduced-motion:reduce){.bob,.sh,.eyes,.paw,.tail,.ear-l,.s1,.s2,.s3{animation:none}}
</style>
</head>
<body>
<svg viewBox="0 0 240 240" role="img" aria-label="~" xmlns="http://www.w3.org/2000/svg">
  <ellipse class="sh" cx="120" cy="204" rx="46" ry="8.5" fill="var(--sh)"/>
  <path class="s1" d="M44 58l3.2 7.8L55 69l-7.8 3.2L44 80l-3.2-7.8L33 69l7.8-3.2z" fill="var(--star1)"/>
  <path class="s2" d="M196 48l2.6 6.4 6.4 2.6-6.4 2.6-2.6 6.4-2.6-6.4-6.4-2.6 6.4-2.6z" fill="var(--star2)"/>
  <path class="s3" d="M198 154l2.2 5.3 5.3 2.2-5.3 2.2-2.2 5.3-2.2-5.3-5.3-2.2 5.3-2.2z" fill="var(--star3)"/>
  <g class="bob">
    <path class="tail" d="M164 156c24-4 32-24 22-36-7-8-18-3-16 6" fill="none" stroke="var(--fur)" stroke-width="14" stroke-linecap="round"/>
    <path class="tail" d="M164 156c24-4 32-24 22-36-7-8-18-3-16 6" fill="none" stroke="var(--ink)" stroke-width="3.5" stroke-linecap="round"/>
    <g class="ear-l">
      <path d="M74 96L64 52c-1-6 5-10 10-7l32 22z" fill="var(--fur)" stroke="var(--ink)" stroke-width="3.5" stroke-linejoin="round"/>
      <path d="M77 86l-6-26 22 15z" fill="var(--blush)" opacity=".8"/>
    </g>
    <g>
      <path d="M166 96l10-44c1-6-5-10-10-7l-32 22z" fill="var(--fur)" stroke="var(--ink)" stroke-width="3.5" stroke-linejoin="round"/>
      <path d="M163 86l6-26-22 15z" fill="var(--blush)" opacity=".8"/>
    </g>
    <rect x="62" y="66" width="116" height="114" rx="54" fill="var(--fur)" stroke="var(--ink)" stroke-width="3.5"/>
    <g class="eyes">
      <circle cx="96" cy="114" r="7.2" fill="var(--ink)"/>
      <circle cx="93.5" cy="111.5" r="2.4" fill="#fff"/>
      <circle cx="144" cy="114" r="7.2" fill="var(--ink)"/>
      <circle cx="141.5" cy="111.5" r="2.4" fill="#fff"/>
    </g>
    <ellipse cx="79" cy="127" rx="9" ry="5" fill="var(--blush)" opacity=".7"/>
    <ellipse cx="161" cy="127" rx="9" ry="5" fill="var(--blush)" opacity=".7"/>
    <ellipse cx="120" cy="122" rx="3.4" ry="2.3" fill="var(--nose)"/>
    <path d="M111 127q4.5 6 9 0 4.5 6 9 0" fill="none" stroke="var(--ink)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M51 117l15 2M51 127l15-1M189 117l-15 2M189 127l-15-1" stroke="var(--ink)" stroke-width="2.4" stroke-linecap="round" opacity=".55"/>
    <g class="paw">
      <rect x="48" y="130" width="23" height="32" rx="11.5" transform="rotate(-24 60 146)" fill="var(--fur)" stroke="var(--ink)" stroke-width="3.5"/>
      <circle cx="56" cy="143" r="3.4" fill="var(--blush)" opacity=".85"/>
      <circle cx="52" cy="136" r="1.7" fill="var(--blush)" opacity=".85"/>
      <circle cx="58" cy="135" r="1.7" fill="var(--blush)" opacity=".85"/>
    </g>
    <ellipse cx="146" cy="158" rx="13" ry="10" fill="var(--fur)" stroke="var(--ink)" stroke-width="3.5"/>
    <ellipse cx="146" cy="159" rx="4.5" ry="3.2" fill="var(--blush)" opacity=".8"/>
  </g>
</svg>
</body>
</html>
"##;

pub fn build_matrix_root_response(method: &Method) -> Response<Body> {
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(CARTOON_ROOT_HTML)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )
        .header(
            http::header::CONTENT_LENGTH,
            CARTOON_ROOT_HTML.len().to_string(),
        )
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
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn root_page_is_animated_cartoon_svg_with_zero_proxy_or_matrix_wording() {
        let resp = build_matrix_root_response(&Method::GET);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&bytes).unwrap();
        let lower = html.to_ascii_lowercase();

        assert!(html.contains("<svg"));
        assert!(html.contains("@keyframes"));
        // Strict zero-disclosure invariants: no proxy/matrix/server wording, no version, no JS.
        for forbidden in [
            "matrix",
            "proxy",
            "代理",
            "tuwunel",
            "synapse",
            "well-known",
            "<script",
            env!("CARGO_PKG_VERSION"),
        ] {
            assert!(
                !lower.contains(&forbidden.to_ascii_lowercase()),
                "root page must not contain forbidden substring '{forbidden}'"
            );
        }

        let head = build_matrix_root_response(&Method::HEAD);
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            head.headers().get(http::header::CONTENT_LENGTH).unwrap(),
            &bytes.len().to_string()
        );
        assert!(
            head.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }
}
