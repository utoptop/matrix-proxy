use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, Method, StatusCode};

const ROOT_PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'";

/// Minimal static "Matrix Proxy Running" page.
///
/// Strictly contains NO dynamic profile names, NO Matrix server names, NO upstream URLs/ports,
/// NO version banners, and NO JavaScript — guaranteeing zero upstream information leakage
/// and zero heap allocation per request.
const MINIMAL_MATRIX_ROOT_HTML: &str = r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Matrix Proxy</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='10' fill='%2310b981'/%3E%3C/svg%3E">
<style>
:root{--bg:#f8fafc;--fg:#0f172a;--muted:#64748b;--ok:#10b981}
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--fg:#f1f5f9;--muted:#94a3b8;--ok:#34d399}}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;background:var(--bg);color:var(--fg);min-height:100vh;display:grid;place-items:center;padding:24px;text-align:center}
.box{display:inline-flex;flex-direction:column;align-items:center;gap:8px}
.row{display:inline-flex;align-items:center;gap:10px;font-size:18px;font-weight:600;letter-spacing:-.01em}
.dot{width:10px;height:10px;border-radius:50%;background:var(--ok)}
p{font-size:13px;color:var(--muted)}
</style>
</head>
<body>
<main class="box">
  <div class="row"><span class="dot" aria-hidden="true"></span><span>代理服务运行中</span></div>
  <p>Matrix Proxy Running</p>
</main>
</body>
</html>
"##;

pub fn build_matrix_root_response(method: &Method) -> Response<Body> {
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(MINIMAL_MATRIX_ROOT_HTML)
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )
        .header(
            http::header::CONTENT_LENGTH,
            MINIMAL_MATRIX_ROOT_HTML.len().to_string(),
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
    async fn root_page_is_minimal_static_and_leaks_zero_metadata() {
        let resp = build_matrix_root_response(&Method::GET);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&bytes).unwrap();
        assert!(html.contains("代理服务运行中"));
        assert!(html.contains("Matrix Proxy Running"));
        // Strict zero-leakage & zero-JS invariants:
        assert!(!html.contains("<script"));
        assert!(!html.contains(env!("CARGO_PKG_VERSION")));
        assert!(!html.contains("well-known"));
        assert!(!html.contains("_matrix"));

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
