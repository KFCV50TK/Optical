//! Cloudflare Turnstile（旋转门）人机验证。
//!
//! 设计要点：
//! - 按 host 精确匹配：Turnstile 的 site key 绑定域名，天然不支持通配。
//! - 独立于规则引擎、优先级更高：命中受保护 host 且未通过，直接给挑战页，
//!   根本走不到 rules/proxy——所以"全局配置里不新增规则"。
//! - 通过后发签名 cookie（HMAC(secret, host+ts)），无状态、重启不丢。
//! - 验证必须服务端做：调 challenges.cloudflare.com/siteverify（跨域），secret 绝不下发。

use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const COOKIE_NAME: &str = "optical_turnstile";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TurnstileConfig {
    pub enabled: bool,
    /// 站点密钥（公开，写进挑战页）
    pub site_key: String,
    /// 密钥（保密，只用于服务端 siteverify 和 cookie 签名）
    pub secret_key: String,
    /// 受保护的 host（精确匹配，不支持通配），每个 host 带自己的绕过条件。
    /// 绕过是"某个 host 的例外"，不该泼到别的 host 上。
    pub hosts: Vec<ProtectedHost>,
    /// 通过后 cookie 有效期（秒），默认 24 小时
    pub cookie_ttl_secs: u64,
}

impl Default for TurnstileConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            site_key: String::new(),
            secret_key: String::new(),
            hosts: Vec::new(),
            cookie_ttl_secs: 86_400,
        }
    }
}

/// 一个受保护的 host 及其专属的绕过条件。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtectedHost {
    pub host: String,
    /// 只对这个 host 生效的绕过条件（别的 host 不受影响）
    pub bypass: Vec<BypassRule>,
}

impl Default for ProtectedHost {
    fn default() -> Self {
        Self { host: String::new(), bypass: Vec::new() }
    }
}

/// 一条绕过条件。match_mode 决定多条之间是 AND 还是 OR。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BypassRule {
    pub note: String,
    pub match_mode: crate::rules::MatchMode,
    pub matches: Vec<crate::rules::MatchRule>,
}

impl Default for BypassRule {
    fn default() -> Self {
        Self {
            note: String::new(),
            match_mode: crate::rules::MatchMode::All,
            matches: Vec::new(),
        }
    }
}

/// 请求是否命中某条绕过条件（命中就跳过旋转门）。
pub fn bypassed(cfg: &TurnstileConfig, host: &str, f: &crate::rules::ReqFacts<'_>) -> bool {
    // 只查这个 host 自己的绕过条件，天然不会影响别的 host
    let Some(entry) = cfg.hosts.iter().find(|h| h.host.trim().eq_ignore_ascii_case(host.trim())) else {
        return false;
    };
    entry.bypass.iter().any(|b| {
        if b.matches.is_empty() {
            return false;
        }
        match b.match_mode {
            crate::rules::MatchMode::All => b.matches.iter().all(|m| crate::rules::one_match(m, f)),
            crate::rules::MatchMode::Any => b.matches.iter().any(|m| crate::rules::one_match(m, f)),
        }
    })
}

/// 这个 host 是否需要过旋转门。
pub fn host_protected(cfg: &TurnstileConfig, host: &str) -> bool {
    cfg.enabled
        && !cfg.site_key.is_empty()
        && !cfg.secret_key.is_empty()
        && cfg
            .hosts
            .iter()
            .any(|h| h.host.trim().eq_ignore_ascii_case(host.trim()))
}

/// cookie 是否有效（签名 + 未过期）。
pub fn cookie_valid(cfg: &TurnstileConfig, host: &str, raw: &str, now_ms: i64) -> bool {
    let (ts_s, sig) = match raw.split_once('.') {
        Some(v) => v,
        None => return false,
    };
    let ts: i64 = match ts_s.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let ttl_ms = (cfg.cookie_ttl_secs as i64).saturating_mul(1000);
    if now_ms.saturating_sub(ts) > ttl_ms || now_ms < ts.saturating_sub(60_000) {
        return false;
    }
    sig == sign(cfg, host, ts)
}

fn sign(cfg: &TurnstileConfig, host: &str, ts: i64) -> String {
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = match Hmac::<Sha256>::new_from_slice(cfg.secret_key.as_bytes()) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(host.to_ascii_lowercase().as_bytes());
    mac.update(b":");
    mac.update(ts.to_string().as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// 生成通过后的 cookie 值（不含 Cookie 属性，调用方拼接）。
pub fn issue_cookie(cfg: &TurnstileConfig, host: &str, now_ms: i64) -> String {
    format!("{}.{}", now_ms, sign(cfg, host, now_ms))
}

/// 挑战页。token 验证成功后回原地址。
pub fn challenge_page(cfg: &TurnstileConfig, host: &str, next: &str) -> String {
    let next_json = serde_json::to_string(next).unwrap_or_else(|_| "\"/\"".into());
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>正在验证</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<style>
 :root{{color-scheme:light}}
 *{{box-sizing:border-box}}
 body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
   background:#f4f6f9;color:#1b222e;font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif}}
 .box{{background:#fff;border:1px solid #e6e9ef;border-radius:14px;padding:28px 30px;text-align:center;width:min(420px,92vw)}}
 h1{{margin:0 0 6px;font-size:16px}}
 p{{margin:0 0 18px;font-size:12.5px;color:#6b7280}}
 #msg{{margin-top:14px;font-size:12.5px;color:#e34d59;min-height:18px}}
</style></head>
<body>
 <div class="box">
   <h1>正在验证</h1>
   <p>{host} 已启用 Cloudflare 人机验证</p>
   <div class="cf-turnstile" data-sitekey="{site}" data-callback="__ok"></div>
   <div id="msg"></div>
 </div>
<script>
function __ok(token){{
  fetch("/__turnstile__", {{method:"POST", headers:{{"content-type":"application/json"}}, body:JSON.stringify({{token: token, next: {next}}})}})
    .then(function(r){{ return r.json(); }})
    .then(function(j){{
      if (j && j.ok) {{ location.replace(j.next || {next}); }}
      else {{ document.getElementById("msg").textContent = "验证未通过，请重试"; }}
    }})
    .catch(function(){{ document.getElementById("msg").textContent = "网络错误，请重试"; }});
}}
</script>
</body></html>"#,
        host = html_escape(host),
        site = html_escape(&cfg.site_key),
        next = next_json,
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// 服务端调 siteverify 验证 token。
pub async fn verify(cfg: &TurnstileConfig, token: &str, remote_ip: &str) -> bool {
    let body = format!(
        "secret={}&response={}&remoteip={}",
        urlenc(&cfg.secret_key),
        urlenc(token),
        urlenc(remote_ip)
    );
    match post_form("https://challenges.cloudflare.com/turnstile/v0/siteverify", &body).await {
        Ok(text) => text.contains("\"success\":true") || text.contains("\"success\": true"),
        Err(e) => {
            tracing::warn!(error = %e, "turnstile siteverify 失败");
            false
        }
    }
}

fn urlenc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn post_form(url: &str, body: &str) -> anyhow::Result<String> {
    use http_body_util::{BodyExt, Full};
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;

    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Full<bytes::Bytes>> = Client::builder(TokioExecutor::new()).build(https);

    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Full::new(bytes::Bytes::from(body.to_string())))?;

    let resp = tokio::time::timeout(Duration::from_secs(8), client.request(req))
        .await
        .map_err(|_| anyhow::anyhow!("siteverify 超时"))??;
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> TurnstileConfig {
        TurnstileConfig {
            enabled: true,
            site_key: "site".into(),
            secret_key: "secret".into(),
            hosts: vec![ProtectedHost { host: "status.zakoflare.com".into(), bypass: Vec::new() }],
            cookie_ttl_secs: 3600,
        }
    }

    #[test]
    fn host_match_is_exact_and_case_insensitive() {
        let c = cfg();
        assert!(host_protected(&c, "status.zakoflare.com"));
        assert!(host_protected(&c, "STATUS.zakoflare.com"));
        // 不支持通配：别的 host（哪怕是子域）都不保护
        assert!(!host_protected(&c, "a.status.zakoflare.com"));
        assert!(!host_protected(&c, "zakoflare.com"));
    }

    #[test]
    fn cookie_sign_and_expiry() {
        let c = cfg();
        let now = 1_700_000_000_000i64;
        let v = issue_cookie(&c, "status.zakoflare.com", now);
        assert!(cookie_valid(&c, "status.zakoflare.com", &v, now + 1000));
        // 过期
        assert!(!cookie_valid(&c, "status.zakoflare.com", &v, now + 3600_000 + 1));
        // 换 host 签名不符
        assert!(!cookie_valid(&c, "evil.com", &v, now + 1000));
        // 篡改时间戳
        assert!(!cookie_valid(&c, "status.zakoflare.com", &format!("{}x.{}", now, v.split('.').nth(1).unwrap()), now));
    }
}
