use crate::{Result, ServiceError as E};
use lettre::{
    message::{Mailbox, MultiPart, SinglePart},
    transport::smtp::authentication::Credentials,
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SmtpMode {
    Tls,
    Starttls,
    LocalCapture,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub from: String,
    pub mode: SmtpMode,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationPrefs {
    pub new_application: bool,
    pub approval: bool,
    pub decline: bool,
    pub renewal: bool,
    pub expiry: bool,
    pub email_verification: bool,
    pub password_reset: bool,
    pub include_initial_password: bool,
}
impl Default for NotificationPrefs {
    fn default() -> Self {
        Self {
            new_application: true,
            approval: true,
            decline: true,
            renewal: true,
            expiry: true,
            email_verification: true,
            password_reset: true,
            include_initial_password: true,
        }
    }
}
/// Borrowed only; never serialize/debug a template or copy it into an ordinary queue.
pub enum Template<'a> {
    NewApplication {
        url: &'a str,
    },
    InitialApproval {
        username: &'a str,
        initial_password: &'a str,
        login_url: &'a str,
    },
    Decline {
        reason: &'a str,
        url: &'a str,
    },
    Renewal {
        accepted: bool,
        expires_on: &'a str,
        url: &'a str,
    },
    Expiry {
        expires_on: &'a str,
        url: &'a str,
    },
    InviteLink { url: &'a str },
    VerifyEmail {
        url: &'a str,
    },
    ResetPassword {
        url: &'a str,
    },
    Test,
}
fn esc(x: &str) -> String {
    x.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn render_detail(value: &str) -> String {
    esc(value)
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "<br>")
}
fn link(raw: &str) -> Result<Url> {
    let u = Url::parse(raw).map_err(|_| E::Address)?;
    let host = u.host_str().ok_or(E::Address)?;
    if !(u.scheme() == "https"
        || u.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "[::1]"))
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err(E::Address);
    }
    Ok(u)
}
struct Content<'a> {
    title: &'static str,
    body: &'static str,
    rows: Vec<(&'static str, &'a str)>,
    link: Option<(&'static str, Url)>,
}
fn render<'a>(p: &NotificationPrefs, t: Template<'a>) -> Result<Content<'a>> {
    use Template::*;
    let (enabled, title, body, rows, cta) = match t {
        NewApplication { url } => (
            p.new_application,
            "有一条新的账号申请",
            "请进入管理面板查看和处理。",
            vec![],
            Some(("查看申请", url)),
        ),
        InitialApproval {
            username,
            initial_password,
            login_url,
        } => {
            let mut v = vec![("用户名", username)];
            if p.include_initial_password {
                v.push(("初始密码", initial_password))
            }
            (
                p.approval,
                "你的实验室账号已开通",
                "请通过下面的入口登录；不要转发本邮件。",
                v,
                Some(("登录成员面板", login_url)),
            )
        }
        Decline { reason, url } => (
            p.decline,
            "申请审批结果",
            "本次申请未获批准。",
            vec![("说明", reason)],
            Some(("查看申请", url)),
        ),
        Renewal {
            accepted,
            expires_on,
            url,
        } => (
            p.renewal,
            "账号延期审批结果",
            if accepted {
                "你的延期申请已通过。"
            } else {
                "本次延期申请未获批准。"
            },
            vec![("当前到期日", expires_on)],
            Some(("查看详情", url)),
        ),
        Expiry { expires_on, url } => (
            p.expiry,
            "实验室账号即将到期",
            "如仍需使用，请在面板提交延期申请。",
            vec![("当前到期日", expires_on)],
            Some(("申请延期", url)),
        ),
        InviteLink { url } => (
            true,
            "申请账号，请验证邮箱",
            "请在 24 小时内打开链接并填写申请。邀请到期或撤销后，链接将失效。",
            vec![],
            Some(("验证邮箱并填写申请", url)),
        ),
        VerifyEmail { url } => (
            p.email_verification,
            "验证你的邮箱",
            "请在 24 小时内确认邮箱。如非本人操作，请忽略此邮件。",
            vec![],
            Some(("验证邮箱", url)),
        ),
        ResetPassword { url } => (
            p.password_reset,
            "重置你的密码",
            "如非本人申请，请忽略。链接仅能使用一次。",
            vec![],
            Some(("重置密码", url)),
        ),
        Test => (
            true,
            "SMTP 测试成功",
            "这是一封实验室资源管理系统的测试邮件。",
            vec![],
            None,
        ),
    };
    if !enabled {
        return Err(E::Disabled);
    }
    let cta = cta.map(|(k, x)| link(x).map(|u| (k, u))).transpose()?;
    Ok(Content {
        title,
        body,
        rows,
        link: cta,
    })
}
fn envelope(from: &str, to: &str, c: Content<'_>) -> Result<Message> {
    if to.contains(['\r', '\n', ',', ';', '<', '>']) || from.contains(['\r', '\n']) {
        return Err(E::Address);
    }
    let to = Mailbox::new(None, to.parse().map_err(|_| E::Address)?);
    let from: Mailbox = from.parse().map_err(|_| E::Address)?;
    let mut plain = zeroize::Zeroizing::new(format!("{}\n\n{}\n", c.title, c.body));
    let mut html = zeroize::Zeroizing::new(format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark"><title>{}</title><style>@media(max-width:560px){{.lab-wrap{{padding:12px !important}} .lab-card{{padding:20px !important}}}} @media(prefers-color-scheme:dark){{.lab-mail{{background:#12231f !important;color:#e5f2ef !important}} .lab-card{{background:#1b302b !important;border-color:#415f56 !important}} .lab-brand{{color:#9ddbd0 !important}}.lab-cta{{background:#91dfc8 !important;color:#102821 !important}}}}</style></head><body class="lab-mail" style="margin:0;background:#eff5f4;color:#193630;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;font-size:16px;line-height:1.55;-webkit-text-size-adjust:100%"><div class="lab-wrap" style="min-width:0;padding:26px 16px"><main class="lab-card" style="box-sizing:border-box;width:100%;max-width:540px;margin:0 auto;background:#ffffff;padding:28px;border:1px solid #d8e6e2;border-radius:12px;overflow-wrap:anywhere"><p class="lab-brand" style="margin:0 0 12px;color:#22695c;font-size:14px">实验室 · 资源管理</p><h1 style="margin:0 0 12px;font-size:22px;line-height:1.35">{}</h1><p style="margin:0 0 16px">{}</p>"#,
        c.title, c.title, c.body
    ));
    for (label, value) in c.rows {
        plain.push_str(&format!("{label}：{value}\n"));
        html.push_str(&format!("<p><strong>{label}</strong><br><span style=\"font-family:monospace;overflow-wrap:anywhere\">{}</span></p>",render_detail(value)));
    }
    if let Some((label, url)) = c.link {
        plain.push_str(&format!("\n{label}：{url}\n"));
        html.push_str(&format!("<a class=\"lab-cta\" style=\"display:inline-block;background:#176552;color:white;padding:10px 16px;border-radius:8px\" href=\"{}\">{label}</a>",esc(url.as_str())));
    }
    html.push_str("</main></div></body></html>");
    Message::builder()
        .from(from)
        .to(to)
        .subject(c.title)
        .multipart(
            MultiPart::alternative()
                .singlepart(SinglePart::plain(plain.to_string()))
                .singlepart(SinglePart::html(html.to_string())),
        )
        .map_err(|_| E::Address)
}
pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: String,
}
impl Mailer {
    pub fn new(cfg: &SmtpConfig) -> Result<Self> {
        if cfg.port == 0
            || cfg.host.trim() != cfg.host
            || cfg.host.is_empty()
            || cfg.host.contains(['/', ':', '@', ' ', '\n', '\r'])
        {
            return Err(E::Config);
        }
        let _: Mailbox = cfg.from.parse().map_err(|_| E::Config)?;
        let mut builder = match cfg.mode {
            SmtpMode::Tls => {
                AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host).map_err(|_| E::Config)?
            }
            SmtpMode::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)
                .map_err(|_| E::Config)?,
            // Isolated local Mailpit/Airgap capture only, never as fallback when TLS fails.
            SmtpMode::LocalCapture
                if matches!(cfg.host.as_str(), "localhost" | "127.0.0.1" | "mailpit")
                    && cfg.username.is_none()
                    && cfg.password.is_none() =>
            {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host)
            }
            SmtpMode::LocalCapture => return Err(E::Config),
        };
        match (&cfg.username, &cfg.password) {
            (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => {
                builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
            }
            (None, None) => (),
            _ => return Err(E::Config),
        }
        Ok(Self {
            transport: builder
                .port(cfg.port)
                .timeout(Some(Duration::from_secs(12)))
                .build(),
            from: cfg.from.clone(),
        })
    }
    pub async fn send(
        &self,
        prefs: &NotificationPrefs,
        template: Template<'_>,
        to: &str,
    ) -> Result<()> {
        let msg = envelope(&self.from, to, render(prefs, template)?)?;
        tokio::time::timeout(Duration::from_secs(20), self.transport.send(msg))
            .await
            .map_err(|_| E::Delivery)?
            .map_err(|_| E::Delivery)?;
        Ok(())
    }
}
/// For low-frequency setup/test requests. Reuse Mailer in a service for connection pooling.
pub async fn send_mail(
    cfg: &SmtpConfig,
    prefs: &NotificationPrefs,
    template: Template<'_>,
    to: &str,
) -> Result<()> {
    Mailer::new(cfg)?.send(prefs, template, to).await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_and_escape() {
        let p = NotificationPrefs {
            approval: false,
            ..Default::default()
        };
        assert!(matches!(
            render(
                &p,
                Template::InitialApproval {
                    username: "name",
                    initial_password: "sample-only",
                    login_url: "https://example.invalid"
                }
            ),
            Err(E::Disabled)
        ));
        assert_eq!(esc("<test&\"'>"), "&lt;test&amp;&quot;&#39;&gt;");
        assert!(link("javascript:alert(1)").is_err());
        assert!(link("http://example.invalid/").is_err());
    }
    /// Parse the native builder's emitted MIME and decode each transfer
    /// encoding. Never create an SMTP client or read test credentials.
    fn decoded_fixture_multipart(t: Template<'_>) -> (String, String) {
        let c = render(&Default::default(), t).unwrap();
        let subject = c.title;
        let bytes = envelope("sender@example.invalid", "recipient@example.invalid", c)
            .unwrap()
            .formatted();
        let parsed = mailparse::parse_mail(&bytes).expect("valid synthetic MIME");
        assert_eq!(
            mailparse::MailHeaderMap::get_first_value(parsed.headers.as_slice(), "Subject").as_deref(),
            Some(subject)
        );
        assert_eq!(parsed.ctype.mimetype, "multipart/alternative");
        assert_eq!(parsed.subparts.len(), 2);
        assert_eq!(parsed.subparts[0].ctype.mimetype, "text/plain");
        assert_eq!(parsed.subparts[1].ctype.mimetype, "text/html");
        (
            parsed.subparts[0].get_body().unwrap().replace("\r\n", "\n"),
            parsed.subparts[1].get_body().unwrap(),
        )
    }

    #[test]
    fn mail_multipart_decline_preserves_visual_lines_and_literal_text() {
        let reason = "资料需补充\r\n<导师> & 材料\n第二项";
        let (plain, html) = decoded_fixture_multipart(Template::Decline {
            reason,
            url: "https://example.invalid/#applications",
        });
        // SMTP canonicalizes the wire newline to CRLF; compare logical plain
        // lines, not transfer-encoded bytes or incidental header folding.
        assert_eq!(
            plain.trim_end_matches('\n'),
            "申请审批结果\n\n本次申请未获批准。\n说明：资料需补充\n<导师> & 材料\n第二项\n\n查看申请：https://example.invalid/#applications"
        );
        assert!(html.contains("资料需补充<br>&lt;导师&gt; &amp; 材料<br>第二项"));
        assert!(!html.contains("<导师>"));
        assert!(!plain.contains("<br>"));
        // Optional single artifact contains only the fixed, synthetic HTML
        // above. A native runner can load it in Chromium via a local file.
        if let Some(path) = std::env::var_os("LAB_FIXTURE_DECLINE_HTML") {
            use std::io::Write;
            std::fs::OpenOptions::new().create_new(true).write(true)
                .open(path).expect("new fixture output").write_all(html.as_bytes())
                .expect("write only synthetic fixture HTML");
        }
    }

    #[test]
    fn mail_multipart_all_templates_keep_exact_safe_link_in_both_parts() {
        let target = "https://example.invalid/portal?case=synthetic&mode=fixture#sample";
        for case in [
            Template::NewApplication { url: target },
            Template::InitialApproval {
                username: "synthetic", initial_password: "sample-only", login_url: target,
            },
            Template::Decline { reason: "sample-only", url: target },
            Template::Renewal { accepted: true, expires_on: "2028-01-01", url: target },
            Template::Renewal { accepted: false, expires_on: "2028-01-01", url: target },
            Template::Expiry { expires_on: "2028-01-01", url: target },
            Template::InviteLink { url: target },
            Template::VerifyEmail { url: target },
            Template::ResetPassword { url: target },
        ] {
            let (plain, html) = decoded_fixture_multipart(case);
            assert_eq!(plain.matches(target).count(), 1);
            assert_eq!(html.matches(&format!("href=\"{}\"", esc(target))).count(), 1);
            assert!(!html.contains(target), "HTML attribute must escape ampersand");
        }
        let (plain, html) = decoded_fixture_multipart(Template::Test);
        assert!(plain.contains("SMTP 测试成功"));
        assert!(!html.contains("href="), "Transport-only test has no CTA");
    }


    // Emit only fixed synthetic MIME renderings for local browser inspection.
    #[test]
    fn mail_multipart_synthetic_visual_matrix() {
        let url = "https://example.invalid/synthetic?mode=fixture&source=look#cta";
        let long_reason = format!(
            "资料需补充\r\n<导师> & 材料\n{}{}",
            "较长中文说明。".repeat(20),
            "LongUnbrokenSynthetic".repeat(13)
        );
        let fixtures = [
            ("new", Template::NewApplication { url }),
            ("approval", Template::InitialApproval {
                username: "合成示例", initial_password: "not-a-real-password", login_url: url,
            }),
            ("decline", Template::Decline { reason: &long_reason, url }),
            ("renewal-ok", Template::Renewal { accepted: true, expires_on: "2028-01-01", url }),
            ("renewal-no", Template::Renewal { accepted: false, expires_on: "2028-01-01", url }),
            ("expiry", Template::Expiry { expires_on: "2028-01-01", url }),
            ("invite", Template::InviteLink { url }),
            ("verify", Template::VerifyEmail { url }),
            ("reset", Template::ResetPassword { url }),
            ("transport", Template::Test),
        ];
        let output = std::env::var_os("LAB_FIXTURE_MAIL_MATRIX").map(std::path::PathBuf::from);
        for (name, template) in fixtures {
            let (plain, html) = decoded_fixture_multipart(template);
            assert!(html.contains(r#"content="light dark""#));
            assert!(html.contains("prefers-color-scheme:dark"));
            assert!(!plain.contains("prefers-color-scheme"));
            if name == "decline" {
                assert!(plain.contains("说明：资料需补充\n<导师> & 材料"));
                assert!(html.contains("资料需补充<br>&lt;导师&gt; &amp; 材料<br>"));
                assert!(!html.contains("<导师>"));
            }
            if let Some(dir) = &output {
                use std::io::Write as _;
                for (suffix, body) in [("txt", plain), ("html", html)] {
                    std::fs::OpenOptions::new().create_new(true).write(true)
                        .open(dir.join(format!("{name}.{suffix}"))).expect("new fixture output")
                        .write_all(body.as_bytes()).expect("write synthetic fixture only");
                }
            }
        }
    }

    #[test]
    fn secrets_only_in_initial_approval() {
        let p = NotificationPrefs {
            include_initial_password: false,
            ..Default::default()
        };
        let msg = render(
            &p,
            Template::InitialApproval {
                username: "synthetic",
                initial_password: "sample-only",
                login_url: "https://example.invalid/",
            },
        )
        .unwrap();
        assert_eq!(msg.rows, vec![("用户名", "synthetic")]);
        let m = render(
            &Default::default(),
            Template::Renewal {
                accepted: true,
                expires_on: "2028-01-01",
                url: "https://example.invalid/",
            },
        )
        .unwrap();
        assert_eq!(m.rows.len(), 1);
    }
}
