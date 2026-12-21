use crate::core::*;
use axum::{
    extract::{Request, State},
    middleware::{self, Next},
    response::{IntoResponse,Response},
    Router,
};
#[cfg(feature = "services")]
async fn session_extension(State(s): State<App>, mut req: Request, next: Next) -> Response {
    let account = if req.uri().path().ends_with("/me/email") {
        session_actor(&s, req.headers()).await.and_then(|(id,role,_,password_pending)| if password_pending {Err(crate::password_policy::required_error())} else {Ok((id,role))})
    } else { actor(&s,req.headers()).await };
    match account {
        Ok((id,role)) => { req.extensions_mut().insert(lab_services::api::Actor {user_id:id,is_admin:role=="admin"}); }
        Err(e) if e.1=="password_change_required" && !["/auth/verify-email","/auth/forgot-password","/auth/reset-password","/public/mail-capabilities"].iter().any(|p|req.uri().path().ends_with(*p)) => return e.into_response(),
        _ => {} // Existing public recovery endpoints remain anonymous and independently verified.
    }
    next.run(req).await
}
pub fn routes(s: &App) -> Router {
    #[cfg(feature = "services")]
    {
        lab_services::api::router(s.svc.clone())
            .layer(middleware::from_fn_with_state(s.clone(), session_extension))
    }
    #[cfg(not(feature = "services"))]
    {
        let _ = s;
        Router::new()
    }
}
pub async fn initial_mail(s: &App, id: i64, uid: i64, pw: &str) -> &'static str {
    #[cfg(feature = "services")]
    {
        match lab_services::api::initial_after_approval(&s.svc, id, uid, pw).await {
            Ok(()) => "submitted",
            Err(lab_services::ServiceError::Disabled) => "disabled",
            Err(_) => "requires_attention",
        }
    }
    #[cfg(not(feature = "services"))]
    {
        let _ = (s, id, uid, pw);
        "disabled"
    }
}

pub async fn notify(s: &App, id: i64, decision: bool) {
    #[cfg(feature = "services")]
    {
        use lab_services::api::{notification_event, MailEvent};
        let ev = if decision {
            MailEvent::Decision { application_id: id }
        } else {
            MailEvent::Application { application_id: id }
        };
        if notification_event(&s.svc, ev).await.is_err() {
            eprintln!("Notification job requires attention")
        }
    }
    #[cfg(not(feature = "services"))]
    {
        let _ = (s, id, decision);
    }
}
