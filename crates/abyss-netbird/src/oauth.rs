//! Browser PKCE for the Management-hosted identity provider.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use tokio::{net::TcpListener, sync::oneshot, time::timeout};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    Event,
    Failure::{self, Sso},
    Result, emit,
    wire::Provider,
};

const CALLBACK: &str = "http://localhost:53000/";

#[derive(Debug, PartialEq, Eq)]
enum LoginFlag {
    PromptLogin,
    MaxAgeZero,
    None,
}

impl TryFrom<u32> for LoginFlag {
    type Error = Failure;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            0 => Ok(Self::PromptLogin),
            1 => Ok(Self::MaxAgeZero),
            2 => Ok(Self::None),
            _ => Err(Sso),
        }
    }
}

impl Provider {
    fn login_flag(&self) -> Result<LoginFlag> {
        if self.disable_prompt {
            Ok(LoginFlag::None)
        } else {
            LoginFlag::try_from(self.login_flag)
        }
    }
}

#[derive(Deserialize)]
struct Tokens {
    access_token: Option<String>,
    id_token: Option<String>,
}

fn random_string() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn provider_endpoint(endpoint: &str, origin: &str) -> Result<Url> {
    let url = Url::parse(endpoint).map_err(|_| Sso)?;
    if url.origin() != Url::parse(origin).map_err(|_| Sso)?.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Sso);
    }
    Ok(url)
}

pub async fn login(provider: &Provider, origin: &str) -> Result<String> {
    if !provider.redirects.iter().any(|uri| uri == CALLBACK) || provider.client.is_empty() {
        return Err(Sso);
    }
    let mut authorization = provider_endpoint(&provider.authorization, origin)?;
    let token = provider_endpoint(&provider.token, origin)?;
    let verifier = Zeroizing::new(random_string());
    let state = random_string();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    authorization.query_pairs_mut().extend_pairs([
        ("client_id", provider.client.as_str()),
        ("redirect_uri", CALLBACK),
        ("response_type", "code"),
        ("scope", &provider.scope),
        ("state", &state),
        ("audience", &provider.audience),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    match provider.login_flag()? {
        LoginFlag::PromptLogin => {
            authorization
                .query_pairs_mut()
                .append_pair("prompt", "login");
        }
        LoginFlag::MaxAgeZero => {
            authorization.query_pairs_mut().append_pair("max_age", "0");
        }
        LoginFlag::None => {}
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 53000))
        .await
        .map_err(|_| Failure::Callback)?;
    emit(&Event::Browser {
        url: authorization.as_str(),
    })?;
    let code = Zeroizing::new(receive_code(listener, &state).await?);
    let tokens = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|_| Sso)?
        .post(token)
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", &provider.client),
            ("code", code.as_str()),
            ("redirect_uri", CALLBACK),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|_| Sso)?
        .error_for_status()
        .map_err(|_| Sso)?
        .json::<Tokens>()
        .await
        .map_err(|_| Sso)?;
    (if provider.id_token {
        tokens.id_token
    } else {
        tokens.access_token
    })
    .filter(|value| !value.is_empty())
    .ok_or(Sso)
}

/// Reject unrelated browser traffic without consuming the pending login.
async fn receive_code(listener: TcpListener, state: &str) -> Result<String> {
    loop {
        let (socket, _) = listener.accept().await.map_err(|_| Sso)?;
        let (tx, mut rx) = oneshot::channel();
        let tx = std::sync::Mutex::new(Some(tx));
        let service = service_fn(|request: Request<Incoming>| {
            let callback = parse_callback(&request, state);
            let (status, message) = match callback.as_ref() {
                Some(Ok(_)) => (200, "Return to Abyss to finish signing in."),
                _ => (400, "Sign-in was not completed. Return to Abyss."),
            };
            let sender = tx.lock().expect("one callback handler").take();
            if let (Some(value), Some(sender)) = (callback, sender) {
                let _sent = sender.send(value);
            }
            async move {
                Response::builder()
                    .status(status)
                    .header("Cache-Control", "no-store")
                    .header("Referrer-Policy", "no-referrer")
                    .body(Full::<bytes::Bytes>::from(message))
            }
        });
        let connection = http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(socket), service);
        let _closed = timeout(Duration::from_secs(3), connection).await;
        if let Ok(result) = rx.try_recv() {
            return result;
        }
    }
}

fn parse_callback<T>(request: &Request<T>, state: &str) -> Option<Result<String>> {
    if request.method() != hyper::Method::GET
        || request.headers().get("host")? != "localhost:53000"
        || request.uri().path() != "/"
        || request.uri().authority().is_some()
    {
        return None;
    }
    let mut seen = false;
    let mut code = None;
    for (key, value) in url::form_urlencoded::parse(request.uri().query()?.as_bytes()) {
        match key.as_ref() {
            "state" if !seen && value == state => seen = true,
            "code" if code.is_none() && !value.is_empty() => code = Some(value.into_owned()),
            "state" | "code" => return None,
            _ => {}
        }
    }
    seen.then_some(code.ok_or(Sso))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_prompt_override_and_unknown_flags() {
        let mut provider = Provider::default();
        for (value, expected) in [
            (0, LoginFlag::PromptLogin),
            (1, LoginFlag::MaxAgeZero),
            (2, LoginFlag::None),
        ] {
            provider.login_flag = value;
            assert_eq!(provider.login_flag().unwrap(), expected);
        }
        provider.login_flag = u32::MAX;
        assert!(provider.login_flag().is_err());
        provider.disable_prompt = true;
        assert_eq!(provider.login_flag().unwrap(), LoginFlag::None);
    }

    #[test]
    fn binds_callback_to_origin_and_unambiguous_state() {
        let parse = |path: &str| {
            parse_callback(
                &Request::get(path)
                    .header("host", "localhost:53000")
                    .body(())
                    .unwrap(),
                "s",
            )
        };
        assert!(parse("/?code=c&state=x").is_none());
        assert!(parse("/?code=c&state=s&state=x").is_none());
        assert!(parse("/other?code=c&state=s").is_none());
        assert!(parse("/?code=c&state=s&code=b").is_none());
        assert!(parse("/?error=denied&state=s").unwrap().is_err());
        assert_eq!(parse("/?state=s&code=c").unwrap().unwrap(), "c");
        assert!(
            provider_endpoint("https://other.example/token", "https://vpn.example:443").is_err()
        );
    }
}
