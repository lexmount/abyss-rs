//! Resolve protected resource and issuer metadata before any event is delivered.
use super::{Error, https_url, json_body, network};
use reqwest::{Client, StatusCode, Url, header};
use serde::Deserialize;

#[derive(Deserialize)]
struct Resource {
    resource: String,
    authorization_servers: Box<[String]>,
}

#[derive(Deserialize)]
pub(super) struct AuthorizationServer {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub code_challenge_methods_supported: Option<Box<[String]>>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}

pub(super) struct Discovery {
    pub issuer: AuthorizationServer,
    pub resource: String,
    pub scope: Option<String>,
}

fn well_known(base: &Url, name: &str, path: &str) -> Result<Url, Error> {
    let origin = base.origin().ascii_serialization();
    https_url(&format!(
        "{origin}/.well-known/{name}{}",
        path.trim_end_matches('/')
    ))
}

// Split challenge fields only at unquoted commas (RFC 9110).
fn challenge_fields(header: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    header.split(move |ch| {
        if escaped {
            escaped = false;
            return false;
        }
        if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        }
        ch == ',' && !quoted
    })
}

fn bearer_challenge(headers: &header::HeaderMap) -> (Option<String>, Option<String>) {
    let mut metadata = None;
    let mut scope = None;
    for value in headers.get_all(header::WWW_AUTHENTICATE) {
        let Ok(text) = value.to_str() else { continue };
        let mut bearer = false;
        for field in challenge_fields(text) {
            let field = field.trim();
            let param = if let Some((scheme, rest)) = field
                .split_once([' ', '\t'])
                .filter(|(first, rest)| !first.contains('=') && !rest.trim_start().starts_with('='))
            {
                bearer = scheme.eq_ignore_ascii_case("bearer");
                rest.trim()
            } else {
                field
            };
            if bearer && let Some((key, value)) = param.split_once('=') {
                let value = value.trim().trim_matches('"').to_owned();
                if key.trim().eq_ignore_ascii_case("resource_metadata") {
                    metadata = Some(value);
                } else if key.trim().eq_ignore_ascii_case("scope") {
                    scope = Some(value);
                }
            }
        }
    }
    (metadata, scope)
}

async fn metadata<T: serde::de::DeserializeOwned>(
    client: &Client,
    url: Url,
) -> Result<Option<T>, Error> {
    let response = client
        .get(url)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(network)?;
    if matches!(
        response.status(),
        StatusCode::NOT_FOUND
            | StatusCode::GONE
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_IMPLEMENTED
    ) {
        return Ok(None);
    }
    json_body(response).await.map(Some)
}

pub(super) async fn discover(client: &Client, endpoint: &Url) -> Result<Option<Discovery>, Error> {
    let probe = client
        .head(endpoint.clone())
        .send()
        .await
        .map_err(network)?;
    let (advertised, scope) = bearer_challenge(probe.headers());
    let protected = matches!(
        probe.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    );
    if !protected
        && !probe.status().is_success()
        && !matches!(
            probe.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
        )
    {
        return Err(Error::Invalid("The connector URL did not accept discovery"));
    }
    let resource: Option<Resource> = if let Some(url) = advertised {
        Some(
            metadata(client, https_url(&url)?)
                .await?
                .ok_or(Error::Invalid(
                    "Advertised OAuth resource metadata is unavailable",
                ))?,
        )
    } else {
        let name = "oauth-protected-resource";
        let mut found = metadata(client, well_known(endpoint, name, endpoint.path())?).await?;
        if found.is_none() && endpoint.path() != "/" {
            found = metadata(client, well_known(endpoint, name, "")?).await?;
        }
        found
    };
    let Some(resource) = resource else {
        if protected {
            return Err(Error::Invalid(
                "The service requires authorization but does not publish OAuth resource metadata",
            ));
        }
        return Ok(None);
    };
    let target = https_url(&resource.resource)?;
    let prefix = target.path().trim_end_matches('/');
    if target.origin() != endpoint.origin()
        || !(target.path() == endpoint.path()
            || endpoint
                .path()
                .strip_prefix(prefix)
                .is_some_and(|suffix| suffix.starts_with('/')))
        || target.query().is_some() && target.query() != endpoint.query()
    {
        return Err(Error::Invalid(
            "OAuth metadata identifies a different resource",
        ));
    }
    let issuer_id = resource
        .authorization_servers
        .first()
        .ok_or(Error::Invalid("No OAuth authorization server advertised"))?;
    let issuer_url = https_url(issuer_id)?;
    if issuer_url.query().is_some() {
        return Err(Error::Invalid("Invalid OAuth issuer"));
    }
    let issuer: AuthorizationServer = if let Some(issuer) = metadata(
        client,
        well_known(&issuer_url, "oauth-authorization-server", issuer_url.path())?,
    )
    .await?
    {
        issuer
    } else {
        let oidc = format!(
            "{}/.well-known/openid-configuration",
            issuer_id.trim_end_matches('/')
        );
        metadata(client, https_url(&oidc)?)
            .await?
            .ok_or(Error::Invalid("OAuth issuer metadata is unavailable"))?
    };
    if issuer.issuer != *issuer_id {
        return Err(Error::Invalid("OAuth issuer metadata mismatch"));
    }
    https_url(&issuer.authorization_endpoint)?;
    https_url(&issuer.token_endpoint)?;
    if let Some(methods) = &issuer.code_challenge_methods_supported
        && !methods.iter().any(|m| m == "S256")
    {
        return Err(Error::Invalid("OAuth server does not support PKCE S256"));
    }
    Ok(Some(Discovery {
        issuer,
        resource: resource.resource,
        scope,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_parameters_of_the_bearer_challenge() {
        let mut headers = header::HeaderMap::new();
        let challenge = r#"Basic realm="api, test", Bearer realm="private", resource_metadata = "https://example.test/meta", scope="events.write", Basic scope="unrelated""#;
        headers.insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static(challenge),
        );
        assert_eq!(
            bearer_challenge(&headers),
            (
                Some("https://example.test/meta".into()),
                Some("events.write".into())
            )
        );
    }
    #[test]
    fn preserves_the_path_of_a_tenant_issuer_when_discovering_metadata() {
        let issuer = https_url("https://example.test/tenant").unwrap();
        assert_eq!(
            well_known(&issuer, "oauth-authorization-server", issuer.path())
                .unwrap()
                .as_str(),
            "https://example.test/.well-known/oauth-authorization-server/tenant"
        );
    }
}
