use pingora_core::Result as PingoraResult;
use pingora_proxy::Session;

use crate::service::{RequestCtx, WasmProxy};

pub(super) async fn enforce_mtls_policy(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &RequestCtx,
    endpoint_rule: Option<&common::types::EndpointRule>,
) -> PingoraResult<bool> {
    let requirement = endpoint_rule
        .and_then(|rule| rule.mtls)
        .or_else(|| ctx.route_config.as_ref().map(|cfg| cfg.mtls))
        .unwrap_or(common::types::MtlsRequirement::None);

    if requirement == common::types::MtlsRequirement::None {
        return Ok(false);
    }

    let peer_cert = session
        .digest()
        .and_then(|digest| digest.ssl_digest.as_ref())
        .and_then(|ssl| ssl.extension.get::<crate::tls::PeerClientCert>());

    if let Err(err) = crate::gateway::mtls::enforce_mtls_requirement(requirement, peer_cert) {
        tracing::warn!(
            requirement = ?requirement,
            status = err.status_code,
            error = err.error_code,
            "mTLS route/endpoint policy denied request"
        );
        if err.status_code == 401 {
            proxy.gateway.metrics.auth_failure_total.inc();
        } else {
            proxy.gateway.metrics.authz_denied_total.inc();
        }
        crate::gateway::errors::send_gateway_error(
            session,
            err.status_code,
            err.error_code,
            err.message,
        )
        .await?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) async fn resolve_effective_auth(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &RequestCtx,
    endpoint_rule: Option<&common::types::EndpointRule>,
) -> PingoraResult<Option<crate::gateway::config::AuthPolicy>> {
    Ok(Some(match endpoint_rule {
        Some(rule) => match &rule.auth {
            common::types::EndpointAuth::Inherit => ctx
                .route_config
                .as_ref()
                .map(|c| c.auth.clone())
                .unwrap_or(crate::gateway::config::AuthPolicy::None),
            common::types::EndpointAuth::None => crate::gateway::config::AuthPolicy::None,
            common::types::EndpointAuth::Authenticated => {
                crate::gateway::config::AuthPolicy::Authenticated
            }
            common::types::EndpointAuth::Roles {
                allowed_roles,
                client_id,
            } => crate::gateway::config::AuthPolicy::Roles {
                allowed_roles: allowed_roles.clone(),
                client_id: client_id.clone(),
            },
            common::types::EndpointAuth::ApiKey => {
                let api_key = session
                    .req_header()
                    .headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok());
                if let Some(key) = api_key {
                    let app_id = ctx.app_id.as_ref().map(|a| a.0.as_str()).unwrap_or("");
                    let path = ctx
                        .normalized_path
                        .as_deref()
                        .unwrap_or_else(|| session.req_header().uri.path());
                    if !proxy.gateway.validate_api_key(app_id, key, path).await {
                        crate::gateway::errors::send_gateway_error(
                            session,
                            401,
                            "unauthorized",
                            "invalid X-Api-Key",
                        )
                        .await?;
                        return Ok(None);
                    }
                    crate::gateway::config::AuthPolicy::None
                } else {
                    crate::gateway::errors::send_gateway_error(
                        session,
                        401,
                        "unauthorized",
                        "missing X-Api-Key header",
                    )
                    .await?;
                    return Ok(None);
                }
            }
        },
        None => ctx
            .route_config
            .as_ref()
            .map(|c| c.auth.clone())
            .unwrap_or(crate::gateway::config::AuthPolicy::None),
    }))
}

pub(super) async fn authenticate_request(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &mut RequestCtx,
    effective_auth: &crate::gateway::config::AuthPolicy,
) -> PingoraResult<bool> {
    if *effective_auth == crate::gateway::config::AuthPolicy::None {
        return Ok(false);
    }

    match proxy
        .gateway
        .authenticate_with_policy(session, effective_auth)
        .await
    {
        Ok(identity) => {
            proxy.gateway.metrics.auth_success_total.inc();
            ctx.user_identity = Some(identity);
            Ok(false)
        }
        Err(e) => {
            tracing::warn!(error = %e, "authentication failed");
            proxy.gateway.metrics.auth_failure_total.inc();
            crate::gateway::errors::send_gateway_error(
                session,
                401,
                "unauthorized",
                "missing or invalid JWT token",
            )
            .await?;
            Ok(true)
        }
    }
}

pub(super) async fn authorize_request(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &RequestCtx,
    effective_auth: &crate::gateway::config::AuthPolicy,
    endpoint_rule: Option<&common::types::EndpointRule>,
) -> PingoraResult<bool> {
    let Some(identity) = ctx.user_identity.as_ref() else {
        // Fail closed when an endpoint rule mandates JWT scopes even if its
        // effective auth policy did not produce a verified user identity.
        if endpoint_rule.is_some_and(|rule| !rule.required_scopes.is_empty()) {
            tracing::warn!(
                "endpoint requires JWT scopes but no authenticated user identity is present"
            );
            proxy.gateway.metrics.authz_denied_total.inc();
            crate::gateway::errors::send_gateway_error(
                session,
                403,
                "forbidden",
                "endpoint requires authenticated scopes",
            )
            .await?;
            return Ok(true);
        }
        return Ok(false);
    };

    let authorized = authorize_effective_policy(identity, effective_auth, endpoint_rule);
    if !authorized {
        tracing::warn!(user = %identity.sub, "authorization denied");
        proxy.gateway.metrics.authz_denied_total.inc();
        crate::gateway::errors::send_gateway_error(
            session,
            403,
            "forbidden",
            "user lacks required role or scope",
        )
        .await?;
        return Ok(true);
    }
    Ok(false)
}

fn authorize_effective_policy(
    identity: &crate::gateway::oidc::UserIdentity,
    effective_auth: &crate::gateway::config::AuthPolicy,
    endpoint_rule: Option<&common::types::EndpointRule>,
) -> bool {
    let roles_ok = crate::gateway::authz::authorize(identity, effective_auth);
    let scopes_ok = endpoint_rule
        .map(|rule| crate::gateway::authz::authorize_scopes(identity, &rule.required_scopes))
        .unwrap_or(true);
    roles_ok && scopes_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_endpoint_rule_still_enforces_route_roles_policy() {
        let route_auth = crate::gateway::config::AuthPolicy::Roles {
            allowed_roles: vec!["admin".into()],
            client_id: None,
        };
        let inherited_rule = common::types::EndpointRule {
            path: "/admin/stats".into(),
            methods: vec!["GET".into()],
            auth: common::types::EndpointAuth::Inherit,
            required_scopes: vec![],
            rate_limit: None,
            mtls: None,
        };
        let unprivileged = crate::gateway::oidc::UserIdentity {
            sub: "user-1".into(),
            email: None,
            roles: vec!["viewer".into()],
            raw_claims: serde_json::json!({}),
        };
        let privileged = crate::gateway::oidc::UserIdentity {
            sub: "admin-1".into(),
            email: None,
            roles: vec!["admin".into()],
            raw_claims: serde_json::json!({}),
        };

        assert!(
            !authorize_effective_policy(&unprivileged, &route_auth, Some(&inherited_rule)),
            "EndpointAuth::Inherit must enforce inherited route AuthPolicy::Roles"
        );
        assert!(authorize_effective_policy(
            &privileged,
            &route_auth,
            Some(&inherited_rule)
        ));
    }
}
