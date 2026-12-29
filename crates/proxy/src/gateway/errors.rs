use axum::body::Bytes;
use pingora_proxy::Session;

/// Send a gateway error response with a structured JSON body and explicit
/// `Content-Length` for clean HTTP/1.1 keep-alive and HTTP/2 framing.
pub async fn send_gateway_error(
    session: &mut Session,
    status: u16,
    error_code: &str,
    message: &str,
) -> pingora_core::Result<bool> {
    let body_bytes = Bytes::from(
        serde_json::json!({
            "error": error_code,
            "message": message,
            "status": status,
        })
        .to_string(),
    );

    let mut resp = pingora::http::ResponseHeader::build(status, None).map_err(|e| {
        pingora_core::Error::because(
            pingora_core::ErrorType::InternalError,
            "gateway error response",
            e,
        )
    })?;
    let _ = resp.insert_header("Content-Type", "application/json");
    let _ = resp.insert_header("Content-Length", body_bytes.len().to_string());

    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body_bytes), true).await?;
    Ok(true) // abort the request
}
