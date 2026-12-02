//! One independent HTTP/2 exchange, including inspection and local rejections.

use std::{
    sync::{Arc, atomic::AtomicU64},
    time::SystemTime,
};

use bytes::Bytes;
use h2::{RecvStream, client::SendRequest, server::SendResponse};
use http::{Request, Response};

use super::super::{
    HttpExchange, LocalRejection, RequestForwardingControl, TransparentFlowError,
    redirect::ExchangeRoute,
};
use super::{
    Http2Relay, UpstreamDriver,
    body::BodyCapture,
    error,
    request::{Http2Request, RetainedRequest},
    upstream_handshake,
};

enum RequestBody {
    Streaming(RecvStream),
    Retained(Box<RetainedRequest>),
}

impl<C: RequestForwardingControl> Http2Relay<'_, C> {
    pub(super) async fn exchange(
        &self,
        request: Request<RecvStream>,
        mut respond: SendResponse<Bytes>,
        upstream: SendRequest<Bytes>,
        written: Arc<AtomicU64>,
    ) -> Option<HttpExchange> {
        match self.forward(request, &mut respond, upstream, written).await {
            Ok(exchange) => Some(exchange),
            Err(TransparentFlowError::Rejected(rejection)) => {
                if let Err(error) = reject(&mut respond, &rejection).await {
                    tracing::debug!(%error, "HTTP/2 local rejection could not be delivered");
                }
                None
            }
            Err(error) => {
                tracing::debug!(%error, "HTTP/2 stream relay failed");
                let reason = match &error {
                    TransparentFlowError::Io { source, .. } => source
                        .get_ref()
                        .and_then(|source| source.downcast_ref::<h2::Error>())
                        .and_then(h2::Error::reason)
                        .unwrap_or(h2::Reason::CANCEL),
                    _ => h2::Reason::CANCEL,
                };
                // REFUSED_STREAM tells clients that a request was not processed and
                // can be retried, unlike a generic cancellation.
                respond.send_reset(reason);
                None
            }
        }
    }

    async fn download(
        &self,
        respond: &mut SendResponse<Bytes>,
        response: h2::client::ResponseFuture,
        inspected: bool,
    ) -> Result<
        (
            Response<super::super::CapturedBody>,
            SystemTime,
            Option<super::body::RetainedResponse>,
        ),
        TransparentFlowError,
    > {
        let response =
            receive_response(respond, response, self.engine.timeouts.http1_response_head).await?;
        let (parts, body) = response.into_parts();
        // Same framing rule as requests: a trailing empty DATA frame turns a
        // HEADERS-only response, such as a 304 with Content-Length, malformed.
        let end_of_stream = body.is_end_stream();
        let response_head = Response::from_parts(parts, ());
        if inspected {
            let retained = super::body::RetainedResponse::read(
                body,
                respond,
                self.engine.max_http1_body_bytes,
                &self.context,
            )
            .await?;
            let capture =
                retained.capture(self.engine.max_http1_body_bytes, response_head.headers());
            return Ok((
                response_head.map(|()| capture),
                SystemTime::now(),
                Some(retained),
            ));
        }
        let downstream = respond
            .send_response(response_head.clone(), end_of_stream)
            .map_err(error)?;
        let capture = if end_of_stream {
            BodyCapture::new(self.engine.max_http1_body_bytes).finish(response_head.headers())
        } else {
            BodyCapture::new(self.engine.max_http1_body_bytes)
                .relay_response(body, downstream, response_head.headers())
                .await
        };
        let response_ended_at = SystemTime::now();
        Ok::<_, TransparentFlowError>((response_head.map(|()| capture), response_ended_at, None))
    }

    async fn request_connection(
        &self,
        route: &ExchangeRoute,
        written: Arc<AtomicU64>,
    ) -> Result<(SendRequest<Bytes>, UpstreamDriver), TransparentFlowError> {
        let (stream, alpn) = self
            .request_connector
            .for_host(route)?
            .connect_with_alpn(
                &self.context.original_destination,
                self.engine,
                self.observer.clone(),
                vec![b"h2".to_vec()],
            )
            .await?;
        if alpn.as_deref() != Some(b"h2") {
            return Err(LocalRejection::new(
                http::StatusCode::BAD_GATEWAY,
                "provider_protocol",
                "Selected provider does not support HTTP/2",
                self.context.flow_id.to_string(),
            )
            .into());
        }
        upstream_handshake(stream, written).await
    }

    async fn forward(
        &self,
        request: Request<RecvStream>,
        respond: &mut SendResponse<Bytes>,
        upstream: SendRequest<Bytes>,
        written: Arc<AtomicU64>,
    ) -> Result<HttpExchange, TransparentFlowError> {
        let (parts, body) = request.into_parts();
        // A request the client ended on HEADERS must reach the origin the same
        // way: a trailing empty DATA frame turns a bodiless GET into one with a
        // body, which some origins reject.
        let ended_on_headers = body.is_end_stream();
        let mut head = Request::from_parts(parts, ());
        let validator = Http2Request::new(&self.context, self.engine.max_http1_body_bytes);
        validator.validate(&mut head)?;
        if let Some(redirect) = self.redirect {
            redirect.apply(&mut head)?;
        }
        if super::super::utils::has_expect_continue(&head) {
            let response = Response::builder()
                .status(http::StatusCode::CONTINUE)
                .version(http::Version::HTTP_2)
                .body(())
                .expect("static continue response");
            respond.send_informational(response).map_err(error)?;
        }
        let body = if let Some(plan) = self.control.plan() {
            RequestBody::Retained(Box::new(
                validator
                    .inspect(&mut head, body, self.control, plan)
                    .await?,
            ))
        } else {
            RequestBody::Streaming(body)
        };
        // Continue was handled locally before any inspection retained the body.
        head.headers_mut().remove(http::header::EXPECT);
        let mut drivers = tokio::task::JoinSet::new();
        // Inspection can reroute this stream while sibling streams on the same
        // client connection continue using the shared upstream sender.
        let upstream = if let Some(route) = ExchangeRoute::take(&mut head) {
            let (sender, driver) = self.request_connection(&route, written).await?;
            // This provider connection belongs to one stream. Dropping the stream also stops its driver.
            drivers.spawn(driver);
            sender
        } else {
            upstream
        };
        let mut upstream =
            ready_upstream(upstream, respond, self.engine.timeouts.http1_response_head).await?;
        // Host is synthesized for inspection and existing Agent parsers. Send
        // authority only once on HTTP/2: strict gateways reject Host alongside
        // :authority even when the values match.
        let mut wire_head = head.clone();
        wire_head.headers_mut().remove(http::header::HOST);
        // Inspection may replace a bodiless request's body, which must still be sent.
        let end_of_stream = ended_on_headers
            && match &body {
                RequestBody::Streaming(_) => true,
                RequestBody::Retained(retained) => retained.is_empty(),
            };
        let (response, request_stream) = upstream
            .send_request(wire_head, end_of_stream)
            .map_err(error)?;
        let upload = async {
            let capture = match body {
                RequestBody::Retained(retained) if end_of_stream => Ok(retained.into_capture()),
                RequestBody::Retained(retained) => retained.send(request_stream).await,
                RequestBody::Streaming(_) if end_of_stream => {
                    Ok(BodyCapture::new(self.engine.max_http1_body_bytes).finish(head.headers()))
                }
                RequestBody::Streaming(body) => BodyCapture::new(self.engine.max_http1_body_bytes)
                    .relay(body, request_stream, head.headers())
                    .await
                    .map_err(error),
            }?;
            let request_sent_at = SystemTime::now();
            Ok((capture, request_sent_at))
        };
        let mut inspection = self
            .control
            .response_inspection(&self.context, &head, false);
        let download = self.download(respond, response, inspection.is_some());
        // Upload and download progress independently: early responses and streaming
        // APIs must not wait for the entire request body to finish uploading.
        let ((capture, request_sent_at), (response, response_ended_at, retained)) =
            tokio::try_join!(upload, download)?;
        let mut exchange = HttpExchange {
            flow: self.context.clone(),
            request: head.map(|()| capture),
            response,
            request_sent_at,
            response_ended_at,
        };
        if let (Some(inspection), Some(retained)) = (inspection.as_mut(), retained) {
            let annotations =
                super::super::forwarding::inspect_http(inspection.as_mut(), exchange.clone())
                    .await?;
            exchange.response.extensions_mut().extend(annotations);
            retained
                .deliver(respond, exchange.response.clone().map(|_| ()))
                .await
                .map_err(error)?;
        }
        tracing::debug!(
            request_bytes = exchange.request.body().raw_bytes().len(),
            response_bytes = exchange.response.body().raw_bytes().len(),
            status = %exchange.response.status(),
            "HTTP/2 exchange captured"
        );
        self.engine.hooks.submit(exchange.clone());
        Ok(exchange)
    }
}

async fn reject(
    respond: &mut SendResponse<Bytes>,
    rejection: &LocalRejection,
) -> Result<(), h2::Error> {
    let body = rejection.http_error_body();
    let response = Response::builder()
        .status(rejection.status)
        .version(http::Version::HTTP_2)
        .header("server", "abyss-broker")
        .header("x-abyss-blocked", "true")
        .header("cache-control", "no-store")
        .header("content-type", "application/json")
        .header("content-length", body.len())
        .body(())
        .expect("static local response headers are valid");
    let mut stream = respond.send_response(response, false)?;
    super::body::send_data(&mut stream, Bytes::from(body)).await?;
    stream.send_data(Bytes::new(), true)
}

/// Drive informational headers and resets while waiting for the final response.
async fn receive_response(
    respond: &mut SendResponse<Bytes>,
    mut response: h2::client::ResponseFuture,
    timeout: std::time::Duration,
) -> Result<Response<RecvStream>, TransparentFlowError> {
    use std::{
        future::{Future as _, poll_fn},
        pin::Pin,
        task::Poll,
    };
    tokio::time::timeout(
        timeout,
        poll_fn(|cx| {
            if let Poll::Ready(reset) = respond.poll_reset(cx) {
                return Poll::Ready(Err(reset
                    .err()
                    .unwrap_or_else(|| h2::Reason::CANCEL.into())));
            }
            while let Poll::Ready(Some(informational)) = response.poll_informational(cx) {
                respond.send_informational(informational?)?;
            }
            Pin::new(&mut response).poll(cx)
        }),
    )
    .await
    .map_err(|_| TransparentFlowError::Timeout {
        operation: super::super::FlowOperation::ReadProviderResponseHead,
        timeout,
    })?
    .map_err(error)
}

/// A saturated origin must not retain canceled client streams indefinitely.
async fn ready_upstream(
    mut upstream: SendRequest<Bytes>,
    respond: &mut SendResponse<Bytes>,
    timeout: std::time::Duration,
) -> Result<SendRequest<Bytes>, TransparentFlowError> {
    use std::{future::poll_fn, task::Poll};
    tokio::time::timeout(
        timeout,
        poll_fn(|cx| {
            if let Poll::Ready(reset) = respond.poll_reset(cx) {
                return Poll::Ready(Err(reset
                    .err()
                    .unwrap_or_else(|| h2::Reason::CANCEL.into())));
            }
            upstream.poll_ready(cx)
        }),
    )
    .await
    .map_err(|_| TransparentFlowError::Timeout {
        operation: super::super::FlowOperation::WriteProviderRequestHead,
        timeout,
    })?
    .map_err(error)?;
    Ok(upstream)
}
