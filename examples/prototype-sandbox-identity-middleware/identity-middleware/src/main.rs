// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! PROTOTYPE supervisor middleware that stamps the originating sandbox's
//! identity on selected HTTP requests.
//!
//! At request preflight it overwrites four headers and lets the body through
//! unseen:
//!
//! - `x-openshell-sandbox-id`: `RequestContext.sandbox_id`
//! - `x-openshell-sandbox-name`: `RequestContext.sandbox` (display only)
//! - `x-openshell-identity-ts`: Unix seconds
//! - `x-openshell-identity-sig`: hex HMAC-SHA256 over
//!   `id \n name \n ts \n method \n path`
//!
//! The HMAC key comes from the operator's environment, not from sandbox
//! policy, so a sandbox can neither read it nor forge the headers. Overwrite
//! semantics replace any values the workload sent itself.

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use hmac::{Hmac, Mac};
use openshell_core::extension_protocol::{
    ExtensionFamily, http_hooks_middleware_metadata, validate_gateway_metadata,
};
use openshell_core::middleware::{
    HttpRequestHookResultStream, HttpResponseHookResultStream, WebSocketResponseStream,
};
use openshell_core::proto::middleware::v1::http_hooks_server::{HttpHooks, HttpHooksServer};
use openshell_core::proto::middleware::v1::supervisor_middleware_server::{
    SupervisorMiddleware, SupervisorMiddlewareServer,
};
use openshell_core::proto::{
    ExistingHeaderAction, HeaderMutation, HttpContinue, HttpPreflightResult,
    HttpRequestEvaluation, HttpRequestHookEvent, HttpRequestHookResult, HttpRequestResult,
    HttpResponseHookEvent, MiddlewareBinding, MiddlewareDescribeRequest, MiddlewareManifest,
    SupervisorMiddlewareOperation, SupervisorMiddlewarePhase, ValidateConfigRequest,
    ValidateConfigResponse, WebSocketSessionEvent, WriteHeader, header_mutation,
    http_preflight_result, http_request_hook_event, http_request_hook_result,
};
use sha2::Sha256;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

const MANIFEST_NAME: &str = "prototype/sandbox-identity";

#[derive(Debug, Parser)]
struct Cli {
    /// Address on which to serve plaintext gRPC.
    #[arg(long, default_value = "127.0.0.1:50061")]
    bind: SocketAddr,
    /// Hex HMAC key shared with the data API.
    #[arg(long, env = "MIDDLEWARE_HMAC_KEY", hide_env_values = true)]
    hmac_key: String,
}

#[derive(Clone)]
struct IdentityStamp {
    key: Vec<u8>,
}

impl IdentityStamp {
    fn sign(&self, parts: &[&str]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length");
        mac.update(parts.join("\n").as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn preflight(&self, event: HttpRequestHookEvent) -> Result<HttpRequestHookResult, Status> {
        let Some(http_request_hook_event::Event::Preflight(preflight)) = event.event else {
            return Err(Status::invalid_argument("expected preflight first"));
        };
        let context = preflight.context.unwrap_or_default();
        let target = preflight
            .request
            .and_then(|request| request.target)
            .unwrap_or_default();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .to_string();
        let sig = self.sign(&[
            &context.sandbox_id,
            &context.sandbox,
            &ts,
            &target.method,
            &target.path,
        ]);
        println!(
            "stamp sandbox_id={} name={} {} {}{}",
            context.sandbox_id, context.sandbox, target.method, target.host, target.path
        );
        let write = |name: &str, value: &str| HeaderMutation {
            operation: Some(header_mutation::Operation::Write(WriteHeader {
                name: name.into(),
                value: value.into(),
                on_existing: ExistingHeaderAction::Overwrite as i32,
            })),
        };
        Ok(HttpRequestHookResult {
            result: Some(http_request_hook_result::Result::PreflightResult(
                HttpPreflightResult {
                    decision: Some(http_preflight_result::Decision::ContinueWithoutBody(
                        HttpContinue {},
                    )),
                    header_mutations: vec![
                        write("x-openshell-sandbox-id", &context.sandbox_id),
                        write("x-openshell-sandbox-name", &context.sandbox),
                        write("x-openshell-identity-ts", &ts),
                        write("x-openshell-identity-sig", &sig),
                    ],
                    diagnostics: None,
                },
            )),
        })
    }
}

#[tonic::async_trait]
impl SupervisorMiddleware for IdentityStamp {
    type EvaluateWebSocketSessionStream = WebSocketResponseStream;

    async fn describe(
        &self,
        request: Request<MiddlewareDescribeRequest>,
    ) -> Result<Response<MiddlewareManifest>, Status> {
        let manifest = MiddlewareManifest {
            name: MANIFEST_NAME.into(),
            service_version: env!("CARGO_PKG_VERSION").into(),
            bindings: vec![MiddlewareBinding {
                operation: SupervisorMiddlewareOperation::HttpRequest as i32,
                phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                // Headers only: no body mode is offered.
                max_payload_bytes: 0,
                ..Default::default()
            }],
            expected_audience: String::new(),
            extension: Some(http_hooks_middleware_metadata(
                MANIFEST_NAME,
                openshell_core::VERSION,
            )),
        };
        validate_gateway_metadata(
            ExtensionFamily::SupervisorMiddleware,
            MANIFEST_NAME,
            manifest.extension.as_ref(),
            request.into_inner().gateway,
        )
        .map_err(|error| Status::failed_precondition(error.to_string()))?;
        Ok(Response::new(manifest))
    }

    async fn validate_config(
        &self,
        _request: Request<ValidateConfigRequest>,
    ) -> Result<Response<ValidateConfigResponse>, Status> {
        Ok(Response::new(ValidateConfigResponse {
            valid: true,
            reason: String::new(),
        }))
    }

    async fn evaluate_http_request(
        &self,
        _request: Request<HttpRequestEvaluation>,
    ) -> Result<Response<HttpRequestResult>, Status> {
        Err(Status::unimplemented("HTTP hooks only"))
    }

    async fn evaluate_web_socket_session(
        &self,
        _request: Request<tonic::Streaming<WebSocketSessionEvent>>,
    ) -> Result<Response<Self::EvaluateWebSocketSessionStream>, Status> {
        Err(Status::unimplemented("no WebSocket binding"))
    }
}

#[tonic::async_trait]
impl HttpHooks for IdentityStamp {
    type EvaluateHttpRequestHookStream = HttpRequestHookResultStream;
    type EvaluateHttpResponseHookStream = HttpResponseHookResultStream;

    async fn evaluate_http_request_hook(
        &self,
        request: Request<tonic::Streaming<HttpRequestHookEvent>>,
    ) -> Result<Response<Self::EvaluateHttpRequestHookStream>, Status> {
        let mut events = request.into_inner();
        let stamp = self.clone();
        let (sender, receiver) = mpsc::channel(1);
        tokio::spawn(async move {
            let reply = match events.next().await {
                Some(Ok(event)) => stamp.preflight(event),
                Some(Err(error)) => Err(error),
                None => return,
            };
            let _ = sender.send(reply).await;
            // Our part ends with the preflight result; closing is allowed.
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }

    async fn evaluate_http_response_hook(
        &self,
        _request: Request<tonic::Streaming<HttpResponseHookEvent>>,
    ) -> Result<Response<Self::EvaluateHttpResponseHookStream>, Status> {
        Err(Status::unimplemented("no response binding"))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let stamp = IdentityStamp {
        key: hex::decode(cli.hmac_key.trim())?,
    };
    println!("serving {MANIFEST_NAME} on http://{}", cli.bind);
    Server::builder()
        .add_service(SupervisorMiddlewareServer::new(stamp.clone()))
        .add_service(HttpHooksServer::new(stamp))
        .serve(cli.bind)
        .await?;
    Ok(())
}
