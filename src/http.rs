use crate::{
    config::Inbound,
    engine::{DEADLINE, Shared},
    wire::Target,
};
use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, io, sync::Arc};
use tokio::{net::TcpStream, time::timeout};

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
fn response(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync());
    *r.status_mut() = status;
    r
}
pub(crate) async fn serve(
    shared: Arc<Shared>,
    inbound: Arc<Inbound>,
    tcp: TcpStream,
) -> io::Result<()> {
    let peer = crate::process::Peer::tcp(tcp.peer_addr()?, tcp.local_addr()?);
    let service = service_fn(move |req| {
        let shared = shared.clone();
        let inbound = inbound.clone();
        async move {
            Ok::<_, Infallible>(
                handle(shared, inbound, peer, req)
                    .await
                    .unwrap_or_else(response),
            )
        }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(DEADLINE)
        .max_buf_size(32768)
        .serve_connection(TokioIo::new(tcp), service)
        .with_upgrades()
        .await
        .map_err(|_| io::Error::other("HTTP connection ended"))
}
fn strip_hop_headers(headers: &mut header::HeaderMap) {
    let named = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| header::HeaderName::from_bytes(v.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for key in named {
        headers.remove(key);
    }
    for key in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
    ] {
        headers.remove(key);
    }
}
async fn handle(
    shared: Arc<Shared>,
    inbound: Arc<Inbound>,
    peer: crate::process::Peer,
    mut req: Request<Incoming>,
) -> Result<Response<Body>, StatusCode> {
    if !crate::proxy::basic_auth(
        &inbound.users,
        req.headers().get(header::PROXY_AUTHORIZATION),
    ) {
        let mut r = response(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        r.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            header::HeaderValue::from_static("Basic realm=\"proxy\""),
        );
        return Ok(r);
    }
    let tunnel = req.method() == Method::CONNECT;
    if !tunnel && req.uri().scheme_str() != Some("http") {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = req
        .uri()
        .authority()
        .ok_or(StatusCode::BAD_REQUEST)?
        .clone();
    let dst = if tunnel {
        Target::from_authority(&authority)
    } else {
        Target::from_http_uri(req.uri())
    }
    .map_err(|_| StatusCode::BAD_REQUEST)?;
    if tunnel {
        let upgrade = hyper::upgrade::on(&mut req);
        let (ready, opened) = tokio::sync::oneshot::channel();
        let owner = shared.clone();
        shared.tasks.spawn(async move {
            let mut ready = Some(ready);
            let mut source = crate::sniff::TcpSource::new(async {
                let _ = ready.take().unwrap().send(StatusCode::OK);
                let io = timeout(DEADLINE, upgrade)
                    .await?
                    .map_err(io::Error::other)?;
                Ok(TokioIo::new(io))
            });
            let result = async {
                let flow = owner
                    .flow_with(&inbound.tag, &dst, "tcp", None, Some(peer), &mut source)
                    .await
                    .map_err(|_| StatusCode::FORBIDDEN)?;
                let stream = flow.open_tcp().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
                Ok::<_, StatusCode>((flow, stream))
            }
            .await;
            match result {
                Ok((flow, stream)) => {
                    if let Ok(socket) = source.replay().await {
                        let _ = flow.relay(socket, stream).await;
                    }
                }
                Err(status) => {
                    drop(source);
                    if let Some(tx) = ready {
                        let _ = tx.send(status);
                    }
                }
            }
        });
        return Ok(response(opened.await.map_err(|_| StatusCode::BAD_GATEWAY)?));
    }
    let mut source = crate::sniff::Found {
        protocol: "http",
        // A forward request already uses its absolute URI as the target.
        domain: None,
    };
    let flow = shared
        .flow_with(&inbound.tag, &dst, "tcp", None, Some(peer), &mut source)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let stream = flow.open_tcp().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let uri = req
        .uri()
        .path_and_query()
        .map_or("/", |s| s.as_str())
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    *req.uri_mut() = uri;
    strip_hop_headers(req.headers_mut());
    req.headers_mut().insert(
        header::HOST,
        header::HeaderValue::from_str(authority.as_str()).map_err(|_| StatusCode::BAD_REQUEST)?,
    );
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    shared.tasks.spawn(async move {
        tokio::select! {_=flow.cancel.cancelled()=>{},_=connection=>{}}
    });
    let mut r = timeout(DEADLINE, sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    strip_hop_headers(r.headers_mut());
    Ok(r.map(BodyExt::boxed_unsync))
}
