//! Immutable HTTP request fields shared by a URLTest group or an SRS source.
use crate::{
    engine::Stream,
    wire::{Target, invalid},
};
use http_body_util::Empty;
use hyper::{
    Method, Request, Uri,
    body::Bytes,
    header::{HOST, HeaderValue},
};
use std::{
    io,
    sync::{Arc, LazyLock},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{self, RootCertStore, pki_types::ServerName},
};

static HTTPS: LazyLock<io::Result<TlsConnector>> = LazyLock::new(|| {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Share only the trust configuration, never a TLS session between routes.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(config)))
});

pub(crate) struct Endpoint {
    pub target: Target,
    origin: Uri,
    host: HeaderValue,
    tls: Option<(ServerName<'static>, TlsConnector)>,
}

impl Endpoint {
    pub fn new(url: &str) -> io::Result<Self> {
        let uri: Uri = url.parse().map_err(|_| invalid("invalid HTTP URL"))?;
        let target = Target::from_http_uri(&uri)?;
        let authority = uri
            .authority()
            .ok_or_else(|| invalid("missing HTTP host"))?;
        let host =
            HeaderValue::from_str(authority.as_str()).map_err(|_| invalid("invalid HTTP host"))?;
        let tls = if uri.scheme_str() == Some("https") {
            let name = ServerName::try_from(target.host.clone())
                .map_err(|_| invalid("invalid HTTPS host"))?;
            let client = HTTPS.as_ref().map_err(|_| invalid("HTTPS unavailable"))?;
            Some((name, client.clone()))
        } else {
            None
        };
        Ok(Self {
            target,
            origin: super::origin_form(&uri),
            host,
            tls,
        })
    }

    pub async fn wrap(&self, stream: Stream) -> io::Result<Stream> {
        match &self.tls {
            Some((name, tls)) => Ok(Box::new(tls.connect(name.clone(), stream).await?)),
            None => Ok(stream),
        }
    }

    pub fn request(&self, method: Method) -> Request<Empty<Bytes>> {
        let mut req = Request::new(Empty::new());
        *req.method_mut() = method;
        *req.uri_mut() = self.origin.clone();
        req.headers_mut().insert(HOST, self.host.clone());
        req
    }
}
