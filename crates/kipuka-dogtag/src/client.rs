//! HTTP client for the Dogtag CA REST API.
//!
//! Uses `reqwest` with `native-tls` (OpenSSL 3.5+) for mTLS agent
//! authentication on HTTPS. OpenSSL 3.5 supports ML-DSA-87 TLS
//! SignatureSchemes, enabling mTLS with PQ agent certs. Falls back
//! to HTTP basic auth when ca_url uses the http scheme.

use std::time::Duration;

use reqwest::{Certificate, Client, Identity, StatusCode};
use tokio::sync::OnceCell;
use tracing::{debug, info, warn};

use crate::config::DogtagConfig;
use crate::tls::DogtagTls;
use crate::{DogtagError, DogtagResult};

/// The REST API generation a CA serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaApi {
    /// `/ca/v2`, PKI 11.6 and later. The only one PKI 11.10 has.
    V2,
    /// `/ca/rest`, for older servers.
    V1,
}

pub struct DogtagClient {
    http: Client,
    base_url: String,
    basic_auth: Option<(String, String)>,
    retry_max: u32,
    retry_delay: Duration,
    ca_api: OnceCell<CaApi>,
}

impl DogtagClient {
    pub fn new(config: &DogtagConfig) -> DogtagResult<Self> {
        Self::with_tls(config, &DogtagTls::default())
    }

    /// Like [`new`](Self::new), with post-quantum-only TLS or a token-held
    /// agent key.
    pub fn with_tls(config: &DogtagConfig, tls: &DogtagTls) -> DogtagResult<Self> {
        let is_http = config.ca_url.scheme() == "http";

        if config.accept_invalid_certs {
            warn!(
                "Dogtag client: TLS certificate verification DISABLED (accept_invalid_certs=true). \
                   This is insecure and should only be used in development/testing environments."
            );
        }

        let mut builder = Client::builder()
            .danger_accept_invalid_certs(config.accept_invalid_certs)
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(config.timeout_secs));

        if let Some(client) = tls.client_config(config, &config.ca_url)? {
            builder = builder.tls_backend_preconfigured(client);
            info!(
                pqc_only = tls.pqc_only,
                token_agent_key = tls.agent_key.is_some(),
                mtls = !config.skip_mtls,
                "Dogtag client: HTTPS with rustls"
            );
        } else {
            // HTTPS: mTLS with agent cert + basic auth for Dogtag REST authorization
            // HTTP: basic auth only (no TLS)
            // skip_mtls: HTTPS with basic auth only (for PQ CAs where NSS cannot
            //   validate ML-DSA-signed agent cert chains during TLS client auth)
            if !is_http && !config.skip_mtls {
                let cert_pem = std::fs::read(&config.agent_cert_file)?;
                let key_pem = std::fs::read(&config.agent_key_file)?;
                let identity = Identity::from_pkcs8_pem(&cert_pem, &key_pem).map_err(|e| {
                    DogtagError::TlsError(format!("Failed to load agent identity: {e}"))
                })?;
                builder = builder.identity(identity);
                info!("Dogtag client: HTTPS with mTLS agent cert");
            } else if !is_http {
                info!("Dogtag client: HTTPS without mTLS (skip_mtls=true, basic auth only)");
            } else {
                info!("Dogtag client: HTTP (no TLS)");
            }

            let ca_pem = std::fs::read(&config.ca_cert_file)?;
            let ca_cert = Certificate::from_pem(&ca_pem).map_err(|e| {
                DogtagError::TlsError(format!("Failed to load CA certificate: {e}"))
            })?;
            builder = builder.add_root_certificate(ca_cert);
        }

        let http = builder
            .build()
            .map_err(|e| DogtagError::TlsError(format!("HTTP client build failed: {e:?}")))?;

        let base_url = config.ca_url.as_str().trim_end_matches('/').to_owned();

        // Basic auth for Dogtag REST API authorization (used on both HTTP and HTTPS)
        let basic_auth = match (&config.username, &config.password) {
            (Some(user), Some(pass)) => {
                info!("Dogtag client: basic auth enabled for REST API");
                Some((user.clone(), pass.clone()))
            }
            _ if is_http => {
                tracing::error!("Dogtag HTTP mode requires explicit username/password in config");
                return Err(DogtagError::ConfigError(
                    "username and password are required for HTTP connections".into(),
                ));
            }
            _ => None,
        };

        Ok(Self {
            http,
            base_url,
            basic_auth,
            retry_max: config.retry_max,
            retry_delay: Duration::from_millis(config.retry_delay_ms),
            ca_api: OnceCell::new(),
        })
    }

    pub async fn health_check(&self) -> DogtagResult<bool> {
        // Try v2 first, fall back to v1 for older Dogtag instances
        for path in ["/pki/v2/info", "/ca/rest/info"] {
            let url = format!("{}{}", self.base_url, path);
            debug!(url = %url, "Dogtag health check");
            match self.do_get(&url).await {
                Ok(resp) if resp.status().is_success() => return Ok(true),
                _ => continue,
            }
        }
        Ok(false)
    }

    /// Which REST API the CA serves, asked once per client.
    ///
    /// Only a 404 from `GET /ca/v2/info` selects v1. Any other failure is
    /// returned and nothing is remembered. A separate probe is needed because
    /// a v2 server also answers 404 for an unknown certificate or request.
    async fn ca_api(&self) -> DogtagResult<CaApi> {
        self.ca_api
            .get_or_try_init(|| async {
                let url = format!("{}/ca/v2/info", self.base_url);
                let resp = self.request_with_retry(|| self.do_get(&url)).await?;
                let status = resp.status();
                if status.is_success() {
                    info!("Dogtag CA serves REST API v2");
                    Ok(CaApi::V2)
                } else if status == StatusCode::NOT_FOUND {
                    info!("Dogtag CA has no REST API v2, using /ca/rest");
                    Ok(CaApi::V1)
                } else {
                    Err(DogtagError::ApiError {
                        status: status.as_u16(),
                        body: crate::bounded_text(resp).await?,
                    })
                }
            })
            .await
            .copied()
    }

    /// The path of a CA REST resource, such as `certs/0x1`.
    pub(crate) async fn ca_path(&self, resource: &str) -> DogtagResult<String> {
        Ok(match self.ca_api().await? {
            CaApi::V2 => format!("/ca/v2/{resource}"),
            CaApi::V1 => format!("/ca/rest/{resource}"),
        })
    }

    /// Open a CA session. The review nonces that approval and revocation send
    /// back are bound to it.
    ///
    /// A failed login is only logged: the request that follows reports what
    /// the server refuses. Errors are those of finding the API version.
    pub(crate) async fn ca_login(&self) -> DogtagResult<()> {
        let login = match self.ca_api().await? {
            CaApi::V2 => self.get("/ca/v2/account/login").await,
            CaApi::V1 => {
                self.post_json("/ca/rest/account/login", &serde_json::json!({}))
                    .await
            }
        };
        match login {
            Ok(r) if r.status().is_success() => info!("Dogtag session login succeeded"),
            Ok(r) => warn!(
                status = r.status().as_u16(),
                "Dogtag session login returned non-200 (continuing)"
            ),
            Err(e) => warn!(error = %e, "Dogtag session login failed (continuing without session)"),
        }
        Ok(())
    }

    pub(crate) async fn get(&self, path: &str) -> DogtagResult<reqwest::Response> {
        let url = format!("{}{}", self.base_url, path);
        self.request_with_retry(|| self.do_get(&url)).await
    }

    pub(crate) async fn post_json<T: serde::Serialize + ?Sized>(
        &self,
        path: &str,
        body: &T,
    ) -> DogtagResult<reqwest::Response> {
        let url = format!("{}{}", self.base_url, path);
        self.do_post_json(&url, body)
            .await
            .map_err(|e| DogtagError::HttpError(e.to_string()))
    }

    pub(crate) async fn post_bytes(
        &self,
        path: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> DogtagResult<reqwest::Response> {
        let url = format!("{}{}", self.base_url, path);
        let ct = content_type.to_owned();
        let mut req = self.http.post(&url).header("Content-Type", &ct).body(body);
        if let Some((ref user, ref pass)) = self.basic_auth {
            req = req.basic_auth(user, Some(pass));
        }
        // A transport failure may occur after commit: never replay a mutation.
        req.send()
            .await
            .map_err(|e| DogtagError::HttpError(e.to_string()))
    }

    pub(crate) async fn get_raw(&self, path: &str) -> DogtagResult<reqwest::Response> {
        let url = format!("{}{}", self.base_url, path);
        self.request_with_retry(|| {
            let mut req = self.http.get(&url);
            if let Some((ref user, ref pass)) = self.basic_auth {
                req = req.basic_auth(user, Some(pass));
            }
            req.send()
        })
        .await
    }

    fn do_get(
        &self,
        url: &str,
    ) -> impl std::future::Future<Output = reqwest::Result<reqwest::Response>> + '_ {
        let mut req = self.http.get(url).header("Accept", "application/json");
        if let Some((ref user, ref pass)) = self.basic_auth {
            req = req.basic_auth(user, Some(pass));
        }
        req.send()
    }

    fn do_post_json<'a, T: serde::Serialize + ?Sized>(
        &'a self,
        url: &'a str,
        body: &'a T,
    ) -> impl std::future::Future<Output = reqwest::Result<reqwest::Response>> + 'a {
        let mut req = self
            .http
            .post(url)
            .header("Accept", "application/json")
            .json(body);
        if let Some((ref user, ref pass)) = self.basic_auth {
            req = req.basic_auth(user, Some(pass));
        }
        req.send()
    }

    async fn request_with_retry<F, Fut>(&self, make_request: F) -> DogtagResult<reqwest::Response>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = reqwest::Result<reqwest::Response>>,
    {
        let mut last_error = None;

        for attempt in 0..=self.retry_max {
            if attempt > 0 {
                debug!(attempt, max = self.retry_max, "Retrying request");
                tokio::time::sleep(self.retry_delay).await;
            }

            match make_request().await {
                Ok(resp) if resp.status().is_server_error() => {
                    let status = resp.status();
                    let body = crate::bounded_text(resp).await?;
                    warn!(
                        attempt,
                        status = status.as_u16(),
                        "Server error, will retry"
                    );
                    last_error = Some(DogtagError::ApiError {
                        status: status.as_u16(),
                        body,
                    });
                }
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    warn!(attempt, error = %e, "Request failed, will retry");
                    last_error = Some(DogtagError::HttpError(e.to_string()));
                }
            }
        }

        Err(last_error.unwrap_or(DogtagError::ApiError {
            status: 0,
            body: "All retry attempts exhausted".into(),
        }))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) async fn json_response<T: serde::de::DeserializeOwned>(
        resp: reqwest::Response,
    ) -> DogtagResult<T> {
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown")
            .to_owned();

        let body = crate::bounded_text(resp).await?;

        if !status.is_success() {
            return Err(DogtagError::ApiError {
                status: status.as_u16(),
                body,
            });
        }

        tracing::debug!(
            body_len = body.len(),
            content_type = %content_type,
            "parsing Dogtag response"
        );

        serde_json::from_str(&body).map_err(|e| {
            let preview = crate::truncate_str(&body, 500);
            DogtagError::ParseError(format!(
                "JSON parse failed (content-type: {content_type}): {e}; body: {preview}"
            ))
        })
    }
}

#[cfg(test)]
mod review_regressions {
    use super::*;
    #[tokio::test]
    async fn mutations_are_not_replayed_after_server_failure() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let count_task = count.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let received = stream.read(&mut request).await.unwrap();
                assert!(received > 0);
                count_task.fetch_add(1, Ordering::SeqCst);
                stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
        });
        let client = DogtagClient {
            http: Client::new(),
            base_url: format!("http://{address}"),
            basic_auth: None,
            retry_max: 3,
            retry_delay: Duration::from_millis(1),
            ca_api: OnceCell::new(),
        };
        assert_eq!(
            client
                .post_json("/issue", &serde_json::json!({}))
                .await
                .unwrap()
                .status(),
            503
        );
        assert_eq!(
            client
                .post_bytes("/cmc", vec![1], "application/pkcs7-mime")
                .await
                .unwrap()
                .status(),
            503
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
        server.abort();
    }
}
