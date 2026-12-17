//! Where the component list comes from.

use crate::error::SdkError;
use crate::repo::{REPO_BASE, Repository, parse_repository, sys_img_url};
use futures::StreamExt;
use futures::future::BoxFuture;

/// Largest repository index accepted, to bound memory use on a hostile response.
const MAX_INDEX_BYTES: usize = 32 * 1024 * 1024;

pub trait ComponentSource: Send + Sync {
    fn name(&self) -> &str;
    /// Whether this source's `frida;` packages and Frida license are taken. Only
    /// [`crate::FridaSource`] says yes; from every other source they are dropped.
    fn provides_frida(&self) -> bool {
        false
    }
    fn fetch<'a>(
        &'a self,
        client: &'a reqwest::Client,
    ) -> BoxFuture<'a, Result<Repository, SdkError>>;
}

/// Google's repository index documents. Archive URLs resolve against the directory of each
/// index URL and the parser rejects anything outside [`REPO_BASE`].
pub struct GoogleRepoSource {
    pub urls: Vec<String>,
}

impl GoogleRepoSource {
    pub fn default_urls() -> Vec<String> {
        vec![
            format!("{REPO_BASE}repository2-3.xml"),
            sys_img_url("google_apis_playstore"),
            sys_img_url("google_apis"),
            sys_img_url("google_apis_tablet"),
        ]
    }

    /// One source per default URL, so a failing system-image index does not hide the rest.
    pub fn default_sources() -> Vec<Box<dyn ComponentSource>> {
        Self::default_urls()
            .into_iter()
            .map(|u| Box::new(GoogleRepoSource { urls: vec![u] }) as Box<dyn ComponentSource>)
            .collect()
    }
}

fn net(e: impl std::fmt::Display) -> SdkError {
    SdkError::Network(e.to_string())
}

async fn fetch_index(client: &reqwest::Client, url: &str) -> Result<String, SdkError> {
    let resp = client.get(url).send().await.map_err(net)?;
    if !resp.status().is_success() {
        return Err(net(format!("HTTP {} for {url}", resp.status())));
    }
    let too_large = || net("repository index too large");
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_INDEX_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(net)?;
        if body.len() + chunk.len() > MAX_INDEX_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|e| SdkError::Xml(e.to_string()))
}

impl ComponentSource for GoogleRepoSource {
    fn name(&self) -> &str {
        self.urls.first().map_or("google", String::as_str)
    }

    fn fetch<'a>(
        &'a self,
        client: &'a reqwest::Client,
    ) -> BoxFuture<'a, Result<Repository, SdkError>> {
        Box::pin(async move {
            let mut merged = Repository {
                licenses: vec![],
                packages: vec![],
            };
            for url in &self.urls {
                let xml = fetch_index(client, url).await?;
                let repo = parse_repository(&xml, url)?;
                merged.licenses.extend(repo.licenses);
                merged.packages.extend(repo.packages);
            }
            Ok(merged)
        })
    }
}
