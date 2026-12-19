use arkret_wire::Did;

use super::basics::*;
use crate::helpers::*;
use crate::*;

/// Limited `did:web` resolver backed by explicitly registered documents.
#[derive(Clone, Debug, Default)]
pub struct DidWebResolver {
    documents: BTreeMap<Did, W3cDidDocument>,
}

/// Host-fetched `did:web` document response validated by the SDK.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidWebDocumentHttpResponse {
    pub url: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl DidWebResolver {
    /// Create an empty `did:web` resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a limited `did:web` document.
    pub fn insert(&mut self, document: W3cDidDocument) -> Result<()> {
        if document.id.method() != "web" || did_web_document_url(&document.id).is_none() {
            return Err(IdentityError::Protocol(
                "unsupported did:web form".to_owned(),
            ));
        }
        document.validate()?;
        self.documents.insert(document.id.clone(), document);
        Ok(())
    }

    /// Return the HTTPS DID document URL for the limited supported form.
    pub fn document_url(did: &Did) -> Result<String> {
        did_web_document_url(did)
            .ok_or_else(|| IdentityError::Protocol("unsupported did:web form".to_owned()))
    }

    /// Validate a host-fetched HTTPS response and cache the DID document.
    pub fn insert_from_https_response(
        &mut self,
        did: &Did,
        response: DidWebDocumentHttpResponse,
    ) -> Result<W3cDidDocument> {
        let expected_url = Self::document_url(did)?;
        if response.url != expected_url {
            return Err(IdentityError::Protocol(
                "did:web response URL mismatch".to_owned(),
            ));
        }
        if !is_allowed_did_web_content_type(&response.content_type) {
            return Err(IdentityError::Protocol(
                "unsupported did:web content type".to_owned(),
            ));
        }
        if response.body.len() > DID_WEB_MAX_DOCUMENT_BYTES {
            return Err(IdentityError::Protocol(
                "did:web document exceeds size limit".to_owned(),
            ));
        }
        let document: W3cDidDocument = serde_json::from_value(
            arkret_canonical::parse_json_rejecting_duplicate_keys_within(
                &response.body,
                DID_WEB_MAX_DOCUMENT_BYTES,
            )?,
        )?;
        if &document.id != did {
            return Err(IdentityError::Protocol(
                "did:web document id mismatch".to_owned(),
            ));
        }
        self.insert(document.clone())?;
        Ok(document)
    }
}

impl DidResolver for DidWebResolver {
    fn supports(&self, did: &Did) -> bool {
        did.method() == "web" && did_web_document_url(did).is_some()
    }

    fn resolve_did(&self, did: &Did) -> Result<ResolvedDid> {
        if !self.supports(did) {
            return Err(IdentityError::Protocol(
                "unsupported DID method for did:web resolver".to_owned(),
            ));
        }
        // Bare `did:web` publishes no log and no witness set: its only evidence
        // is the document served over TLS. The receipt therefore degrades to an
        // empty proof array rather than to an invented placeholder.
        self.documents
            .get(did)
            .cloned()
            .map(ResolvedDid::proofless)
            .ok_or_else(|| IdentityError::Protocol("did:web document not found".to_owned()))
    }
}
