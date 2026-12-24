use arkret_models_crypto::{
    ContentRecoveryCensusCommitment, ContentRecoveryScopeCleanupAuthorization as Authorization,
    ContentRecoveryScopeCleanupResponseBody as Response,
};

use super::*;

pub const CENSUS_REQUEST_BYTES: usize = 8_388_608;
pub const CENSUS_PAGE_ITEMS: usize = 4096;

fn invalid() -> WireError {
    WireError::Protocol("invalid cleanup census binding, order or bounds".into())
}

fn validate_origin(
    attestation: &Authorization,
    resolution: &AuthenticatedServiceResolution,
) -> Result<()> {
    attestation.validate()?;
    let account = attestation
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(invalid)?;
    if resolution.service_id != account.station_id || resolution.service_kind != "station" {
        return Err(invalid());
    }
    Ok(())
}

impl ContentRecoveryScopeCleanupFinalize {
    pub fn validate(&self) -> Result<()> {
        validate_origin(&self.attestation, &self.origin_resolution)?;
        if arkret_canonical::canonical_json_bytes(self)?.len() > CENSUS_REQUEST_BYTES {
            return Err(invalid());
        }
        Ok(())
    }
}

impl ContentRecoveryScopeCleanupInline {
    /// Includes reconstructed arrays. The transport size limit applies per request.
    pub fn validate(&self) -> Result<()> {
        validate_origin(&self.attestation, &self.origin_resolution)?;
        if self.superseded_endpoints.iter().any(|item| {
            item.authorization_event_ref == self.attestation.replacement.authorization_event_ref
        }) || self.attestation.census_commitment
            != ContentRecoveryCensusCommitment::from_arrays(
                &self.predecessor_authorization_event_refs,
                &self.superseded_endpoints,
            )?
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn finalize(&self) -> ContentRecoveryScopeCleanupFinalize {
        ContentRecoveryScopeCleanupFinalize {
            attestation: self.attestation.clone(),
            origin_resolution: self.origin_resolution.clone(),
        }
    }

    pub fn intent(&self) -> ContentRecoveryCensusIntent {
        let auth = &self.attestation;
        ContentRecoveryCensusIntent {
            replacement: auth.replacement.clone(),
            inventory_entry: auth.inventory_entry.clone(),
            inventory_digest: auth.inventory_digest.clone(),
            nonce_base64url: auth.nonce_base64url.clone(),
        }
    }

    /// For paged delivery, refresh the last challenge and signature after all pages are staged.
    pub fn delivery_parts(
        &self,
        governance_generation: u64,
    ) -> Result<Vec<ContentRecoveryScopeCleanupSource>> {
        use ContentRecoveryScopeCleanupSource as Source;
        self.validate()?;
        let finalize = self.finalize();
        finalize.validate()?;
        let mut parts = Vec::new();
        if arkret_canonical::canonical_json_bytes(self)?.len() <= CENSUS_REQUEST_BYTES {
            return Ok(vec![Source::Inline(self.clone())]);
        }
        let auth = &self.attestation;
        let intent = self.intent();
        let origin = &self.origin_resolution.service_id;
        append_pages(
            &mut parts,
            &self.predecessor_authorization_event_refs,
            |start_index, items| {
                Source::Predecessors(ContentRecoveryPredecessorPage {
                    intent: intent.clone(),
                    source_service_id: origin.clone(),
                    destination_service_id: auth.destination_service_id.clone(),
                    governance_generation,
                    census_commitment: auth.census_commitment.clone(),
                    array_kind:
                        ContentRecoveryPredecessorPageKind::PredecessorAuthorizationEventIds,
                    start_index,
                    items,
                })
            },
        )?;
        append_pages(
            &mut parts,
            &self.superseded_endpoints,
            |start_index, items| {
                Source::Superseded(ContentRecoverySupersededPage {
                    intent: intent.clone(),
                    source_service_id: origin.clone(),
                    destination_service_id: auth.destination_service_id.clone(),
                    governance_generation,
                    census_commitment: auth.census_commitment.clone(),
                    array_kind: ContentRecoverySupersededPageKind::SupersededEndpoints,
                    start_index,
                    items,
                })
            },
        )?;
        parts.push(Source::Finalize(finalize));
        Ok(parts)
    }
}

fn append_pages<T: Clone + Serialize>(
    parts: &mut Vec<ContentRecoveryScopeCleanupSource>,
    items: &[T],
    build: impl Fn(u64, Vec<T>) -> ContentRecoveryScopeCleanupSource,
) -> Result<()> {
    let mut start = 0;
    while start < items.len() {
        let mut bytes = arkret_canonical::canonical_json_bytes(&build(start as u64, vec![]))?.len();
        let mut end = start;
        for item in items[start..].iter().take(CENSUS_PAGE_ITEMS) {
            bytes += usize::from(end > start) + arkret_canonical::canonical_json_bytes(item)?.len();
            if bytes > CENSUS_REQUEST_BYTES {
                break;
            }
            end += 1;
        }
        if start == end {
            return Err(invalid());
        }
        parts.push(build(start as u64, items[start..end].to_vec()));
        start = end;
    }
    Ok(())
}

impl ContentRecoveryCensusIntent {
    pub fn validate(&self, source: &arkret_wire::DidCoreId) -> Result<()> {
        self.replacement.validate()?;
        self.inventory_entry
            .validate_for_replacement(&self.replacement)?;
        let bytes =
            arkret_canonical::base64url_decode(&self.nonce_base64url).map_err(|_| invalid())?;
        if !self.inventory_digest.as_str().starts_with("sha256:")
            || self
                .replacement
                .actor_id
                .as_account_id()
                .is_none_or(|id| &id.station_id != source)
            || bytes.len() != 32
            || arkret_canonical::base64url_encode(&bytes) != self.nonce_base64url
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn intent_digest(&self) -> Result<Hash> {
        Authorization::intent_digest_for(
            &self.replacement,
            &self.inventory_digest,
            &self.inventory_entry,
            &self.nonce_base64url,
        )
    }
}

impl ContentRecoveryScopeCleanupSource {
    pub fn validate_shape(&self) -> Result<()> {
        if arkret_canonical::canonical_json_bytes(self)?.len() > CENSUS_REQUEST_BYTES {
            return Err(invalid());
        }
        let (start, len, count) = match self {
            Self::Inline(row) => return row.validate(),
            Self::Finalize(row) => return row.validate(),
            Self::Predecessors(page) => {
                page.intent.validate(&page.source_service_id)?;
                page.census_commitment.validate()?;
                ContentRecoveryCensusCommitment::from_arrays(&page.items, &[])?;
                (
                    page.start_index,
                    page.items.len(),
                    page.census_commitment.predecessor_count,
                )
            }
            Self::Superseded(page) => {
                page.intent.validate(&page.source_service_id)?;
                page.census_commitment.validate()?;
                ContentRecoveryCensusCommitment::from_arrays(&[], &page.items)?;
                if page.items.iter().any(|item| {
                    item.authorization_event_ref == page.intent.replacement.authorization_event_ref
                }) {
                    return Err(invalid());
                }
                (
                    page.start_index,
                    page.items.len(),
                    page.census_commitment.superseded_count,
                )
            }
        };
        if !(1..=CENSUS_PAGE_ITEMS).contains(&len)
            || start.checked_add(len as u64).is_none_or(|end| end > count)
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn validate_response(&self, response: &Response) -> Result<()> {
        match self {
            Self::Inline(row) => response.validate_for_source(&row.attestation),
            Self::Finalize(row) => response.validate_for_source(&row.attestation),
            _ if matches!(response, Response::Staged(_)) => Ok(()),
            _ => Err(invalid()),
        }
    }
}
