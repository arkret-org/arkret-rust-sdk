//! Registered, caller-authorized Realm reads using the shared wire DTOs.
use arkret_models_kernel::governance::realm_governance::{
    RealmLinkDirection, RealmLinkKind, RealmLinkList, RealmLinkListQuery, RealmLinkPage,
    RealmLinkView, RealmOrganizationRelationshipList, RealmOrganizationRelationshipPage,
};
use arkret_wire::{Cursor, RealmId, ServiceOperationId as Operation};

use crate::request::bind;
use crate::{Client, Error, Result};

// Bound the aggregate convenience methods independently of the server cursor.
// Callers needing larger enumerations can consume individually validated pages.
const MAX_AGGREGATE_PAGES: usize = 1024;
const MAX_AGGREGATE_ENTRIES: usize = 100_000;

impl Client {
    pub async fn realm_links_list(
        &self,
        realm: &RealmId,
        direction: RealmLinkDirection,
        allow: Option<&[RealmLinkKind]>,
    ) -> Result<RealmLinkList> {
        let mut query = RealmLinkListQuery {
            direction,
            allowed_link_kinds: allow.map(<[RealmLinkKind]>::to_vec),
            ..Default::default()
        };
        let mut links = Vec::<RealmLinkView>::new();
        let mut seen = std::collections::BTreeSet::new();
        loop {
            if seen.len() == MAX_AGGREGATE_PAGES {
                return Err(Error::Protocol(
                    "Realm link pagination page budget exceeded".into(),
                ));
            }
            let page = self.realm_links_page(realm, &query).await?;
            if links.len().saturating_add(page.links.len()) > MAX_AGGREGATE_ENTRIES {
                return Err(Error::Protocol(
                    "Realm link pagination entry budget exceeded".into(),
                ));
            }
            if let (Some(last), Some(first)) = (links.last(), page.links.first())
                && last.ordering_key() >= first.ordering_key()
            {
                return Err(Error::Protocol("Realm link page order regressed".into()));
            }
            links.extend(page.links);
            let Some(cursor) = page.next_cursor else {
                break;
            };
            if !seen.insert(cursor.clone()) {
                return Err(Error::Protocol("Realm link continuation repeated".into()));
            }
            query.cursor = Some(cursor);
        }
        let list = RealmLinkList {
            realm_id: realm.clone(),
            direction,
            links,
        };
        list.validate_for_request(realm, direction, allow)?;
        Ok(list)
    }

    pub async fn realm_links_page(
        &self,
        realm: &RealmId,
        typed_query: &RealmLinkListQuery,
    ) -> Result<RealmLinkPage> {
        let pairs = typed_query
            .to_query_pairs()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let builder = self
            .operation_request(bind(Operation::SelfRealmLinkReadListV1, realm)?)?
            .query(&pairs);
        let page: RealmLinkPage = self.send_json(builder).await?;
        page.validate_for_request(
            realm,
            typed_query.direction,
            typed_query.allowed_link_kinds.as_deref(),
        )?;
        if page.links.len() > usize::from(typed_query.limit.unwrap_or(500))
            || (page.has_more && page.next_cursor == typed_query.cursor)
        {
            return Err(Error::Protocol(
                "invalid Realm link continuation or limit".into(),
            ));
        }
        Ok(page)
    }

    pub async fn realm_organizations_list(
        &self,
        realm_id: &RealmId,
    ) -> Result<RealmOrganizationRelationshipList> {
        let mut result = RealmOrganizationRelationshipList {
            realm_id: realm_id.clone(),
            relationships: Vec::new(),
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut cursor: Option<Cursor> = None;
        loop {
            if seen.len() == MAX_AGGREGATE_PAGES {
                return Err(Error::Protocol(
                    "Realm Organization pagination page budget exceeded".into(),
                ));
            }
            let mut builder = self
                .operation_request(bind(Operation::SelfRealmOrganizationReadListV1, realm_id)?)?;
            if let Some(cursor) = &cursor {
                builder = builder.query(&[("cursor", cursor.as_str())]);
            }
            let page: RealmOrganizationRelationshipPage = self.send_json(builder).await?;
            page.validate()?;
            if result
                .relationships
                .len()
                .saturating_add(page.relationships.len())
                > MAX_AGGREGATE_ENTRIES
            {
                return Err(Error::Protocol(
                    "Realm Organization pagination entry budget exceeded".into(),
                ));
            }
            // The authenticated path is the sole Realm binding for this page.
            if let (Some(last), Some(first)) =
                (result.relationships.last(), page.relationships.first())
                && last.ordering_key() >= first.ordering_key()
            {
                return Err(Error::Protocol(
                    "Realm organization page order regressed".into(),
                ));
            }
            result.relationships.extend(page.relationships);
            let Some(next) = page.next_cursor else { break };
            if !seen.insert(next.clone()) {
                return Err(Error::Protocol(
                    "Realm Organization continuation repeated".into(),
                ));
            }
            cursor = Some(next);
        }
        Ok(result)
    }
}

use arkret_models_collaboration::objects::queries::{SearchRequestBody, SearchResponseBody};
use arkret_models_collaboration::objects::query_projection::{SpacePage, StrandPage};

fn projection_query(
    include_terminal: bool,
    cursor: Option<&Cursor>,
    limit: u16,
) -> Result<Vec<(&'static str, String)>> {
    if !(1..=500).contains(&limit) {
        return Err(Error::Protocol("projection limit outside 1..=500".into()));
    }
    let mut query = vec![
        ("include_terminal", include_terminal.to_string()),
        ("limit", limit.to_string()),
    ];
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor.to_string()));
    }
    Ok(query)
}

impl Client {
    /// Derived projection only. The caller retains the authoritative Event history.
    pub async fn space_page(
        &self,
        realm: &RealmId,
        include_terminal: bool,
        cursor: Option<&Cursor>,
        limit: u16,
    ) -> Result<SpacePage> {
        let builder = self
            .operation_request(bind(Operation::SelfSpaceReadListV1, realm)?)?
            .query(&projection_query(include_terminal, cursor, limit)?);
        let page: SpacePage = self.send_json(builder).await?;
        page.validate(realm)?;
        if page.spaces.len() > usize::from(limit)
            || cursor.is_some() && page.next_cursor.as_ref() == cursor
        {
            return Err(Error::Protocol(
                "invalid Space page limit or continuation".into(),
            ));
        }
        Ok(page)
    }

    pub async fn strand_page(
        &self,
        realm: &RealmId,
        include_terminal: bool,
        cursor: Option<&Cursor>,
        limit: u16,
    ) -> Result<StrandPage> {
        let builder = self
            .operation_request(bind(Operation::SelfStrandReadListV1, realm)?)?
            .query(&projection_query(include_terminal, cursor, limit)?);
        let page: StrandPage = self.send_json(builder).await?;
        page.validate(realm)?;
        if page.strands.len() > usize::from(limit)
            || cursor.is_some() && page.next_cursor.as_ref() == cursor
        {
            return Err(Error::Protocol(
                "invalid Strand page limit or continuation".into(),
            ));
        }
        Ok(page)
    }

    /// The caller must establish plaintext search eligibility before sending the query.
    pub async fn search_realm_content(
        &self,
        realm: &RealmId,
        request: &SearchRequestBody,
    ) -> Result<SearchResponseBody> {
        request.validate()?;
        let page: SearchResponseBody = self
            .send_operation(
                bind(Operation::SelfRealmContentReadSearchV1, realm)?,
                request,
            )
            .await?;
        page.validate()?;
        if request
            .limit
            .is_some_and(|limit| page.matches.len() > limit as usize)
            || request.cursor.is_some() && request.cursor == page.next_cursor
        {
            return Err(Error::Protocol(
                "invalid search page limit or continuation".into(),
            ));
        }
        Ok(page)
    }
}

#[test]
fn projection_limits_follow_the_registered_query_bounds() {
    for limit in [0, 501] {
        assert!(projection_query(false, None, limit).is_err());
    }
    for limit in [1, 500] {
        assert!(projection_query(true, None, limit).is_ok());
    }
}
