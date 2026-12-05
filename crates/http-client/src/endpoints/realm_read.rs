//! Registered, caller-authorized Realm reads using the shared wire DTOs.
use arkret_models_collaboration::governance::realm_governance::{
    RealmLinkDirection, RealmLinkKind, RealmLinkList, RealmLinkListQuery, RealmLinkPage,
    RealmOrganizationRelationshipList, RealmOrganizationRelationshipPage,
};
use arkret_wire::{Cursor, RealmId};

use crate::{Client, Error, Result};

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
        let mut links = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let page = self.realm_links_page(realm, &query).await?;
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
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in typed_query
            .to_query_pairs()
            .map_err(|error| Error::Protocol(error.to_string()))?
        {
            query.append_pair(key, &value);
        }
        let page: RealmLinkPage = self
            .get(&format!(
                "/_arkret/self/realms/{realm}/links?{}",
                query.finish()
            ))
            .await?;
        page.validate_for_request(
            realm,
            typed_query.direction,
            typed_query.allowed_link_kinds.as_deref(),
        )?;
        Ok(page)
    }

    pub async fn realm_organizations_list(
        &self,
        realm_id: &RealmId,
    ) -> Result<RealmOrganizationRelationshipList> {
        let mut result = RealmOrganizationRelationshipList {
            realm_id: realm_id.clone(),
            relationships: Vec::new(),
            declared_organization_hint_ids: Vec::new(),
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut cursor: Option<Cursor> = None;
        loop {
            let path = if let Some(cursor) = &cursor {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("cursor", cursor.as_str())
                    .finish();
                format!("/_arkret/self/realms/{realm_id}/organizations?{query}")
            } else {
                format!("/_arkret/self/realms/{realm_id}/organizations")
            };
            let page: RealmOrganizationRelationshipPage = self.get(&path).await?;
            page.validate()?;
            if &page.realm_id != realm_id {
                return Err(Error::Protocol(
                    "Realm Organization page belongs to another Realm".into(),
                ));
            }
            result.relationships.extend(page.relationships);
            result
                .declared_organization_hint_ids
                .extend(page.declared_organization_hint_ids);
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
