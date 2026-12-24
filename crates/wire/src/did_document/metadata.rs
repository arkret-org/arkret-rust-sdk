use super::*;

pub(super) fn normalized_metadata(value: Option<&Value>) -> Result<Value> {
    let Some(value) = value else {
        return Ok(serde_json::json!({}));
    };
    let object = value
        .as_object()
        .ok_or_else(|| protocol_error("metadata must be an object"))?;
    if object.keys().any(|name| name != "primary_handle") {
        return Err(protocol_error("metadata contains an unknown member"));
    }
    if let Some(primary_handle) = object.get("primary_handle")
        && primary_handle.as_str().is_none()
    {
        return Err(protocol_error("metadata.primary_handle must be a string"));
    }
    Ok(Value::Object(object.clone()))
}

pub(super) fn convenience_verification_methods(
    document: &W3cDidDocument,
) -> Result<BTreeMap<String, Value>> {
    let mut methods = BTreeMap::new();
    for (key_id, public_key) in &document.verification_methods {
        let verification_method = if key_id.starts_with("did:") && key_id.contains('#') {
            key_id.clone()
        } else {
            format!("{}#{}", document.id, key_id.trim_start_matches('#'))
        };
        insert_verification_method(
            &mut methods,
            serde_json::json!({
                "verification_method": verification_method,
                "controller_did": document.id,
                "verification_method_suite": "Multikey",
                "public_key_material": { "publicKeyMultibase": public_key },
                "extensions": [],
            }),
        )?;
    }
    Ok(methods)
}

pub(super) fn normalize_w3c_document(document: &W3cDidDocument) -> Result<Value> {
    let properties = document
        .raw_properties
        .clone()
        .into_iter()
        .collect::<serde_json::Map<_, _>>();
    if properties.contains_key("did")
        || properties.contains_key("contexts")
        || properties.contains_key("verification_methods")
    {
        return Err(protocol_error(
            "raw W3C document mixes normalized projection member names",
        ));
    }
    if properties
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| id != document.id.as_str())
    {
        return Err(protocol_error("id differs from the verified DID"));
    }

    let contexts = match properties.get("@context") {
        None => Vec::new(),
        Some(Value::Array(contexts)) => contexts.clone(),
        Some(Value::String(context)) => vec![Value::String(context.clone())],
        Some(_) => return Err(protocol_error("@context must be a string or array")),
    };
    if contexts
        .iter()
        .any(|context| !context.is_string() && !context.is_object())
    {
        return Err(protocol_error("@context contains an invalid value"));
    }
    let controller_dids = sorted_unique_strings("controller", properties.get("controller"))?;
    let also_known_as = if properties.contains_key("alsoKnownAs") {
        let raw_aliases = properties
            .get("alsoKnownAs")
            .and_then(Value::as_array)
            .and_then(|aliases| {
                aliases
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| protocol_error("alsoKnownAs must be a string array"))?;
        if raw_aliases
            != document
                .also_known_as
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        {
            return Err(protocol_error(
                "alsoKnownAs differs from the verified convenience index",
            ));
        }
        sorted_unique_strings("alsoKnownAs", properties.get("alsoKnownAs"))?
    } else {
        let mut aliases = document.also_known_as.clone();
        aliases.sort();
        if aliases.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(protocol_error("alsoKnownAs contains a duplicate value"));
        }
        aliases.into_iter().map(Value::String).collect()
    };

    let mut methods = if let Some(raw_methods) = properties.get("verificationMethod") {
        let raw_index = verification_method_index(raw_methods).map_err(protocol_error)?;
        if raw_index != document.verification_methods {
            return Err(protocol_error(
                "verificationMethod differs from the verified convenience index",
            ));
        }
        match raw_methods {
            Value::Array(raw_methods) => {
                let mut methods = BTreeMap::new();
                for method in raw_methods {
                    let method = normalize_w3c_verification_method(method)?;
                    insert_verification_method(&mut methods, method)?;
                }
                methods
            }
            _ => return Err(protocol_error("verificationMethod must be an array")),
        }
    } else {
        convenience_verification_methods(document)?
    };

    let authentication = normalize_relationship(
        &document.id,
        "authentication",
        properties.get("authentication"),
        &mut methods,
    )?;
    let assertion_methods = normalize_relationship(
        &document.id,
        "assertionMethod",
        properties.get("assertionMethod"),
        &mut methods,
    )?;
    let key_agreements = normalize_relationship(
        &document.id,
        "keyAgreement",
        properties.get("keyAgreement"),
        &mut methods,
    )?;
    let capability_invocations = normalize_relationship(
        &document.id,
        "capabilityInvocation",
        properties.get("capabilityInvocation"),
        &mut methods,
    )?;
    let capability_delegations = normalize_relationship(
        &document.id,
        "capabilityDelegation",
        properties.get("capabilityDelegation"),
        &mut methods,
    )?;

    Ok(serde_json::json!({
        "did": document.id,
        "contexts": contexts,
        "controller_dids": controller_dids,
        "also_known_as": also_known_as,
        "verification_methods": methods.into_values().collect::<Vec<_>>(),
        "authentication": authentication,
        "assertion_methods": assertion_methods,
        "key_agreements": key_agreements,
        "capability_invocations": capability_invocations,
        "capability_delegations": capability_delegations,
        "services": normalize_w3c_services(properties.get("service"))?,
        "metadata": normalized_metadata(properties.get("metadata"))?,
        "extensions": normalized_extensions(&properties, W3C_DOCUMENT_MEMBERS),
    }))
}

pub(super) fn normalize_projection_document(document: &W3cDidDocument) -> Result<Value> {
    let properties = document
        .raw_properties
        .clone()
        .into_iter()
        .collect::<serde_json::Map<_, _>>();
    if properties.contains_key("id")
        || properties.contains_key("@context")
        || properties.contains_key("verificationMethod")
    {
        return Err(protocol_error(
            "normalized projection mixes raw W3C member names",
        ));
    }
    if properties
        .get("did")
        .and_then(Value::as_str)
        .is_none_or(|did| did != document.id.as_str())
    {
        return Err(protocol_error("did differs from the verified DID"));
    }
    if properties
        .keys()
        .any(|name| !NORMALIZED_DOCUMENT_MEMBERS.contains(&name.as_str()))
    {
        return Err(protocol_error(
            "normalized projection contains an unknown top-level member",
        ));
    }

    let contexts = properties
        .get("contexts")
        .and_then(Value::as_array)
        .ok_or_else(|| protocol_error("contexts must be an array"))?
        .clone();
    if contexts
        .iter()
        .any(|context| !context.is_string() && !context.is_object())
    {
        return Err(protocol_error("contexts contains an invalid value"));
    }
    let controller_dids =
        sorted_unique_strings("controller_dids", properties.get("controller_dids"))?;
    let also_known_as = sorted_unique_strings("also_known_as", properties.get("also_known_as"))?;

    let raw_methods = properties
        .get("verification_methods")
        .and_then(Value::as_array)
        .ok_or_else(|| protocol_error("verification_methods must be an array"))?;
    let mut methods = BTreeMap::new();
    for method in raw_methods {
        let method = normalize_projection_verification_method(method)?;
        insert_verification_method(&mut methods, method)?;
    }
    let method_values = methods.values().cloned().collect::<Vec<_>>();
    let raw_index = normalized_verification_method_index(&Value::Array(method_values.clone()))
        .map_err(protocol_error)?;
    if raw_index != document.verification_methods {
        return Err(protocol_error(
            "verification_methods differs from the verified convenience index",
        ));
    }
    let raw_aliases = properties
        .get("also_known_as")
        .and_then(Value::as_array)
        .and_then(|aliases| {
            aliases
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| protocol_error("also_known_as must be a string array"))?;
    if raw_aliases
        != document
            .also_known_as
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
    {
        return Err(protocol_error(
            "also_known_as differs from the verified convenience index",
        ));
    }

    Ok(serde_json::json!({
        "did": document.id,
        "contexts": contexts,
        "controller_dids": controller_dids,
        "also_known_as": also_known_as,
        "verification_methods": method_values,
        "authentication": normalize_projection_relationship(
            "authentication",
            properties.get("authentication"),
            &methods,
        )?,
        "assertion_methods": normalize_projection_relationship(
            "assertion_methods",
            properties.get("assertion_methods"),
            &methods,
        )?,
        "key_agreements": normalize_projection_relationship(
            "key_agreements",
            properties.get("key_agreements"),
            &methods,
        )?,
        "capability_invocations": normalize_projection_relationship(
            "capability_invocations",
            properties.get("capability_invocations"),
            &methods,
        )?,
        "capability_delegations": normalize_projection_relationship(
            "capability_delegations",
            properties.get("capability_delegations"),
            &methods,
        )?,
        "services": normalize_projection_services(properties.get("services"))?,
        "metadata": normalized_metadata(properties.get("metadata"))?,
        "extensions": normalize_extension_rows("extensions", properties.get("extensions"))?,
    }))
}

/// Construct the sole Arkret v1 normalized DID Document projection used by
/// `document_digest`. Resolver/convenience metadata such as `updated` is
/// deliberately outside this preimage; unknown DID Document extensions remain
/// losslessly bound through sorted extension rows.
pub fn normalized_did_document(document: &W3cDidDocument) -> Result<Value> {
    document.validate()?;
    let normalized = if document.raw_properties.contains_key("did") {
        normalize_projection_document(document)?
    } else {
        normalize_w3c_document(document)?
    };
    if arkret_canonical::canonical_json_bytes(&normalized)?.len() > 262_144 {
        return Err(protocol_error(
            "normalized DID document exceeds the canonical byte limit",
        ));
    }
    crate::OrganizationGovernance::from_normalized(&normalized)?;
    Ok(normalized)
}

/// The closed canonical Arkret projection, decoded independently of the
/// external W3C DID document format.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct NormalizedDidDocument(pub(super) W3cDidDocument);

impl std::ops::Deref for NormalizedDidDocument {
    type Target = W3cDidDocument;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl NormalizedDidDocument {
    /// Explicitly expand the canonical projection for W3C method consumers.
    /// Check the round trip so extension names cannot overwrite W3C members.
    pub fn to_w3c(&self) -> Result<W3cDidDocument> {
        fn extensions(target: &mut serde_json::Map<String, Value>, source: &Value) -> Result<()> {
            for row in source
                .as_array()
                .ok_or_else(|| protocol_error("invalid extension rows"))?
            {
                let name = row["name"]
                    .as_str()
                    .ok_or_else(|| protocol_error("invalid extension name"))?;
                if target
                    .insert(name.to_owned(), row["value"].clone())
                    .is_some()
                {
                    return Err(protocol_error("extension collides with W3C member"));
                }
            }
            Ok(())
        }
        let projection = normalized_did_document(&self.0)?;
        let mut methods = Vec::new();
        for method in projection["verification_methods"]
            .as_array()
            .expect("validated projection")
        {
            let mut raw = serde_json::json!({"id":method["verification_method"],"controller":method["controller_did"],"type":method["verification_method_suite"]}).as_object().expect("object").clone();
            for (name, value) in method["public_key_material"]
                .as_object()
                .expect("validated key material")
            {
                if raw.insert(name.clone(), value.clone()).is_some() {
                    return Err(protocol_error("key material collides with W3C member"));
                }
            }
            extensions(&mut raw, &method["extensions"])?;
            methods.push(Value::Object(raw));
        }
        let mut services = Vec::new();
        for service in projection["services"]
            .as_array()
            .expect("validated projection")
        {
            let mut raw = serde_json::json!({"id":service["uri"],"type":service["protocol_names"],"serviceEndpoint":service["endpoint"]}).as_object().expect("object").clone();
            extensions(&mut raw, &service["extensions"])?;
            services.push(Value::Object(raw));
        }
        let mut raw = serde_json::json!({"id":projection["did"],"@context":projection["contexts"],"controller":projection["controller_dids"],"alsoKnownAs":projection["also_known_as"],"verificationMethod":methods,"service":services,"metadata":projection["metadata"]}).as_object().expect("object").clone();
        for (normalized, w3c) in [
            ("authentication", "authentication"),
            ("assertion_methods", "assertionMethod"),
            ("key_agreements", "keyAgreement"),
            ("capability_invocations", "capabilityInvocation"),
            ("capability_delegations", "capabilityDelegation"),
        ] {
            let values = projection[normalized]
                .as_array()
                .expect("validated relationship")
                .iter()
                .map(|entry| entry["verification_method"].clone())
                .collect();
            raw.insert(w3c.to_owned(), Value::Array(values));
        }
        extensions(&mut raw, &projection["extensions"])?;
        let document: W3cDidDocument = serde_json::from_value(Value::Object(raw))?;
        if normalized_did_document(&document)? != projection {
            return Err(protocol_error(
                "normalized DID cannot be expanded without changing its projection",
            ));
        }
        Ok(document)
    }
}

impl TryFrom<&W3cDidDocument> for NormalizedDidDocument {
    type Error = WireError;
    fn try_from(document: &W3cDidDocument) -> Result<Self> {
        let value = normalized_did_document(document)?;
        serde_json::from_value(value).map_err(Into::into)
    }
}

impl TryFrom<W3cDidDocument> for NormalizedDidDocument {
    type Error = WireError;
    fn try_from(document: W3cDidDocument) -> Result<Self> {
        Self::try_from(&document)
    }
}

impl Serialize for NormalizedDidDocument {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        normalized_did_document(&self.0)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NormalizedDidDocument {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let raw_properties: BTreeMap<String, Value> =
            serde_json::from_value(value.clone()).map_err(serde::de::Error::custom)?;
        let id = raw_properties
            .get("did")
            .cloned()
            .ok_or_else(|| serde::de::Error::custom("normalized DID projection requires did"))?;
        let verification_methods = raw_properties.get("verification_methods").ok_or_else(|| {
            serde::de::Error::custom("normalized DID projection requires verification_methods")
        })?;
        let aliases = raw_properties
            .get("also_known_as")
            .cloned()
            .ok_or_else(|| {
                serde::de::Error::custom("normalized DID projection requires also_known_as")
            })?;
        let document = W3cDidDocument {
            id: serde_json::from_value(id).map_err(serde::de::Error::custom)?,
            verification_methods: normalized_verification_method_index(verification_methods)
                .map_err(serde::de::Error::custom)?,
            also_known_as: serde_json::from_value(aliases).map_err(serde::de::Error::custom)?,
            updated_at: None,
            raw_properties,
        };
        if normalized_did_document(&document).map_err(serde::de::Error::custom)? != value {
            return Err(serde::de::Error::custom(
                "DID projection member is not normalized",
            ));
        }
        Ok(Self(document))
    }
}

/// Compute the only Arkret v1 `document_digest`: SHA-256 over RFC 8785 JCS of
/// [`normalized_did_document`]. Raw resolver bytes, when retained as internal
/// evidence, use the separately named `raw_document_digest` contract.
pub fn normalized_did_document_digest(document: &W3cDidDocument) -> Result<crate::Hash> {
    Ok(crate::Hash::new(arkret_canonical::canonical_sha256(
        &normalized_did_document(document)?,
    )?)?)
}

pub(super) fn verification_method_index(
    value: &Value,
) -> std::result::Result<BTreeMap<String, String>, String> {
    let Some(methods) = value.as_array() else {
        return Err("verificationMethod must be an array".into());
    };
    let mut index = BTreeMap::new();
    for method in methods {
        let object = method
            .as_object()
            .ok_or("verificationMethod entry must be an object")?;
        let key_id = object
            .get("id")
            .and_then(Value::as_str)
            .ok_or("verificationMethod entry omits id")?;
        let normalized =
            normalize_w3c_verification_method(method).map_err(|error| error.to_string())?;
        let material = normalized
            .get("public_key_material")
            .and_then(Value::as_object)
            .ok_or("verificationMethod has no key material")?;
        let key = material
            .get("publicKeyMultibase")
            .or_else(|| material.get("publicKeyJwk"))
            .or_else(|| material.values().next())
            .ok_or("verificationMethod has no key material")?;
        let key = key
            .as_str()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| key.to_string());
        if index.insert(key_id.to_owned(), key).is_some() {
            return Err("duplicate verificationMethod id".into());
        }
    }
    Ok(index)
}

pub(super) fn normalized_verification_method_index(
    value: &Value,
) -> std::result::Result<BTreeMap<String, String>, String> {
    let Value::Array(methods) = value else {
        return Err("verification_methods must be an array".to_owned());
    };
    let mut out = BTreeMap::new();
    for method in methods {
        let Value::Object(object) = method else {
            continue;
        };
        let Some(key_id) = object
            .get("verification_method")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        else {
            continue;
        };
        let public_key = object
            .get("public_key_material")
            .and_then(Value::as_object)
            .and_then(|material| {
                material
                    .get("publicKeyMultibase")
                    .or_else(|| material.get("publicKeyJwk"))
                    .or_else(|| material.values().next())
            })
            .map(|value| {
                value
                    .as_str()
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| value.to_string())
            })
            .unwrap_or_default();
        out.insert(key_id, public_key);
    }
    Ok(out)
}

impl Serialize for W3cDidDocument {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut properties = self.raw_properties.clone();
        if properties.contains_key("did") {
            return Err(serde::ser::Error::custom(
                "normalized DID projections require NormalizedDidDocument",
            ));
        }
        properties.insert("id".to_owned(), Value::String(self.id.to_string()));

        let keep_raw_verification_methods = properties
            .get("verificationMethod")
            .and_then(|value| verification_method_index(value).ok())
            .is_some_and(|index| index == self.verification_methods);
        if !keep_raw_verification_methods {
            if self.verification_methods.is_empty() {
                properties.remove("verificationMethod");
            } else {
                properties.insert(
                    "verificationMethod".to_owned(),
                    Value::Array(self.verification_methods.iter().map(|(id, key)| serde_json::json!({
                        "id": if id.starts_with("did:") { id.clone() } else { format!("{}#{}", self.id, id.trim_start_matches('#')) },
                        "controller": self.id, "type": "Multikey", "publicKeyMultibase": key
                    })).collect()),
                );
            }
        }

        let keep_raw_aliases = properties
            .get("alsoKnownAs")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().map(Value::as_str).collect::<Option<Vec<_>>>()
                    == Some(self.also_known_as.iter().map(String::as_str).collect())
            });
        if !keep_raw_aliases {
            if self.also_known_as.is_empty() {
                properties.remove("alsoKnownAs");
            } else {
                properties.insert(
                    "alsoKnownAs".to_owned(),
                    serde_json::to_value(&self.also_known_as).map_err(serde::ser::Error::custom)?,
                );
            }
        }

        let keep_raw_updated = properties
            .get("updated")
            .and_then(Value::as_str)
            .and_then(|value| arkret_canonical::serde_helpers::did_timestamp::parse(value).ok())
            .as_ref()
            == self.updated_at.as_ref();
        match (self.updated_at.as_ref(), keep_raw_updated) {
            (Some(_), true) => {}
            (Some(updated_at), false) => {
                properties.insert(
                    "updated".to_owned(),
                    Value::String(updated_at.format_rfc3339(true)),
                );
            }
            (None, _) => {
                properties.remove("updated");
            }
        }
        properties.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for W3cDidDocument {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw_properties = BTreeMap::<String, Value>::deserialize(deserializer)?;
        if raw_properties.keys().any(|key| {
            NORMALIZED_DOCUMENT_MEMBERS.contains(&key.as_str())
                && !W3C_DOCUMENT_MEMBERS.contains(&key.as_str())
        }) {
            return Err(serde::de::Error::custom(
                "W3C DID document contains normalized projection members",
            ));
        }
        let id = raw_properties
            .get("id")
            .cloned()
            .ok_or_else(|| serde::de::Error::custom("W3C DID document requires id"))
            .and_then(|value| serde_json::from_value(value).map_err(serde::de::Error::custom))?;
        let verification_methods = raw_properties
            .get("verificationMethod")
            .map(verification_method_index)
            .transpose()
            .map_err(serde::de::Error::custom)?
            .unwrap_or_default();
        let also_known_as = raw_properties
            .get("alsoKnownAs")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(serde::de::Error::custom)?
            .unwrap_or_default();
        let updated_at = raw_properties
            .get("updated")
            .map(|value| {
                value
                    .as_str()
                    .ok_or("expected a DID timestamp string")
                    .and_then(arkret_canonical::serde_helpers::did_timestamp::parse)
            })
            .transpose()
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            id,
            verification_methods,
            also_known_as,
            updated_at,
            raw_properties,
        })
    }
}

impl PartialEq for W3cDidDocument {
    fn eq(&self, other: &Self) -> bool {
        match (
            normalized_did_document(self),
            normalized_did_document(other),
        ) {
            (Ok(left), Ok(right)) => left == right,
            (Err(_), Err(_)) => {
                self.id == other.id
                    && self.verification_methods == other.verification_methods
                    && self.also_known_as == other.also_known_as
                    && self.updated_at == other.updated_at
                    && self.raw_properties == other.raw_properties
            }
            _ => false,
        }
    }
}

impl Eq for W3cDidDocument {}

impl W3cDidDocument {
    pub fn new(id: Did, key_id: impl Into<String>, public_key: impl Into<String>) -> Self {
        let key_id = key_id.into();
        let key_id = if key_id.starts_with("did:") {
            key_id
        } else {
            format!("{id}#{}", key_id.trim_start_matches('#'))
        };
        Self {
            id,
            verification_methods: BTreeMap::from([(key_id, public_key.into())]),
            also_known_as: Vec::new(),
            updated_at: Some(Timestamp::now()),
            raw_properties: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self
            .raw_properties
            .get("id")
            .or_else(|| self.raw_properties.get("did"))
            .and_then(Value::as_str)
            .is_some_and(|raw_id| raw_id != self.id.as_str())
        {
            return Err(WireError::Protocol("did document id mismatch".to_owned()));
        }
        Ok(())
    }

    pub fn method(&self) -> &str {
        self.id.method()
    }

    pub fn handles(&self) -> Vec<&str> {
        self.also_known_as
            .iter()
            .filter(|entry| !entry.starts_with("http://") && !entry.starts_with("https://"))
            .map(String::as_str)
            .collect()
    }
}
