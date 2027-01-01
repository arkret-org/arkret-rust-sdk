//! Arkret push surface models and helpers.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRule {
    pub rule_key: String,
    pub kind: PushRuleKind,
    pub enabled: bool,
    #[serde(deserialize_with = "deserialize_push_rule_locus")]
    pub evaluation_locus: String,
    pub conditions: Vec<PushCondition>,
    pub actions: Vec<PushRuleAction>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushRuleKind {
    Override,
    Content,
    Underride,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushRuleAction {
    Notify,
    DontNotify,
    SoundDefault,
    SoundCritical,
    Highlight,
}

impl PushRuleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Notify => "notify",
            Self::DontNotify => "dont_notify",
            Self::SoundDefault => "sound_default",
            Self::SoundCritical => "sound_critical",
            Self::Highlight => "highlight",
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PushCondition {
    FieldMatch { field: String, pattern: String },
    ContainsKeyword { keywords: Vec<String> },
    MentionsActor {},
    IsDirectMessage {},
    MemberCount { pattern: PushMemberCount },
    StrandTrack { pattern: String },
    WatchState { pattern: PushWatchPattern },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushMemberCount {
    pub op: PushCountOp,
    pub value: u64,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushCountOp {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
}

impl PushMemberCount {
    pub fn matches(&self, count: u64) -> bool {
        match self.op {
            PushCountOp::Eq => count == self.value,
            PushCountOp::Ne => count != self.value,
            PushCountOp::Lt => count < self.value,
            PushCountOp::Lte => count <= self.value,
            PushCountOp::Gt => count > self.value,
            PushCountOp::Gte => count >= self.value,
        }
    }

    /// Decide only from the disclosed inclusive interval, including open-ended buckets.
    pub fn matches_bucket(&self, lower: u64, upper: Option<u64>) -> Result<bool, &'static str> {
        let end = upper.unwrap_or(u64::MAX);
        let result = self.matches(lower);
        if end < lower
            || result != self.matches(end)
            || ((lower..=end).contains(&self.value) && result != self.matches(self.value))
        {
            return Err("param_invalid");
        }
        Ok(result)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PushWatchPattern {
    One(StrandWatchLevel),
    Many(Vec<StrandWatchLevel>),
}

use arkret_wire::StrandWatchLevel;

impl PushWatchPattern {
    pub fn matches(&self, state: &str) -> bool {
        let level = match state {
            "muted" => StrandWatchLevel::Muted,
            "mentions_only" => StrandWatchLevel::MentionsOnly,
            "participating" => StrandWatchLevel::Participating,
            "all" => StrandWatchLevel::All,
            _ => return false,
        };
        match self {
            Self::One(value) => *value == level,
            Self::Many(values) => values.contains(&level),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRulesConfiguration {
    #[serde(deserialize_with = "read_rules", serialize_with = "write_rules")]
    /// First-match order supplied by the holder. Consumers must preserve this order.
    pub rules: Vec<PushRule>,
}

impl PushRulesConfiguration {
    pub fn validate(&self) -> Result<(), &'static str> {
        validate_rules(&self.rules)
    }

    /// Parse once, classifying a recognized server locus only after checking
    /// the entire closed document, and before testing disclosure boundaries.
    pub fn parse_for_buckets(
        value: &serde_json::Value,
        buckets: &[(u64, Option<u64>)],
    ) -> Result<Self, &'static str> {
        use serde_json::Value;
        let rules = value
            .get("rules")
            .and_then(Value::as_array)
            .ok_or("schema_violation")?;
        let is_server =
            |rule: &Value| rule.get("evaluation_locus").and_then(Value::as_str) == Some("server");
        if rules.iter().any(is_server) {
            // Never turn an unsupported document into a usable configuration.
            // Only this exceptional path needs a private mutable copy.
            let mut candidate = value.clone();
            for rule in candidate["rules"]
                .as_array_mut()
                .ok_or("schema_violation")?
            {
                if is_server(rule) {
                    rule["evaluation_locus"] = Value::String("client".into());
                }
            }
            Self::deserialize(candidate).map_err(|_| "schema_violation")?;
            return Err("unsupported_feature");
        }
        let config = Self::deserialize(value).map_err(|_| "schema_violation")?;
        config.check_buckets(buckets)?;
        Ok(config)
    }

    pub fn validate_for_buckets(&self, buckets: &[(u64, Option<u64>)]) -> Result<(), &'static str> {
        self.validate()?;
        self.check_buckets(buckets)
    }

    fn check_buckets(&self, buckets: &[(u64, Option<u64>)]) -> Result<(), &'static str> {
        if buckets.is_empty() {
            return Ok(());
        }
        for rule in &self.rules {
            for condition in &rule.conditions {
                if let PushCondition::MemberCount { pattern } = condition {
                    for &(lower, upper) in buckets {
                        pattern.matches_bucket(lower, upper)?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn read_rules<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<PushRule>, D::Error> {
    let rules = Vec::<PushRule>::deserialize(de)?;
    validate_rules(&rules).map_err(serde::de::Error::custom)?;
    Ok(rules)
}

fn write_rules<S: serde::Serializer>(rules: &[PushRule], serializer: S) -> Result<S::Ok, S::Error> {
    validate_rules(rules).map_err(serde::ser::Error::custom)?;
    rules.serialize(serializer)
}

fn valid_set<T: Eq>(items: &[T], maximum: usize) -> bool {
    !items.is_empty()
        && items.len() <= maximum
        && items
            .iter()
            .enumerate()
            .all(|(index, item)| !items[..index].contains(item))
}

/// Locale-independent canonical caseless matching without rewriting the message.
pub fn fold_keyword(text: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let nfc: String = text.nfc().collect();
    icu_casemap::CaseMapper::new()
        .fold_string(&nfc)
        .nfc()
        .collect()
}

pub fn contains_keyword(body: &str, keywords: &[String]) -> bool {
    contains_folded_keyword(&fold_keyword(body), keywords)
}

/// Match against a body already normalized by [`fold_keyword`].
pub fn contains_folded_keyword(text: &str, keywords: &[String]) -> bool {
    keywords.iter().any(|word| {
        let needle = fold_keyword(word);
        !needle.is_empty() && text.contains(&needle)
    })
}

/// Holder-private runtime material. Never stores message text or serializes
/// its contents. Compare the exact source list before reuse after a rule edit.
pub struct PreparedKeywords {
    source: Vec<String>,
    folded: Vec<String>,
}

impl PreparedKeywords {
    pub fn new(keywords: &[String]) -> Self {
        Self {
            source: keywords.to_vec(),
            folded: keywords
                .iter()
                .map(|word| fold_keyword(word))
                .filter(|word| !word.is_empty())
                .collect(),
        }
    }

    pub fn is_for(&self, keywords: &[String]) -> bool {
        self.source == keywords
    }

    pub fn matches_folded(&self, folded_body: &str) -> bool {
        self.folded.iter().any(|word| folded_body.contains(word))
    }
}

fn valid_keywords(words: &[String]) -> bool {
    if !(1..=64).contains(&words.len()) {
        return false;
    }
    let mut seen = HashSet::new();
    words.iter().all(|word| {
        if word.chars().count() > 128 || word.chars().all(char::is_whitespace)
            || word.chars().any(|c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}' | '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
            return false;
        }
        let folded = fold_keyword(word);
        !folded.is_empty() && seen.insert(folded)
    })
}

fn validate_rules(rules: &[PushRule]) -> Result<(), &'static str> {
    // Priority is part of the document. Preserve order within each kind.
    let priority = |kind| match kind {
        PushRuleKind::Override => 0,
        PushRuleKind::Content => 1,
        PushRuleKind::Underride => 2,
    };
    if rules.len() > 256
        || rules
            .windows(2)
            .any(|pair| priority(pair[0].kind) > priority(pair[1].kind))
    {
        return Err("schema_violation");
    }
    let mut ids = HashSet::with_capacity(rules.len());
    for rule in rules {
        if rule.conditions.len() > 16
            || rule.evaluation_locus != "client"
            || rule.rule_key.is_empty()
            || rule.rule_key.starts_with("ak:")
            || !ids.insert(rule.rule_key.as_str())
            || !valid_set(&rule.actions, 5)
            || (rule.actions.contains(&PushRuleAction::DontNotify) && rule.actions.len() != 1)
        {
            return Err("schema_violation");
        }
        for condition in &rule.conditions {
            match condition {
                PushCondition::FieldMatch { field, .. } if field.is_empty() => {
                    return Err("schema_violation");
                }
                PushCondition::FieldMatch { pattern, .. }
                | PushCondition::StrandTrack { pattern }
                    if pattern.chars().count() > 256 =>
                {
                    return Err("schema_violation");
                }
                PushCondition::ContainsKeyword { keywords } if !valid_keywords(keywords) => {
                    return Err("schema_violation");
                }
                PushCondition::WatchState {
                    pattern: PushWatchPattern::Many(items),
                } if !valid_set(items, 4) => return Err("schema_violation"),
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DndDocument {
    pub dnd: DndSettings,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DndSettings {
    pub enabled: bool,
    pub schedule: DndSchedule,
    pub exceptions: Vec<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DndSchedule {
    pub timezone: String,
    pub all_day: bool,
    pub periods: Vec<DndPeriod>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DndPeriod {
    pub start: String,
    pub end: String,
}

fn deserialize_push_rule_locus<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value == "client" {
        Ok(value)
    } else if value == "server" {
        Err(serde::de::Error::custom(
            "unsupported_feature: v1 push rules require evaluation_locus=client",
        ))
    } else {
        Err(serde::de::Error::custom("schema_violation"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_private_rules_round_trip_and_use_disclosed_count_intervals() {
        let body = serde_json::json!({"rules":[{
            "rule_key":"participating", "enabled":true, "kind":"content", "evaluation_locus":"client",
            "conditions":[{"kind":"watch_state","pattern":["participating","all"]},
                          {"kind":"member_count","pattern":{"op":"lte","value":10}}],
            "actions":["notify","highlight"]
        }]});
        let rules: PushRulesConfiguration = serde_json::from_value(body.clone()).unwrap();
        rules
            .validate_for_buckets(&[(1, Some(10)), (11, None)])
            .unwrap();
        assert_eq!(serde_json::to_value(&rules).unwrap(), body);
        let count = PushMemberCount {
            op: PushCountOp::Lte,
            value: 10,
        };
        assert_eq!(count.matches_bucket(1, Some(10)), Ok(true));
        assert_eq!(count.matches_bucket(11, None), Ok(false));
    }

    #[test]
    fn push_rules_reject_server_evaluation_locus() {
        let error = serde_json::from_value::<PushRule>(serde_json::json!({
            "rule_key": "server-message",
            "kind": "underride",
            "enabled": true,
            "evaluation_locus": "server",
            "conditions": [],
            "actions": ["notify"]
        }))
        .unwrap_err()
        .to_string();
        assert!(error.contains("unsupported_feature"));

        let client: PushRule = serde_json::from_value(serde_json::json!({
            "rule_key": "client-message",
            "kind": "underride",
            "enabled": true,
            "evaluation_locus": "client",
            "conditions": [],
            "actions": ["notify"]
        }))
        .unwrap();
        assert_eq!(client.evaluation_locus, "client");

        for (field, value) in [("kind", "future"), ("actions", "future")] {
            let mut document = serde_json::json!({
                "rule_key": "closed-enum",
                "kind": "underride",
                "enabled": true,
                "evaluation_locus": "client",
                "conditions": [],
                "actions": ["notify"]
            });
            if field == "kind" {
                document[field] = serde_json::json!(value);
            } else {
                document[field] = serde_json::json!([value]);
            }
            assert!(serde_json::from_value::<PushRule>(document).is_err());
        }

        let missing_locus = serde_json::json!({
            "rule_key": "missing-locus",
            "kind": "underride",
            "enabled": true,
            "conditions": [],
            "actions": ["notify"]
        });
        assert!(serde_json::from_value::<PushRule>(missing_locus).is_err());
    }
}

#[test]
fn keyword_literals_are_canonically_caseless_and_bounded() {
    for (word, text) in [
        ("É", "e\u{301}"),
        ("ß", "SS"),
        ("ΣΣ", "ςσ"),
        ("a|b", "xA|B"),
        (r"a\b", r"A\B"),
    ] {
        assert!(contains_keyword(text, &[word.to_owned()]));
        let prepared = PreparedKeywords::new(&[word.to_owned()]);
        assert!(prepared.matches_folded(&fold_keyword(text)));
        assert!(prepared.is_for(&[word.to_owned()]));
        assert!(!prepared.is_for(&["changed".into()]));
    }
    assert!(!contains_keyword("a", &["a|b".into()]));
    assert!(!contains_keyword("i", &["İ".into()]));
    for invalid in [
        vec!["ß".into(), "SS".into()],
        vec!["　".into()],
        vec!["a\tb".into()],
        vec!["x".repeat(129)],
        vec!["\u{202e}".into()],
    ] {
        assert!(!valid_keywords(&invalid));
    }
}
