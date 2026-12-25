//! Bounded static Applet command catalog, canonical `bot_message` helpers, and
//! closed host-to-widget launch context (`ak.profile.applet_commands.v1`).

use std::collections::BTreeSet;

use arkret_models_collaboration::events_payloads::mention::{
    AUDIENCE_MENTION_NODE_FIELD, MentionNode, RealmMention, RealmMentionSubject,
    collect_audience_mention_nodes, collect_mention_nodes,
};
use arkret_models_collaboration::events_payloads::message::{ContentBlock, ContentBlockKind};
use arkret_wire::{
    ActorId, AppletId, DidCoreId, Event, EventId, EventKind, Hash, MessageId, RealmId, Result,
    SchemaId, ScopeRef, StrandId, StreamCommitId, WireError, canonical,
};
use serde::{Deserialize, Serialize};

pub const MAX_COMMAND_CATALOG_JCS_BYTES: usize = 32_768;
pub const MAX_COMMAND_CATALOG_COMMANDS: usize = 32;
pub const MAX_COMMAND_PARAMETERS: usize = 16;
pub const MAX_COMMAND_ENUM_OPTIONS: usize = 32;
pub const MAX_COMMAND_STRING_LIST_ITEMS: u32 = 16;
pub const MAX_COMMAND_STRING_LIST_ITEM_CODE_POINTS: u32 = 256;
pub const MAX_COMMAND_STRING_CODE_POINTS: u32 = 1024;
pub const MAX_COMMAND_DESCRIPTION_CODE_POINTS: usize = 256;
pub const MIN_JSON_SAFE_INT: i64 = -9_007_199_254_740_991;
pub const MAX_JSON_SAFE_INT: i64 = 9_007_199_254_740_991;

/// Validate `applet-package.schema.json#/$defs/command_key`:
/// `^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){0,3}$`, length `1..=128`.
pub fn is_valid_applet_command_key(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 {
        return false;
    }
    let mut segment_count = 0usize;
    for segment in value.split('.') {
        segment_count += 1;
        if segment_count > 4 || segment.is_empty() || segment.len() > 32 {
            return false;
        }
        let mut bytes = segment.bytes();
        if !bytes.next().is_some_and(|first| first.is_ascii_lowercase()) {
            return false;
        }
        if !bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_') {
            return false;
        }
    }
    true
}

/// Validate `applet-package.schema.json#/$defs/parameter_key`:
/// `^[a-z][a-z0-9_]{0,31}$`, length `1..=32`.
pub fn is_valid_applet_parameter_key(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 32
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Validate `applet-package.schema.json#/$defs/option_key`:
/// `^[a-z][a-z0-9_.-]{0,63}$`, length `1..=64`.
pub fn is_valid_applet_option_key(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletCommandContext {
    Composer,
    Message,
    Strand,
}

impl AppletCommandContext {
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Composer => "composer",
            Self::Message => "message",
            Self::Strand => "strand",
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AppletCommandBinding {
    BotMessage {},
    Widget { external_disclosure_required: bool },
}

impl AppletCommandBinding {
    #[must_use]
    pub const fn is_widget(self) -> bool {
        matches!(self, Self::Widget { .. })
    }

    #[must_use]
    pub const fn is_bot_message(self) -> bool {
        matches!(self, Self::BotMessage {})
    }
}

/// Counterpart: `applet-package.schema.json#/$defs/command_enum_option`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletCommandEnumOption {
    pub option_key: String,
    pub title: String,
}

impl AppletCommandEnumOption {
    pub fn validate(&self) -> Result<()> {
        if !is_valid_applet_option_key(&self.option_key) {
            return Err(WireError::Protocol(
                "invalid Applet command enum option_key".to_owned(),
            ));
        }
        arkret_wire::validate_single_line_display_text(&self.title, 128)?;
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "parameter_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AppletCommandParameter {
    String {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
        max_code_point_count: u32,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        default_value: Option<String>,
    },
    Integer {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
        min_value: i64,
        max_value: i64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        default_value: Option<i64>,
    },
    Boolean {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        default_value: Option<bool>,
    },
    Enum {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
        options: Vec<AppletCommandEnumOption>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        default_value: Option<String>,
    },
    StringList {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
        max_item_count: u32,
        max_code_point_count: u32,
    },
    ActorRef {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
    },
    StrandRef {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
    },
    ContextStrandRef {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
    },
    ContextMessageRef {
        parameter_key: String,
        title: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        description: Option<String>,
        parameter_required: bool,
    },
}

impl AppletCommandParameter {
    #[must_use]
    pub fn parameter_key(&self) -> &str {
        match self {
            Self::String { parameter_key, .. }
            | Self::Integer { parameter_key, .. }
            | Self::Boolean { parameter_key, .. }
            | Self::Enum { parameter_key, .. }
            | Self::StringList { parameter_key, .. }
            | Self::ActorRef { parameter_key, .. }
            | Self::StrandRef { parameter_key, .. }
            | Self::ContextStrandRef { parameter_key, .. }
            | Self::ContextMessageRef { parameter_key, .. } => parameter_key,
        }
    }

    #[must_use]
    pub const fn is_context_message_ref(&self) -> bool {
        matches!(self, Self::ContextMessageRef { .. })
    }

    #[must_use]
    pub const fn is_context_strand_ref(&self) -> bool {
        matches!(self, Self::ContextStrandRef { .. })
    }

    #[must_use]
    pub const fn is_context_injected(&self) -> bool {
        self.is_context_message_ref() || self.is_context_strand_ref()
    }

    #[must_use]
    pub const fn is_required(&self) -> bool {
        match self {
            Self::String {
                parameter_required, ..
            }
            | Self::Integer {
                parameter_required, ..
            }
            | Self::Boolean {
                parameter_required, ..
            }
            | Self::Enum {
                parameter_required, ..
            }
            | Self::StringList {
                parameter_required, ..
            }
            | Self::ActorRef {
                parameter_required, ..
            }
            | Self::StrandRef {
                parameter_required, ..
            }
            | Self::ContextStrandRef {
                parameter_required, ..
            }
            | Self::ContextMessageRef {
                parameter_required, ..
            } => *parameter_required,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let (key, title, description) = match self {
            Self::String {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::Integer {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::Boolean {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::Enum {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::StringList {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::ActorRef {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::StrandRef {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::ContextStrandRef {
                parameter_key,
                title,
                description,
                ..
            }
            | Self::ContextMessageRef {
                parameter_key,
                title,
                description,
                ..
            } => (parameter_key, title, description),
        };
        if !is_valid_applet_parameter_key(key) {
            return Err(WireError::Protocol(
                "invalid Applet command parameter_key".to_owned(),
            ));
        }
        arkret_wire::validate_single_line_display_text(title, 128)?;
        if let Some(desc) = description {
            arkret_wire::validate_short_text(desc, MAX_COMMAND_DESCRIPTION_CODE_POINTS)?;
        }
        match self {
            Self::String {
                max_code_point_count,
                default_value,
                ..
            } => {
                if !(1..=MAX_COMMAND_STRING_CODE_POINTS).contains(max_code_point_count) {
                    return Err(WireError::Protocol(
                        "string command parameter max_code_point_count out of bounds".to_owned(),
                    ));
                }
                if let Some(default) = default_value
                    && default.chars().count() > *max_code_point_count as usize
                {
                    return Err(WireError::Protocol(
                        "string command parameter default_value exceeds max_code_point_count"
                            .to_owned(),
                    ));
                }
            }
            Self::Integer {
                min_value,
                max_value,
                default_value,
                ..
            } => {
                if !(MIN_JSON_SAFE_INT..=MAX_JSON_SAFE_INT).contains(min_value)
                    || !(MIN_JSON_SAFE_INT..=MAX_JSON_SAFE_INT).contains(max_value)
                    || min_value > max_value
                {
                    return Err(WireError::Protocol(
                        "integer command parameter bounds are invalid".to_owned(),
                    ));
                }
                if let Some(default) = default_value
                    && !(*min_value..=*max_value).contains(default)
                {
                    return Err(WireError::Protocol(
                        "integer command parameter default_value is outside [min_value, max_value]"
                            .to_owned(),
                    ));
                }
            }
            Self::Boolean { .. } | Self::ActorRef { .. } | Self::StrandRef { .. } => {}
            Self::Enum {
                options,
                default_value,
                ..
            } => {
                if options.is_empty() || options.len() > MAX_COMMAND_ENUM_OPTIONS {
                    return Err(WireError::Protocol(
                        "enum command parameter options cardinality out of bounds".to_owned(),
                    ));
                }
                for option in options {
                    option.validate()?;
                }
                if options
                    .windows(2)
                    .any(|pair| pair[0].option_key.as_bytes() >= pair[1].option_key.as_bytes())
                {
                    return Err(WireError::Protocol(
                        "enum command parameter options must be strictly sorted by option_key"
                            .to_owned(),
                    ));
                }
                if let Some(default) = default_value
                    && !options.iter().any(|opt| &opt.option_key == default)
                {
                    return Err(WireError::Protocol(
                        "enum command parameter default_value is not one of its options".to_owned(),
                    ));
                }
            }
            Self::StringList {
                max_item_count,
                max_code_point_count,
                ..
            } => {
                if !(1..=MAX_COMMAND_STRING_LIST_ITEMS).contains(max_item_count)
                    || !(1..=MAX_COMMAND_STRING_LIST_ITEM_CODE_POINTS)
                        .contains(max_code_point_count)
                {
                    return Err(WireError::Protocol(
                        "string_list command parameter bounds are invalid".to_owned(),
                    ));
                }
            }
            Self::ContextStrandRef {
                parameter_required, ..
            }
            | Self::ContextMessageRef {
                parameter_required, ..
            } => {
                if !*parameter_required {
                    return Err(WireError::Protocol(
                        "context reference command parameters must be required".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Counterpart: `applet-package.schema.json#/$defs/command_definition`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletCommandDefinition {
    pub command_key: String,
    pub title: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub description: Option<String>,
    pub contexts: Vec<AppletCommandContext>,
    pub binding: AppletCommandBinding,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub parameters: Option<Vec<AppletCommandParameter>>,
}

impl AppletCommandDefinition {
    pub fn validate(&self) -> Result<()> {
        if !is_valid_applet_command_key(&self.command_key) {
            return Err(WireError::Protocol("invalid Applet command_key".to_owned()));
        }
        arkret_wire::validate_single_line_display_text(&self.title, 128)?;
        if let Some(desc) = &self.description {
            arkret_wire::validate_short_text(desc, MAX_COMMAND_DESCRIPTION_CODE_POINTS)?;
        }
        if self.contexts.is_empty()
            || self.contexts.len() > 3
            || self
                .contexts
                .windows(2)
                .any(|pair| pair[0].as_wire_str().as_bytes() >= pair[1].as_wire_str().as_bytes())
        {
            return Err(WireError::Protocol(
                "Applet command contexts must be a non-empty strictly sorted set".to_owned(),
            ));
        }
        if let Some(parameters) = &self.parameters {
            if parameters.is_empty() || parameters.len() > MAX_COMMAND_PARAMETERS {
                return Err(WireError::Protocol(
                    "Applet command parameters must omit empty arrays and contain at most 16 items"
                        .to_owned(),
                ));
            }
            let mut seen_keys = BTreeSet::new();
            let mut has_context_message_ref = false;
            for param in parameters {
                param.validate()?;
                if !seen_keys.insert(param.parameter_key()) {
                    return Err(WireError::Protocol(
                        "Applet command parameters contain duplicate parameter_key".to_owned(),
                    ));
                }
                if param.is_context_message_ref() {
                    has_context_message_ref = true;
                }
            }
            if has_context_message_ref
                && self.contexts.as_slice() != [AppletCommandContext::Message]
            {
                return Err(WireError::Protocol(
                    "context_message_ref parameter requires exclusive message context".to_owned(),
                ));
            }
            if self.binding.is_bot_message()
                && (parameters.len() > 1 || !parameters[0].is_context_message_ref())
            {
                return Err(WireError::Protocol(
                    "bot_message binding forbids arbitrary user parameters".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Counterpart: `applet-package.schema.json#/$defs/command_catalog`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletCommandCatalog {
    pub commands: Vec<AppletCommandDefinition>,
}

impl AppletCommandCatalog {
    pub fn validate(&self) -> Result<()> {
        if self.commands.is_empty() || self.commands.len() > MAX_COMMAND_CATALOG_COMMANDS {
            return Err(WireError::Protocol(
                "Applet command_catalog must contain 1..=32 commands".to_owned(),
            ));
        }
        for cmd in &self.commands {
            cmd.validate()?;
        }
        if self
            .commands
            .windows(2)
            .any(|pair| pair[0].command_key.as_bytes() >= pair[1].command_key.as_bytes())
        {
            return Err(WireError::Protocol(
                "Applet command_catalog commands must be strictly sorted by command_key".to_owned(),
            ));
        }
        let jcs_len = canonical::canonical_json_bytes(self)?.len();
        if jcs_len > MAX_COMMAND_CATALOG_JCS_BYTES {
            return Err(WireError::Protocol(
                "Applet command_catalog exceeds 32768 canonical JCS bytes".to_owned(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn has_widget_commands(&self) -> bool {
        self.commands.iter().any(|cmd| cmd.binding.is_widget())
    }

    #[must_use]
    pub fn command(&self, command_key: &str) -> Option<&AppletCommandDefinition> {
        self.commands
            .iter()
            .find(|cmd| cmd.command_key == command_key)
    }

    #[must_use]
    pub fn allowed_command_keys(&self, widget_commands_allowed: bool) -> Vec<String> {
        self.commands
            .iter()
            .filter(|cmd| widget_commands_allowed || !cmd.binding.is_widget())
            .map(|cmd| cmd.command_key.clone())
            .collect()
    }
}

/// Validate `ak.profile.applet_commands.v1` coupling across package,
/// registration manifest, and epoch transcript carriers.
pub fn validate_applet_command_catalog_profile_coupling(
    claimed_profiles: &[String],
    has_widget_declaration: bool,
    command_catalog: Option<&AppletCommandCatalog>,
) -> Result<()> {
    let claims_commands = claimed_profiles
        .iter()
        .any(|profile| profile == arkret_wire::ProfileId::APPLET_COMMANDS_V1);
    let claims_widget = claimed_profiles
        .iter()
        .any(|profile| profile == arkret_wire::ProfileId::APPLET_WIDGET_V1);
    match (claims_commands, command_catalog) {
        (true, Some(catalog)) => {
            catalog.validate()?;
            if catalog.has_widget_commands() && (!claims_widget || !has_widget_declaration) {
                return Err(WireError::Protocol(
                    "widget Applet command requires ak.profile.applet_widget.v1 and widget declaration"
                        .to_owned(),
                ));
            }
            Ok(())
        }
        (false, None) => Ok(()),
        (true, None) => Err(WireError::Protocol(
            "claiming ak.profile.applet_commands.v1 requires command_catalog".to_owned(),
        )),
        (false, Some(_)) => Err(WireError::Protocol(
            "command_catalog requires claiming ak.profile.applet_commands.v1".to_owned(),
        )),
    }
}

/// Counterpart: `applet-widget-command-launch.schema.json#/$defs/frozen_strand_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletFrozenStrandContext {
    pub strand_id: StrandId,
    pub expected_commit_id: StreamCommitId,
}

/// Counterpart: `applet-widget-command-launch.schema.json#/$defs/frozen_message_context`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletFrozenMessageContext {
    pub strand_id: StrandId,
    pub message_id: MessageId,
    pub carrier_event_id: EventId,
    pub revision_commit_id: StreamCommitId,
}

impl AppletFrozenMessageContext {
    /// Abort before any network load or plaintext disclosure if the target
    /// message has been revised or redacted after context freeze (TOCTOU guard).
    pub fn verify_unchanged(
        &self,
        current_carrier_event_id: &EventId,
        is_redacted: bool,
    ) -> Result<()> {
        if is_redacted || &self.carrier_event_id != current_carrier_event_id {
            return Err(WireError::Protocol(
                "frozen message context drifted or was redacted before command execution"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "argument_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AppletCommandArgumentEntry {
    String {
        parameter_key: String,
        string_value: String,
    },
    Integer {
        parameter_key: String,
        integer_value: i64,
    },
    Boolean {
        parameter_key: String,
        boolean_value: bool,
    },
    Enum {
        parameter_key: String,
        option_key: String,
    },
    StringList {
        parameter_key: String,
        string_values: Vec<String>,
    },
    ActorRef {
        parameter_key: String,
        actor_id: ActorId,
    },
    StrandRef {
        parameter_key: String,
        strand_id: StrandId,
    },
}

impl AppletCommandArgumentEntry {
    #[must_use]
    pub fn parameter_key(&self) -> &str {
        match self {
            Self::String { parameter_key, .. }
            | Self::Integer { parameter_key, .. }
            | Self::Boolean { parameter_key, .. }
            | Self::Enum { parameter_key, .. }
            | Self::StringList { parameter_key, .. }
            | Self::ActorRef { parameter_key, .. }
            | Self::StrandRef { parameter_key, .. } => parameter_key,
        }
    }

    pub fn validate_against_parameter(&self, parameter: &AppletCommandParameter) -> Result<()> {
        if self.parameter_key() != parameter.parameter_key() {
            return Err(WireError::Protocol(
                "command argument parameter_key mismatch".to_owned(),
            ));
        }
        match (self, parameter) {
            (
                Self::String { string_value, .. },
                AppletCommandParameter::String {
                    max_code_point_count,
                    ..
                },
            ) => {
                if string_value.chars().count() > *max_code_point_count as usize {
                    return Err(WireError::Protocol(
                        "string command argument exceeds max_code_point_count".to_owned(),
                    ));
                }
                Ok(())
            }
            (
                Self::Integer { integer_value, .. },
                AppletCommandParameter::Integer {
                    min_value,
                    max_value,
                    ..
                },
            ) => {
                if !(*min_value..=*max_value).contains(integer_value) {
                    return Err(WireError::Protocol(
                        "integer command argument is outside declared bounds".to_owned(),
                    ));
                }
                Ok(())
            }
            (Self::Boolean { .. }, AppletCommandParameter::Boolean { .. }) => Ok(()),
            (Self::Enum { option_key, .. }, AppletCommandParameter::Enum { options, .. }) => {
                if !options.iter().any(|opt| &opt.option_key == option_key) {
                    return Err(WireError::Protocol(
                        "enum command argument is not a declared option_key".to_owned(),
                    ));
                }
                Ok(())
            }
            (
                Self::StringList { string_values, .. },
                AppletCommandParameter::StringList {
                    max_item_count,
                    max_code_point_count,
                    ..
                },
            ) => {
                if string_values.is_empty()
                    || string_values.len() > *max_item_count as usize
                    || string_values
                        .iter()
                        .any(|item| item.chars().count() > *max_code_point_count as usize)
                {
                    return Err(WireError::Protocol(
                        "string_list command argument violates item bounds".to_owned(),
                    ));
                }
                Ok(())
            }
            (Self::ActorRef { actor_id, .. }, AppletCommandParameter::ActorRef { .. }) => {
                actor_id.validate()
            }
            (Self::StrandRef { .. }, AppletCommandParameter::StrandRef { .. }) => Ok(()),
            _ => Err(WireError::Protocol(
                "command argument kind does not match declared parameter_kind".to_owned(),
            )),
        }
    }
}

/// Counterpart: `applet-widget-command-launch.schema.json`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletWidgetCommandLaunchContext {
    pub schema: String,
    pub realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub registration_event_id: EventId,
    pub registration_epoch: Hash,
    pub bot_actor_id: ActorId,
    pub command_key: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub frozen_strand_context: Option<AppletFrozenStrandContext>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub frozen_message_context: Option<AppletFrozenMessageContext>,
    pub arguments: Vec<AppletCommandArgumentEntry>,
}

impl AppletWidgetCommandLaunchContext {
    pub const SCHEMA: &'static str = SchemaId::APPLET_WIDGET_COMMAND_LAUNCH_V1;

    pub fn validate_against_catalog(
        &self,
        catalog: &AppletCommandCatalog,
        current_message_carrier: Option<(&EventId, bool)>,
    ) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(WireError::Protocol(
                "widget command launch schema mismatch".to_owned(),
            ));
        }
        if self.effective_scope != ScopeRef::realm(self.realm_id.clone()) {
            return Err(WireError::Protocol(
                "widget command launch effective_scope must be the Collaboration Realm".to_owned(),
            ));
        }
        let Some(bot_id) = self.bot_actor_id.as_realm_actor_id() else {
            return Err(WireError::Protocol(
                "widget command launch bot_actor_id must be a Realm Bot".to_owned(),
            ));
        };
        bot_id.validate()?;
        if bot_id.realm_id != self.realm_id {
            return Err(WireError::Protocol(
                "widget command launch bot_actor_id belongs to another Realm".to_owned(),
            ));
        }
        catalog.validate()?;
        let Some(command) = catalog.command(&self.command_key) else {
            return Err(WireError::Protocol(
                "widget command launch references an undeclared command_key".to_owned(),
            ));
        };
        if !command.binding.is_widget() {
            return Err(WireError::Protocol(
                "widget command launch requires a widget-bound command".to_owned(),
            ));
        }
        if self.arguments.len() > MAX_COMMAND_PARAMETERS
            || self.arguments.windows(2).any(|pair| {
                pair[0].parameter_key().as_bytes() >= pair[1].parameter_key().as_bytes()
            })
        {
            return Err(WireError::Protocol(
                "widget command launch arguments must be strictly sorted by parameter_key"
                    .to_owned(),
            ));
        }
        if let Some(frozen_msg) = &self.frozen_message_context
            && let Some((carrier_id, is_redacted)) = current_message_carrier
        {
            frozen_msg.verify_unchanged(carrier_id, is_redacted)?;
        }
        let declared = command.parameters.as_deref().unwrap_or(&[]);
        for arg in &self.arguments {
            if !is_valid_applet_parameter_key(arg.parameter_key()) {
                return Err(WireError::Protocol(
                    "widget command launch argument has invalid parameter_key".to_owned(),
                ));
            }
            let Some(param) = declared
                .iter()
                .find(|param| param.parameter_key() == arg.parameter_key())
            else {
                return Err(WireError::Protocol(
                    "widget command launch supplies an undeclared argument".to_owned(),
                ));
            };
            if param.is_context_injected() {
                return Err(WireError::Protocol(
                    "context reference parameters must be carried via frozen_*_context".to_owned(),
                ));
            }
            arg.validate_against_parameter(param)?;
        }
        for param in declared {
            if param.is_context_message_ref() && self.frozen_message_context.is_none() {
                return Err(WireError::Protocol(
                    "widget command requires frozen_message_context".to_owned(),
                ));
            }
            if param.is_context_strand_ref()
                && self.frozen_strand_context.is_none()
                && self.frozen_message_context.is_none()
            {
                return Err(WireError::Protocol(
                    "widget command requires frozen_strand_context".to_owned(),
                ));
            }
            if !param.is_context_injected()
                && param.is_required()
                && !self
                    .arguments
                    .iter()
                    .any(|arg| arg.parameter_key() == param.parameter_key())
            {
                return Err(WireError::Protocol(format!(
                    "widget command launch missing required argument {}",
                    param.parameter_key()
                )));
            }
        }
        Ok(())
    }
}

/// Parse single-line `bot_message` body grammar:
/// `^@\S+[ \t]+/([a-z][a-z0-9_]{0,31}(?:\.[a-z][a-z0-9_]{0,31}){0,3})\z`.
#[must_use]
pub fn parse_bot_command_body(body: &str) -> Option<&str> {
    if !body.starts_with('@') || body.contains(['\r', '\n']) {
        return None;
    }
    let split_at = body.find(|ch: char| ch.is_whitespace())?;
    let mention_token = &body[..split_at];
    if mention_token.len() <= 1 || mention_token.chars().any(char::is_whitespace) {
        return None;
    }
    let rest = &body[split_at..];
    let trimmed = rest.trim_start_matches([' ', '\t']);
    if trimmed.len() == rest.len() {
        return None;
    }
    let command_key = trimmed.strip_prefix('/')?;
    is_valid_applet_command_key(command_key).then_some(command_key)
}

/// Build a canonical `ak.content.text` block for a `bot_message` command trigger
/// (`applet-integration.md` section 20.3).
pub fn build_bot_command_message_content(
    bot_actor_id: &ActorId,
    mention_label: &str,
    command_key: &str,
) -> Result<ContentBlock> {
    if !is_valid_applet_command_key(command_key) {
        return Err(WireError::Protocol(
            "invalid Applet command_key for bot_message".to_owned(),
        ));
    }
    let clean_label = mention_label.trim_start_matches('@');
    if clean_label.is_empty() || clean_label.chars().any(char::is_whitespace) {
        return Err(WireError::Protocol(
            "bot_message mention label must be a single non-whitespace token".to_owned(),
        ));
    }
    let mention_token = format!("@{clean_label}");
    let mut mention = RealmMention::new(bot_actor_id.clone())
        .map_err(|err| WireError::Protocol(err.to_string()))?;
    mention.mention_text_original = Some(mention_token.clone());
    let body = format!("{mention_token} /{command_key}");
    ContentBlock::text(body).with_direct_mention_nodes(vec![MentionNode::RealmMention(mention)])
}

/// Deterministically evaluate whether an inbound committed Event triggers a
/// `bot_message` command for `self_bot_actor_id` (`applet-integration.md` section 20.3).
#[must_use]
pub fn match_bot_command_message_event<'a>(
    event: &Event,
    content: &ContentBlock,
    stream_position: u64,
    command_consumption_floor: u64,
    self_bot_actor_id: &ActorId,
    allowed_bot_message_keys: &[&'a str],
) -> Option<&'a str> {
    let self_realm_actor = self_bot_actor_id.as_realm_actor_id()?;
    if event.kind != EventKind::MessageCreate
        || event.external_ref.is_some()
        || event.actor_id.as_account_id().is_none()
        || stream_position <= command_consumption_floor
        || content.kind != ContentBlockKind::Text
        || content.extra.contains_key(AUDIENCE_MENTION_NODE_FIELD)
    {
        return None;
    }
    let raw_content = content.to_value().ok()?;
    if !collect_audience_mention_nodes(&raw_content)
        .ok()?
        .is_empty()
    {
        return None;
    }
    let mentions = collect_mention_nodes(&raw_content).ok()?;
    if mentions.len() != 1 {
        return None;
    }
    let MentionNode::RealmMention(mention) = &mentions[0] else {
        return None;
    };
    let RealmMentionSubject::Realm { realm_actor_id } = &mention.subject_actor_id else {
        return None;
    };
    if realm_actor_id != self_realm_actor {
        return None;
    }
    let parsed_key = parse_bot_command_body(&content.body)?;
    allowed_bot_message_keys
        .iter()
        .copied()
        .find(|allowed| *allowed == parsed_key)
}

#[cfg(test)]
mod tests {
    use arkret_wire::{AccountId, BotId, RealmActorId};

    use super::*;

    fn sample_catalog() -> AppletCommandCatalog {
        AppletCommandCatalog {
            commands: vec![
                AppletCommandDefinition {
                    command_key: "help".to_owned(),
                    title: "Show Bridge Help".to_owned(),
                    description: None,
                    contexts: vec![AppletCommandContext::Composer, AppletCommandContext::Strand],
                    binding: AppletCommandBinding::BotMessage {},
                    parameters: None,
                },
                AppletCommandDefinition {
                    command_key: "issue.create_from_message".to_owned(),
                    title: "Create GitHub Issue".to_owned(),
                    description: Some(
                        "Preview the locked message revision and create an external GitHub issue"
                            .to_owned(),
                    ),
                    contexts: vec![AppletCommandContext::Message],
                    binding: AppletCommandBinding::Widget {
                        external_disclosure_required: true,
                    },
                    parameters: Some(vec![
                        AppletCommandParameter::ContextMessageRef {
                            parameter_key: "source_message".to_owned(),
                            title: "Source Message".to_owned(),
                            description: None,
                            parameter_required: true,
                        },
                        AppletCommandParameter::String {
                            parameter_key: "repository".to_owned(),
                            title: "Repository".to_owned(),
                            description: None,
                            parameter_required: true,
                            max_code_point_count: 128,
                            default_value: None,
                        },
                        AppletCommandParameter::Enum {
                            parameter_key: "priority".to_owned(),
                            title: "Priority".to_owned(),
                            description: None,
                            parameter_required: false,
                            options: vec![
                                AppletCommandEnumOption {
                                    option_key: "high".to_owned(),
                                    title: "High".to_owned(),
                                },
                                AppletCommandEnumOption {
                                    option_key: "normal".to_owned(),
                                    title: "Normal".to_owned(),
                                },
                            ],
                            default_value: Some("normal".to_owned()),
                        },
                    ]),
                },
            ],
        }
    }

    #[test]
    fn command_catalog_enforces_sort_context_and_binding_invariants() {
        let catalog = sample_catalog();
        catalog.validate().expect("sample catalog must validate");
        assert!(catalog.has_widget_commands());
        assert_eq!(catalog.allowed_command_keys(false), vec!["help".to_owned()]);
        assert_eq!(
            catalog.allowed_command_keys(true),
            vec!["help".to_owned(), "issue.create_from_message".to_owned()]
        );

        let mut unsorted = catalog.clone();
        unsorted.commands.reverse();
        assert!(unsorted.validate().is_err());

        let mut bad_ctx = catalog.clone();
        bad_ctx.commands[1].contexts = vec![
            AppletCommandContext::Composer,
            AppletCommandContext::Message,
        ];
        assert!(bad_ctx.validate().is_err());

        let mut bad_bot = catalog;
        bad_bot.commands[0].parameters = Some(vec![AppletCommandParameter::String {
            parameter_key: "query".to_owned(),
            title: "Query".to_owned(),
            description: None,
            parameter_required: true,
            max_code_point_count: 64,
            default_value: None,
        }]);
        assert!(bad_bot.validate().is_err());
    }

    #[test]
    fn bot_message_builder_and_matcher_enforce_single_mention_floor_and_human_sender() {
        let realm_id =
            RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
        let bot_actor = ActorId::realm(
            RealmActorId::new(
                realm_id.clone(),
                BotId::new("ak:bot:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB").unwrap(),
            )
            .unwrap(),
        );
        let content =
            build_bot_command_message_content(&bot_actor, "github-bot", "help").expect("content");
        assert_eq!(parse_bot_command_body(&content.body), Some("help"));
        assert!(parse_bot_command_body("hello @github-bot /help").is_none());

        let human = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z2dmjQyDxVnosYTzHAMbzYDRZkVrD32ea9Sr2XNs8NkgMB5mn")
                .unwrap(),
            DidCoreId::new("ak:did_core:webvh:z7SrvceTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z")
                .unwrap(),
        ));
        let event: Event = serde_json::from_value(serde_json::json!({
            "event_id": "ak:event:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-",
            "kind": "ak.message.create",
            "scope_ref": {"kind": "realm", "realm_id": realm_id},
            "actor_id": human,
            "created_at": "2026-12-25T00:00:00.000Z",
            "payload": {
                "strand_id": "ak:strand:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu",
                "track_name": "discussion",
                "content": content
            },
            "producer_proof": {
                "verification_method": "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw#ak:device:01904100-0000-7000-8000-000000000001",
                "created_at": "2026-12-25T00:00:00.000Z",
                "signature": "A".repeat(86)
            }
        }))
        .unwrap();

        assert_eq!(
            match_bot_command_message_event(&event, &content, 11, 10, &bot_actor, &["help"]),
            Some("help")
        );
        assert_eq!(
            match_bot_command_message_event(&event, &content, 10, 10, &bot_actor, &["help"]),
            None
        );

        let mut bot_authored = event.clone();
        bot_authored.actor_id = bot_actor.clone();
        assert_eq!(
            match_bot_command_message_event(&bot_authored, &content, 11, 10, &bot_actor, &["help"]),
            None
        );
    }

    #[test]
    fn widget_launch_validates_arguments_and_aborts_on_message_revision_drift() {
        let catalog = sample_catalog();
        let realm_id =
            RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
        let bot_actor = ActorId::realm(
            RealmActorId::new(
                realm_id.clone(),
                BotId::new("ak:bot:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB").unwrap(),
            )
            .unwrap(),
        );
        let frozen_carrier =
            EventId::new("ak:event:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-").unwrap();
        let drifted_carrier =
            EventId::new("ak:event:AR3ud0srmtpodQ47XfsVC4uD75mQDAGaKLEww6VGMZZC").unwrap();
        let launch = AppletWidgetCommandLaunchContext {
            schema: AppletWidgetCommandLaunchContext::SCHEMA.to_owned(),
            realm_id: realm_id.clone(),
            effective_scope: ScopeRef::realm(realm_id),
            applet_id: AppletId::new("ak:applet:01904100-0000-7000-8000-000000000001").unwrap(),
            service_id: DidCoreId::new(
                "ak:did_core:webvh:z5ApPLeTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z",
            )
            .unwrap(),
            registration_event_id: frozen_carrier.clone(),
            registration_epoch: Hash::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
            bot_actor_id: bot_actor,
            command_key: "issue.create_from_message".to_owned(),
            frozen_strand_context: None,
            frozen_message_context: Some(AppletFrozenMessageContext {
                strand_id: StrandId::new("ak:strand:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu")
                    .unwrap(),
                message_id: MessageId::new(
                    "ak:message:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-",
                )
                .unwrap(),
                carrier_event_id: frozen_carrier.clone(),
                revision_commit_id: StreamCommitId::new(
                    "ak:stream_commit:AQTZUQWhSCmw_2KxNPC2Qc-ZVOfu1a07t3-z34n69CW6",
                )
                .unwrap(),
            }),
            arguments: vec![
                AppletCommandArgumentEntry::Enum {
                    parameter_key: "priority".to_owned(),
                    option_key: "normal".to_owned(),
                },
                AppletCommandArgumentEntry::String {
                    parameter_key: "repository".to_owned(),
                    string_value: "arkret-org/arkret".to_owned(),
                },
            ],
        };
        launch
            .validate_against_catalog(&catalog, Some((&frozen_carrier, false)))
            .expect("matching carrier must validate");
        assert!(
            launch
                .validate_against_catalog(&catalog, Some((&drifted_carrier, false)))
                .is_err()
        );
        assert!(
            launch
                .validate_against_catalog(&catalog, Some((&frozen_carrier, true)))
                .is_err()
        );
    }
}
