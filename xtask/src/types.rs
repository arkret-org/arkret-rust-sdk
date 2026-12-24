use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{Item, UseTree, Visibility};

use crate::Result;

const OWNERS: &[&str] = &[
    "wire",
    "models-identity",
    "models-crypto",
    "models-kernel",
    "models-collaboration",
    "models-discovery",
    "models-applet",
];

const CANONICAL: &[(&str, &str)] = &[
    (
        "AgentLifecycleState",
        "models-identity/src/agent_signer_state.rs",
    ),
    (
        "IssuerAuthorityRef",
        "models-kernel/src/governance/grant_constraint/constraints.rs",
    ),
    ("DidBindingPurpose", "identity/src/binding.rs"),
    (
        "AccountDidBindingPurpose",
        "models-identity/src/account/creation.rs",
    ),
];

const EXCEPTIONS: &[(&str, &str)] = &[
    ("wire/src/realm_join_locator.rs", "RealmJoinCandidate"),
    ("models-collaboration/src/call_signal.rs", "IceCandidate"),
    (
        "models-kernel/src/governance/realm_governance.rs",
        "RealmLinkTransitionCandidate",
    ),
    (
        "models-collaboration/src/objects/productivity/calendar.rs",
        "RsvpResponse",
    ),
];

const SUFFIXES: &[&str] = &[
    "Result",
    "Candidate",
    "Item",
    "Response",
    "Row",
    "Rows",
    "Results",
    "Wrapper",
    "Info",
    "Details",
    "ResBody",
    "ReqBody",
];

fn ends(name: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suffix| name.ends_with(suffix))
}

#[derive(Default)]
struct Audit {
    path: String,
    model: bool,
    exceptions: BTreeSet<String>,
    errors: Vec<String>,
}

impl Audit {
    fn name(&mut self, id: &syn::Ident, bad: bool, canonical: bool) {
        let name = id.to_string();
        if bad {
            self.errors
                .push(format!("{}: invalid public wrapper {name}", self.path))
        }
        if canonical {
            for &(ty, owner) in CANONICAL {
                if name == ty && self.path != owner {
                    self.errors.push(format!(
                        "{}: {name}: reuse canonical owner {owner}",
                        self.path
                    ))
                }
            }
        }
    }

    fn exports(&mut self, tree: &UseTree) {
        match tree {
            UseTree::Group(g) => {
                for item in &g.items {
                    self.exports(item)
                }
            }
            UseTree::Path(p) => self.exports(&p.tree),
            UseTree::Name(n) => self.name(
                &n.ident,
                ends(&n.ident.to_string(), &["Row", "Rows"]),
                false,
            ),
            UseTree::Rename(r) => {
                self.name(
                    &r.ident,
                    ends(&r.ident.to_string(), &["Row", "Rows"]),
                    false,
                );
                let name = r.rename.to_string();
                let bad = ends(&name, &["Row", "Rows"])
                    || self.model
                        && (ends(&name, &["RequestBody", "ResponseBody", "Results"])
                            || name.ends_with("Result")
                                && !r.ident.to_string().ends_with("Result"));
                self.name(&r.rename, bad, true);
            }
            UseTree::Glob(_) => (),
        }
    }

    fn declaration(&mut self, id: &syn::Ident) {
        let name = id.to_string();
        let mut bad = ends(&name, &["Row", "Rows"]);
        if self.model && ends(&name, SUFFIXES) {
            if EXCEPTIONS.contains(&(self.path.as_str(), name.as_str())) {
                self.exceptions.insert(name);
            } else {
                bad = true;
            }
        }
        self.name(id, bad, true)
    }
}

impl<'a> Visit<'a> for Audit {
    fn visit_item(&mut self, item: &'a Item) {
        match item {
            Item::Struct(s) if matches!(s.vis, Visibility::Public(_)) => self.declaration(&s.ident),
            Item::Enum(s) if matches!(s.vis, Visibility::Public(_)) => self.declaration(&s.ident),
            Item::Use(s) if matches!(s.vis, Visibility::Public(_)) => self.exports(&s.tree),
            Item::Type(s) if matches!(s.vis, Visibility::Public(_)) => {
                let name = s.ident.to_string();
                let result = match &*s.ty {
                    syn::Type::Path(p) => p.path.segments.last().is_some_and(|seg| {
                        seg.ident == "Result"
                            && matches!(seg.arguments, syn::PathArguments::AngleBracketed(_))
                    }),
                    _ => false,
                };
                let bad = ends(&name, &["Row", "Rows"])
                    || self.model
                        && (ends(&name, &["RequestBody", "ResponseBody", "Results"])
                            || name.ends_with("Result") && !result);
                self.name(&s.ident, bad, true);
            }
            _ => visit::visit_item(self, item),
        }
    }
}

fn scan(dir: &Path, audit: &mut Audit) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            scan(&path, audit)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            audit.path = path
                .strip_prefix("crates")?
                .to_string_lossy()
                .replace('\\', "/");
            let file = syn::parse_file(&fs::read_to_string(&path)?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            audit.visit_file(&file);
        }
    }
    Ok(())
}

pub fn check() -> Result<()> {
    let mut audit = Audit::default();
    for entry in fs::read_dir("crates")? {
        let entry = entry?;
        let dir = entry.path().join("src");
        if dir.is_dir() {
            audit.model = OWNERS.contains(&entry.file_name().to_string_lossy().as_ref());
            scan(&dir, &mut audit)?;
        }
    }
    for &(path, name) in EXCEPTIONS {
        if !audit.exceptions.contains(name) {
            audit
                .errors
                .push(format!("stale exception: {path}::{name}"))
        }
    }
    if !audit.errors.is_empty() {
        return Err(audit.errors.join("\n").into());
    }
    println!("Protocol type wrapper names passed");
    Ok(())
}

#[test]
fn exact_owners_and_exceptions() {
    for &(name, owner) in CANONICAL {
        let mut audit = Audit {
            path: owner.into(),
            ..Default::default()
        };
        audit.visit_file(&syn::parse_file(&format!("pub enum {name} {{ Active }}")).unwrap());
        audit.path = "other/src/lib.rs".into();
        audit.visit_file(&syn::parse_file(&format!("pub use domain::{name};")).unwrap());
        assert!(audit.errors.is_empty());
        audit.visit_file(
            &syn::parse_file(&format!(
                "pub enum {name} {{}} pub type {name} = Other; pub use domain::Other as {name};"
            ))
            .unwrap(),
        );
        assert_eq!(audit.errors.len(), 3);
    }
    for &(owner, name) in EXCEPTIONS {
        assert!(ends(name, SUFFIXES));
        let file = syn::parse_file(&format!("pub struct {name};")).unwrap();
        let mut audit = Audit {
            model: true,
            path: owner.into(),
            ..Default::default()
        };
        audit.visit_file(&file);
        assert!(audit.errors.is_empty());
        audit.path = "other/src/lib.rs".into();
        audit.visit_file(&file);
        assert_eq!(audit.errors.len(), 1);
    }
}

#[test]
fn wrapper_roles() {
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "wire/src/new.rs",
            "pub type LookupResult = LookupView; pub type ResultsResult<T> = Vec<T>; pub use domain::{LookupView as LookupResult, Receipt as LookupResponseBody};",
            &[
                "LookupResult",
                "ResultsResult",
                "LookupResult",
                "LookupResponseBody",
            ],
        ),
        (
            "wire/src/new.rs",
            "pub type ValidationResult<T> where T: Trait<Output = Value> = std::result::Result<T, Error>; pub type InvalidResult<T> where T: Trait<Output = Result<T, Error>> = View<T>; pub use error::Result as ValidationResult;",
            &["InvalidResult"],
        ),
        (
            "wire/src/new.rs",
            "pub struct RealmRows {} pub enum RealmResults {} pub type AliasRows = Vec<Realm>; pub use domain::{View as Row, Views as Rows};",
            &["RealmRows", "RealmResults", "AliasRows", "Row", "Rows"],
        ),
        (
            "wire/src/new.rs",
            "pub use domain::ObjectView as ObjectRow; pub use domain::{StateView as StateRow};",
            &["ObjectRow", "StateRow"],
        ),
        (
            "wire/src/new.rs",
            "pub struct ObjectRow {} pub enum StateRow {} pub type AliasRow = ObjectView;",
            &["ObjectRow", "StateRow", "AliasRow"],
        ),
        (
            "wire/src/new.rs",
            "struct StorageRow {} pub struct ObjectView {} pub struct CurrentObject {}",
            &[],
        ),
        (
            "wire/src/new.rs",
            "pub type IssueResponseBody = Receipt; pub type Result<T> = std::result::Result<T, Error>;",
            &["IssueResponseBody"],
        ),
        (
            "wire/src/new.rs",
            "pub struct KeyResult {} pub enum KeyItem {} pub struct KeyDetails {}",
            &["KeyResult", "KeyItem", "KeyDetails"],
        ),
        (
            "wire/src/new.rs",
            "pub struct KeyOutcome {} pub struct SigningKey {}",
            &[],
        ),
        (
            "models-collaboration/src/call_signal.rs",
            "pub struct IceCandidate {}",
            &[],
        ),
        (
            "wire/src/new.rs",
            "pub struct IceCandidate {}",
            &["IceCandidate"],
        ),
        (
            "models-collaboration/src/poll.rs",
            "pub struct VerifiedPollVote {} pub struct OtherResponse {}",
            &["OtherResponse"],
        ),
        (
            "wire/src/new.rs",
            "pub struct VerifiedPollVote {} pub struct OtherResponse {}",
            &["OtherResponse"],
        ),
        (
            "wire/src/new.rs",
            "\n            // pub struct FakeResult {}\n            const EXAMPLE: &str = \"pub enum FakeItem {}\";\n            pub type Result<T> = std::result::Result<T, Error>;\n        ",
            &[],
        ),
    ];
    for &(path, source, names) in cases {
        let mut audit = Audit {
            model: true,
            path: path.into(),
            ..Default::default()
        };
        audit.visit_file(&syn::parse_file(source).unwrap());
        let expected: Vec<_> = names
            .iter()
            .map(|name| format!("{path}: invalid public wrapper {name}"))
            .collect();
        assert_eq!(audit.errors, expected, "{source}");
    }
}
