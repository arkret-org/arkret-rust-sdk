//! Static source evidence only. Never credit a DTO mention, a test, an
//! arbitrary helper call, or a nested function as a live Client binding.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, Type, Visibility};

use crate::Result;

#[derive(Clone, PartialEq)]
enum Target {
    Parameter,
    Registered(String),
}

#[derive(Clone, PartialEq)]
enum Request {
    Operation(Target),
    Helper(String, Option<Target>),
}

#[derive(Default)]
struct Operations {
    requests: BTreeMap<String, Request>,
    reassigned: BTreeSet<String>,
    builder: bool,
    depth: usize,
    direct: BTreeSet<String>,
    forwarded: BTreeSet<String>,
    locals: BTreeMap<String, Target>,
    helpers: BTreeSet<String>,
    arguments: BTreeSet<(String, String)>,
    clones: BTreeSet<String>,
    forwards_parameter: bool,
}

fn literal_bool(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Bool(value) => Some(value.value),
            _ => None,
        },
        Expr::Paren(inner) => literal_bool(&inner.expr),
        _ => None,
    }
}

fn operation(mut arg: &Expr, locals: &BTreeMap<String, Target>) -> Option<Target> {
    if let Expr::Try(expr) = arg {
        arg = &expr.expr;
    }
    if let Expr::MethodCall(call) = arg
        && call.method == "into"
        && call.args.is_empty()
    {
        arg = &call.receiver;
    }
    if let Expr::Call(call) = arg {
        let Expr::Path(path) = &*call.func else {
            return None;
        };
        if !path.path.is_ident("bind") {
            return None;
        }
        arg = call.args.first()?;
    }
    let Expr::Path(path) = arg else {
        return None;
    };
    if let Some(id) = path.path.get_ident() {
        return locals.get(&id.to_string()).cloned();
    }
    let parts = &path.path.segments;
    if parts.len() != 2
        || !(parts[0].ident == "Operation" || parts[0].ident == "ServiceOperationId")
    {
        return None;
    }
    Some(Target::Registered(parts[1].ident.to_string()))
}

impl Operations {
    fn request(&self, expr: &Expr) -> Option<Request> {
        match expr {
            Expr::Try(inner) => self.request(&inner.expr),
            Expr::Paren(inner) => self.request(&inner.expr),
            Expr::Path(path) => self
                .requests
                .get(&path.path.get_ident()?.to_string())
                .cloned(),
            Expr::Call(call) if matches!(&*call.func, Expr::Path(p) if p.path.is_ident("Ok")) => {
                self.request(call.args.first()?)
            }
            Expr::MethodCall(call) => {
                let name = call.method.to_string();
                if matches!(
                    name.as_str(),
                    "header" | "headers" | "body" | "query" | "timeout"
                ) {
                    return self.request(&call.receiver);
                }
                if !self.client(&call.receiver) {
                    return None;
                }
                let target = call
                    .args
                    .first()
                    .and_then(|arg| operation(arg, &self.locals));
                match name.as_str() {
                    "operation_request" | "service_request" | "public_request"
                    | "request_unbounded" | "peer_request" => target.map(Request::Operation),
                    "canonical_json_body" | "apply_request_options" => {
                        self.request(call.args.first()?)
                    }
                    _ => Some(Request::Helper(name, target)),
                }
            }
            _ => None,
        }
    }

    fn client(&self, receiver: &Expr) -> bool {
        matches!(receiver, Expr::Path(path) if path.path.get_ident().is_some_and(|id| id == "self" || self.clones.contains(&id.to_string())))
    }

    fn credit(&mut self, request: Request) {
        match request {
            Request::Operation(Target::Parameter) => self.forwards_parameter = true,
            Request::Operation(Target::Registered(id)) => {
                self.direct.insert(id);
            }
            Request::Helper(name, target) => {
                if let Some(Target::Registered(id)) = target {
                    self.arguments.insert((name.clone(), id));
                }
                self.helpers.insert(name);
            }
        }
    }
}

impl<'ast> Visit<'ast> for Operations {
    fn visit_item(&mut self, _: &Item) {}
    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.depth += 1;
        let outer_requests = self.requests.clone();
        let outer = self.locals.clone();
        let outer_clones = self.clones.clone();
        for statement in &block.stmts {
            if let syn::Stmt::Local(local) = statement {
                if let Some(init) = &local.init {
                    self.visit_expr(&init.expr);
                }
            } else {
                self.visit_stmt(statement);
            }
            if let syn::Stmt::Local(local) = statement {
                if let syn::Pat::Ident(binding) = &local.pat {
                    let name = binding.ident.to_string();
                    let id = local
                        .init
                        .as_ref()
                        .and_then(|init| operation(&init.expr, &self.locals));
                    let planned = local
                        .init
                        .as_ref()
                        .and_then(|init| self.request(&init.expr));
                    self.requests.remove(&name);
                    if let Some(request) = planned {
                        self.requests.insert(name.clone(), request);
                    }
                    self.locals.remove(&name);
                    self.clones.remove(&name);
                    if let Some(init) = &local.init
                        && let Expr::MethodCall(call) = &*init.expr
                        && call.method == "clone"
                        && call.args.is_empty()
                        && matches!(&*call.receiver, Expr::Path(receiver) if receiver.path.is_ident("self"))
                    {
                        self.clones.insert(name.clone());
                    }
                    if binding.mutability.is_none()
                        && let Some(id) = id
                    {
                        self.locals.insert(name, id);
                    }
                } else {
                    self.visit_pat(&local.pat);
                }
            }
            if matches!(statement, syn::Stmt::Expr(Expr::Return(_), _)) {
                break;
            }
        }
        if self.builder
            && self.depth == 1
            && !block
                .stmts
                .iter()
                .any(|s| matches!(s, syn::Stmt::Expr(Expr::Return(_), _)))
            && let Some(syn::Stmt::Expr(expr, None)) = block.stmts.last()
            && let Some(request) = self.request(expr)
        {
            self.credit(request);
        }
        self.depth -= 1;
        self.requests = outer_requests;
        self.requests
            .retain(|name, _| !self.reassigned.contains(name));
        self.locals = outer;
        self.clones = outer_clones;
    }

    fn visit_pat_ident(&mut self, pat: &syn::PatIdent) {
        self.requests.remove(&pat.ident.to_string());
        self.locals.remove(&pat.ident.to_string());
        self.clones.remove(&pat.ident.to_string());
        visit::visit_pat_ident(self, pat);
    }

    fn visit_expr_assign(&mut self, expr: &syn::ExprAssign) {
        if let Expr::Path(path) = &*expr.left
            && let Some(id) = path.path.get_ident()
        {
            let name = id.to_string();
            // Header/query decoration preserves the same planned request.
            // An unknown replacement inside any branch invalidates that evidence.
            if self.request(&expr.right).as_ref() != self.requests.get(&name) {
                self.requests.remove(&name);
                self.reassigned.insert(name.clone());
            }
            self.locals.remove(&name);
            self.clones.remove(&name);
        }
        visit::visit_expr_assign(self, expr);
    }

    // A nested async block builds a future. Visiting its body would credit
    // sends even when the future is discarded without being polled.
    fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}

    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}

    fn visit_expr_if(&mut self, branch: &syn::ExprIf) {
        match literal_bool(&branch.cond) {
            Some(false) => {
                if let Some((_, other)) = &branch.else_branch {
                    self.visit_expr(other);
                }
            }
            Some(true) => self.visit_block(&branch.then_branch),
            None => visit::visit_expr_if(self, branch),
        }
    }

    fn visit_expr_while(&mut self, loop_expr: &syn::ExprWhile) {
        if literal_bool(&loop_expr.cond) != Some(false) {
            visit::visit_expr_while(self, loop_expr);
        }
    }

    fn visit_expr_await(&mut self, expr: &syn::ExprAwait) {
        if let Expr::MethodCall(call) = &*expr.base
            && self.client(&call.receiver)
        {
            let name = call.method.to_string();
            let target = call
                .args
                .first()
                .and_then(|arg| operation(arg, &self.locals));
            let request = match name.as_str() {
                "peer_json"
                | "get_operation"
                | "post_protocol_replay_safe"
                | "send_operation"
                | "send_operation_with_options" => target.map(Request::Operation),
                "send_response"
                | "send_json"
                | "send_json_limited"
                | "send_json_for_scenario"
                | "send_json_protocol_replay_safe"
                | "send_json_protocol_replay_safe_for_scenario"
                | "execute_direct_blob_read"
                | "execute_with_replay_policy"
                | "execute" => call.args.first().and_then(|arg| self.request(arg)),
                _ => Some(Request::Helper(name, target)),
            };
            if let Some(request) = request {
                self.credit(request);
            }
        }
        if let Expr::MethodCall(call) = &*expr.base
            && let Expr::Field(field) = &*call.receiver
            && matches!(&field.member, syn::Member::Named(id) if id == "client")
            && matches!(&*field.base, Expr::Path(path) if path.path.is_ident("self"))
        {
            self.forwarded.insert(call.method.to_string());
        }
        visit::visit_expr_await(self, expr);
    }
}

fn bindings(
    source: &str,
    owner: &str,
    delegated: &BTreeSet<(String, String)>,
) -> Result<BTreeSet<(String, String)>> {
    let mut found = BTreeSet::new();
    let mut methods = BTreeMap::new();
    for item in syn::parse_file(source)?.items {
        let Item::Impl(block) = item else {
            continue;
        };
        if block.trait_.is_some()
            || !matches!(&*block.self_ty, Type::Path(path) if path.path.is_ident(owner))
            || block.attrs.iter().any(|a| a.path().is_ident("cfg"))
        {
            continue;
        }
        for member in block.items {
            let ImplItem::Fn(method) = member else {
                continue;
            };
            if method
                .attrs
                .iter()
                .any(|a| a.path().is_ident("cfg") || a.path().is_ident("test"))
            {
                continue;
            }
            let mut operations = Operations {
                builder: method.sig.asyncness.is_none(),
                ..Default::default()
            };
            if let Some(syn::FnArg::Typed(arg)) = method.sig.inputs.iter().nth(1)
                && let syn::Pat::Ident(param) = &*arg.pat
            {
                operations
                    .locals
                    .insert(param.ident.to_string(), Target::Parameter);
            }
            operations.visit_block(&method.block);
            let public =
                matches!(method.vis, Visibility::Public(_)) && method.sig.asyncness.is_some();
            let name = method.sig.ident.to_string();
            if owner == "Client"
                && !operations.builder
                && matches!(method.vis, Visibility::Restricted(_))
            {
                for (_, wrapper) in delegated.iter().filter(|(target, _)| target == &name) {
                    found.extend(
                        operations
                            .direct
                            .iter()
                            .map(|id| (id.clone(), format!("OwnStationStateClient::{wrapper}"))),
                    );
                }
            }
            methods.insert(name, (public, operations));
        }
    }
    for (name, (public, method)) in &methods {
        if !public {
            continue;
        }
        if owner != "Client" {
            found.extend(
                method
                    .forwarded
                    .iter()
                    .map(|target| (target.clone(), name.clone())),
            );
            continue;
        }
        // Follow consumed private request builders within this same Client impl
        // file. The public API remains the evidence anchor, never the helper.
        let mut stack = vec![name];
        let mut seen = BTreeSet::new();
        while let Some(current) = stack.pop() {
            if !seen.insert(current) {
                continue;
            }
            let calls = &methods[current].1;
            found.extend(calls.direct.iter().map(|id| (id.clone(), name.clone())));
            for helper in &calls.helpers {
                if let Some((false, _)) = methods.get(helper) {
                    stack.push(helper);
                }
            }
            for (helper, id) in &calls.arguments {
                if methods
                    .get(helper)
                    .is_some_and(|(public, op)| !public && op.forwards_parameter)
                {
                    found.insert((id.clone(), name.clone()));
                }
            }
        }
    }
    Ok(found)
}

pub fn print() -> Result<()> {
    let mut rows = BTreeSet::new();
    let wrappers = "crates/http-client/src/own_station_results.rs";
    let delegated = bindings(
        &fs::read_to_string(wrappers)?,
        "OwnStationStateClient",
        &BTreeSet::new(),
    )?;
    let root = "crates/http-client/src/endpoints";
    for item in syn::parse_file(&fs::read_to_string(format!("{root}.rs"))?)?.items {
        let Item::Mod(module) = item else {
            continue;
        };
        if module.content.is_some() || module.attrs.iter().any(|a| a.path().is_ident("cfg")) {
            continue;
        }
        let path = format!("{root}/{}.rs", module.ident);
        for (id, name) in bindings(&fs::read_to_string(&path)?, "Client", &delegated)? {
            if let Some(wrapper) = name.strip_prefix("OwnStationStateClient::") {
                rows.insert(format!(
                    "{id}\t{wrappers}::OwnStationStateClient::{wrapper}"
                ));
                continue;
            }
            for (target, wrapper) in &delegated {
                if *target == name && wrapper == target {
                    rows.insert(format!(
                        "{id}\t{wrappers}::OwnStationStateClient::{wrapper}"
                    ));
                }
            }
            rows.insert(format!("{id}\t{path}::Client::{name}"));
        }
    }
    if rows.is_empty() {
        return Err("no direct Client operation bindings".into());
    }
    for row in rows {
        println!("{row}");
    }
    Ok(())
}

#[test]
fn collects_only_public_direct_transport_calls() {
    let found = bindings(
        r#"
        impl Client {
            pub async fn page(&self) {
                let builder = self.operation_request(bind(Operation::ListV1, id)?)?;
                self.send_response(builder).await?;
                self.operation_request(Operation::NotSentV1)?;
                let mut replaced = self.operation_request(Operation::ReplacedV1)?;
                if condition { replaced = other(); }
                self.send_json(replaced).await?;
                let mut kept = self.operation_request(Operation::KeptV1)?;
                kept = kept.query(&pairs);
                self.send_json(kept).await?;
                self.send_operation(Operation::NotAwaitedV1, body);
                let _ = async { self.send_operation(Operation::DroppedFutureV1, body).await };
                other.send_operation(Operation::UnrelatedV1, body);
                if false { self.operation_request(Operation::NeverV1); }
                fn nested() { self.operation_request(Operation::NestedV1); }
            }
            #[cfg(test)]
            pub async fn fixture(&self) { self.public_request(Operation::TestV1); }
            async fn internal(&self) { self.send_operation(Operation::HiddenV1, body); }
        }
    "#,
        "Client",
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(
        found,
        BTreeSet::from([
            ("ListV1".into(), "page".into()),
            ("KeptV1".into(), "page".into())
        ])
    );
}

#[test]
fn collects_only_awaited_calls_on_the_wrapped_client() {
    let found = bindings(
        r#"
        impl OwnStationStateClient {
            pub async fn scan(&self) {
                if false { self.client.unreachable().await; }
                other.client.wrong().await;
                self.client.not_awaited();
                self.client.scan(request).await?;
            }
        }
    "#,
        "OwnStationStateClient",
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(found, BTreeSet::from([("scan".into(), "scan".into())]));
}

#[test]
fn follows_consumed_helpers_and_immutable_paths_only() {
    let found = bindings(
        r#"
        impl Client {
            async fn forward(&self, target: Operation) {
                let (a, b) = self.credentials();
                let target = target.into();
                self.send_response(self.service_request(target)?).await?;
            }
            fn parameters(&self) {
                self.request_unbounded(Operation::StreamV1)
            }
            fn unused(&self) { self.request_unbounded(Operation::DroppedV1) }
            async fn stream(&self) {
                let dropped = self.unused()?;
                self.send_response(dropped);
                self.unused()?;
                self.send_response(self.parameters()?).await
            }
            async fn ignores(&self, op: Operation) { let op = other(); self.service_request(op)?; }
            pub async fn subscribe(&self) {
                self.stream().await?;
                self.forward(Operation::SendV1).await?;
                self.forward(Operation::NotAwaitedV1);
                self.ignores(Operation::UnusedV1).await?;
                let path = bind(Operation::GetV1, id)?;
                { let path = other(); self.get_operation(path).await; }
                self.get_operation(path).await;
                let path = bind(Operation::ShadowedV1, id)?;
                let path = other();
                self.get_operation(path).await;
                let copy = self.clone();
                copy.send_operation(Operation::BoundV1, body).await;
                let ignored = || self.get_operation(Operation::ClosureV1);
                return;
                self.request_unbounded(Operation::NeverV1);
            }
        }
    "#,
        "Client",
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(
        found,
        ["StreamV1", "SendV1", "GetV1", "BoundV1"]
            .into_iter()
            .map(|id| (id.into(), "subscribe".into()))
            .collect()
    );
}

#[test]
fn internal_transport_requires_a_public_awaited_wrapper() {
    let delegated = bindings(
        "impl OwnStationStateClient {
        pub async fn query(&self) { self.client.fetch().await }
    }",
        "OwnStationStateClient",
        &BTreeSet::new(),
    )
    .unwrap();
    let found = bindings(
        "impl Client {
        pub(crate) async fn fetch(&self) { self.send_response(self.operation_request(Operation::FetchV1)?).await }
        pub(crate) async fn hidden(&self) { self.operation_request(Operation::HiddenV1) }
    }",
        "Client",
        &delegated,
    )
    .unwrap();
    assert_eq!(
        found,
        BTreeSet::from([("FetchV1".into(), "OwnStationStateClient::query".into())])
    );
}
