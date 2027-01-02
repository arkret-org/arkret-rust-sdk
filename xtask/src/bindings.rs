//! Static source evidence only. Never credit a DTO mention, a test, an
//! arbitrary helper call, or a nested function as a live Client binding.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, ImplItem, Item, Type, Visibility};

use crate::Result;

#[derive(Clone)]
enum Target {
    Parameter,
    Registered(String),
}

#[derive(Default)]
struct Operations {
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
    fn helper(&mut self, expr: &Expr) {
        if let Expr::MethodCall(call) = expr
            && matches!(&*call.receiver, Expr::Path(p) if p.path.is_ident("self"))
        {
            let name = call.method.to_string();
            self.helpers.insert(name.clone());
            if let Some(Target::Registered(id)) = call
                .args
                .first()
                .and_then(|arg| operation(arg, &self.locals))
            {
                self.arguments.insert((name, id));
            }
        }
    }
}

impl<'ast> Visit<'ast> for Operations {
    fn visit_item(&mut self, _: &Item) {}
    fn visit_block(&mut self, block: &'ast syn::Block) {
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
        self.locals = outer;
        self.clones = outer_clones;
    }

    fn visit_pat_ident(&mut self, pat: &syn::PatIdent) {
        self.locals.remove(&pat.ident.to_string());
        self.clones.remove(&pat.ident.to_string());
        visit::visit_pat_ident(self, pat);
    }

    fn visit_expr_assign(&mut self, expr: &syn::ExprAssign) {
        if let Expr::Path(path) = &*expr.left
            && let Some(id) = path.path.get_ident()
        {
            self.clones.remove(&id.to_string());
        }
        visit::visit_expr_assign(self, expr);
    }

    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}

    fn visit_expr_try(&mut self, expr: &'ast syn::ExprTry) {
        self.helper(&expr.expr);
        visit::visit_expr_try(self, expr);
    }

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
        self.helper(&expr.base);
        if let Expr::MethodCall(call) = &*expr.base
            && let Expr::Field(field) = &*call.receiver
            && matches!(&field.member, syn::Member::Named(id) if id == "client")
            && matches!(&*field.base, Expr::Path(path) if path.path.is_ident("self"))
        {
            self.forwarded.insert(call.method.to_string());
        }
        visit::visit_expr_await(self, expr);
    }

    fn visit_expr_method_call(&mut self, call: &ExprMethodCall) {
        if matches!(
            call.method.to_string().as_str(),
            "peer_json"
                | "peer_request"
                | "get_operation"
                | "post_protocol_replay_safe"
                | "send_operation"
                | "send_operation_with_options"
                | "operation_request"
                | "service_request"
                | "public_request"
                | "request_unbounded"
        ) && let Expr::Path(receiver) = &*call.receiver
            && let Some(id) = receiver.path.get_ident()
            && (id == "self" || self.clones.contains(&id.to_string()))
            && let Some(operation) = call
                .args
                .first()
                .and_then(|arg| operation(arg, &self.locals))
        {
            match operation {
                Target::Parameter => self.forwards_parameter = true,
                Target::Registered(id) => {
                    self.direct.insert(id);
                }
            }
        }
        visit::visit_expr_method_call(self, call);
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
            let mut operations = Operations::default();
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
            if owner == "Client" && matches!(method.vis, Visibility::Restricted(_)) {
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
                self.operation_request(bind(Operation::ListV1, id)?)?;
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
    assert_eq!(found, BTreeSet::from([("ListV1".into(), "page".into())]));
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
                self.service_request(target)?;
            }
            fn parameters(&self) {
                self.request_unbounded(Operation::StreamV1)
            }
            async fn stream(&self) {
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
        pub(crate) async fn fetch(&self) { self.operation_request(Operation::FetchV1) }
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
