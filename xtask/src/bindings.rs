//! Direct source evidence only. Never credit a DTO mention, a test, an
//! arbitrary helper call, or a nested function as a live Client binding.
use std::collections::BTreeSet;
use std::fs;

use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, ImplItem, Item, Type, Visibility};

use crate::Result;

#[derive(Default)]
struct Operations(BTreeSet<String>);

fn operation(mut arg: &Expr) -> Option<String> {
    if let Expr::Try(expr) = arg {
        arg = &expr.expr;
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
    let parts = &path.path.segments;
    if parts.len() != 2
        || !(parts[0].ident == "Operation" || parts[0].ident == "ServiceOperationId")
    {
        return None;
    }
    Some(parts[1].ident.to_string())
}

impl<'ast> Visit<'ast> for Operations {
    fn visit_item(&mut self, _: &Item) {}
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
        ) && matches!(&*call.receiver,Expr::Path(path) if path.path.is_ident("self"))
            && let Some(id) = call.args.first().and_then(operation)
        {
            self.0.insert(id);
        }
        visit::visit_expr_method_call(self, call);
    }
}

fn bindings(source: &str) -> Result<BTreeSet<(String, String)>> {
    let mut found = BTreeSet::new();
    for item in syn::parse_file(source)?.items {
        let Item::Impl(block) = item else {
            continue;
        };
        if block.trait_.is_some()
            || !matches!(&*block.self_ty, Type::Path(path) if path.path.is_ident("Client"))
            || block.attrs.iter().any(|a| a.path().is_ident("cfg"))
        {
            continue;
        }
        for member in block.items {
            let ImplItem::Fn(method) = member else {
                continue;
            };
            if !matches!(method.vis, Visibility::Public(_))
                || method.sig.asyncness.is_none()
                || method
                    .attrs
                    .iter()
                    .any(|a| a.path().is_ident("cfg") || a.path().is_ident("test"))
            {
                continue;
            }
            let mut operations = Operations::default();
            operations.visit_block(&method.block);
            for id in operations.0 {
                found.insert((id, method.sig.ident.to_string()));
            }
        }
    }
    Ok(found)
}

pub fn print() -> Result<()> {
    let mut rows = BTreeSet::new();
    let root = "crates/http-client/src/endpoints";
    for item in syn::parse_file(&fs::read_to_string(format!("{root}.rs"))?)?.items {
        let Item::Mod(module) = item else {
            continue;
        };
        if module.content.is_some() || module.attrs.iter().any(|a| a.path().is_ident("cfg")) {
            continue;
        }
        let path = format!("{root}/{}.rs", module.ident);
        for (id, name) in bindings(&fs::read_to_string(&path)?)? {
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
                fn nested() { self.operation_request(Operation::NestedV1); }
            }
            #[cfg(test)]
            pub async fn fixture(&self) { self.public_request(Operation::TestV1); }
            async fn internal(&self) { self.send_operation(Operation::HiddenV1, body); }
        }
    "#,
    )
    .unwrap();
    assert_eq!(found, BTreeSet::from([("ListV1".into(), "page".into())]));
}
