//! A Widget host must pin the checked connection address and re-run this
//! gate for nested resources, redirects and every WebSocket reconnect.

use std::net::SocketAddr;

use url::Url;

use crate::OutboundPolicy;

#[derive(Clone, Copy, Debug)]
pub struct WidgetIsolation<'a> {
    pub instance: &'a str,
    pub origin: &'a Url,
    pub sandboxed: bool,
    pub intercepts_connections: bool,
}

impl WidgetIsolation<'_> {
    pub fn permits_message(
        &self,
        instance: &str,
        sender: &Url,
        currently_authorized: bool,
    ) -> bool {
        self.sandboxed
            && currently_authorized
            && !instance.is_empty()
            && instance == self.instance
            && self.origin.scheme() == "https"
            && sender.scheme() == "https"
            && sender.origin() == self.origin.origin()
    }

    pub fn permits_connection(
        &self,
        target: &Url,
        addresses: &[SocketAddr],
        actual: SocketAddr,
        allowed_origins: &[Url],
        top_level_escape: bool,
    ) -> bool {
        if !self.sandboxed
            || !self.intercepts_connections
            || top_level_escape
            || !matches!(target.scheme(), "https" | "wss")
            || !target.username().is_empty()
            || target.password().is_some()
            || !allowed_origins
                .iter()
                .any(|origin| origin.origin() == target.origin())
            || !addresses.contains(&actual)
            || target.port_or_known_default() != Some(actual.port())
        {
            return false;
        }
        let policy = OutboundPolicy::public_https();
        target
            .host_str()
            .is_some_and(|host| policy.validate_host(host).is_ok())
            && policy.validate_resolved_addresses(addresses).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recheck_each_hop_and_instance() {
        let origin = Url::parse("https://widget.example/").unwrap();
        let host = WidgetIsolation {
            instance: "one",
            origin: &origin,
            sandboxed: true,
            intercepts_connections: true,
        };
        let public = "8.8.8.8:443".parse().unwrap();
        let private = "127.0.0.1:443".parse().unwrap();
        let allowed = std::slice::from_ref(&origin);
        assert!(host.permits_message("one", &origin, true));
        assert!(!host.permits_message("two", &origin, true));
        assert!(!host.permits_message("one", &origin, false));
        assert!(host.permits_connection(&origin, &[public], public, allowed, false));
        assert!(!host.permits_connection(&origin, &[public], private, allowed, false));
        assert!(!host.permits_connection(&origin, &[private], private, allowed, false));
        assert!(!host.permits_connection(&origin, &[public], public, allowed, true));
        assert!(!host.permits_connection(&origin, &[public], public, &[], false));
        let unsupported = WidgetIsolation {
            intercepts_connections: false,
            ..host
        };
        assert!(!unsupported.permits_connection(&origin, &[public], public, allowed, false));
    }
}
