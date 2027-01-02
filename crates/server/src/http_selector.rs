//! HTTP subject selection before credentials, nonces or business input are read.
//! Only chooses an eligible branch. Each branch must still verify its proofs.
use arkret_wire::ServiceOperationId;

const ANONYMOUS: u8 = 1;
const SESSION: u8 = 2;
const SERVICE: u8 = 4;
const MANAGED: u8 = 8;
const PRESIGN: u8 = 16;

include!("generated/http_selectors.rs");

/// Early failures at the HTTP authentication boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorError {
    Unauthenticated,
    SignatureRequired,
    PresignWithAuthorization,
}

/// Check the registered alternatives after wire-size limits, before parsing
/// business JSON. Pass header names only, never credentials or signed bytes.
pub fn check<'a>(
    operation: ServiceOperationId,
    names: impl IntoIterator<Item = &'a str>,
    has_presign: bool,
    high_security: bool,
) -> Result<(), SelectorError> {
    use SelectorError::*;
    let mut selected = 0u8;
    let mut signature = false;
    let mut input = false;
    let mut authorization = false;
    let mut dpop = false;
    for name in names {
        match name.to_ascii_lowercase().as_str() {
            "authorization" => {
                authorization = true;
                selected |= SESSION;
            }
            "dpop" => {
                dpop = true;
                selected |= SESSION;
            }
            "source-service-id" => selected |= SERVICE,
            "arkret-managed-device" => selected |= MANAGED,
            "signature" => signature = true,
            "signature-input" => input = true,
            "x-arkret-wait-for" | "x-arkret-request-id" => {}
            name if name.starts_with("arkret-") || name.starts_with("x-arkret-") => {
                return Err(Unauthenticated);
            }
            _ => {}
        }
    }
    let allowed = allowed(operation);
    if selected.count_ones() > 1 || selected & !allowed != 0 {
        return Err(Unauthenticated);
    }
    if has_presign {
        if allowed & PRESIGN == 0 || selected & (SERVICE | MANAGED) != 0 {
            return Err(Unauthenticated);
        }
        if authorization {
            return Err(PresignWithAuthorization);
        }
        if dpop || signature || input {
            return Err(Unauthenticated);
        }
        return Ok(());
    }
    if selected == 0 {
        if signature || input {
            return Err(Unauthenticated);
        }
        if allowed & ANONYMOUS != 0 {
            return Ok(());
        }
        return Err(if allowed == SERVICE || allowed == MANAGED {
            SignatureRequired
        } else {
            Unauthenticated
        });
    }
    let signed_session = selected == SESSION
        && high_security
        && operation
            .as_str()
            .starts_with(arkret_wire::runtime_contracts::HIGH_SECURITY_SESSION_OPERATION_PREFIX);
    if signed_session && dpop {
        return Err(Unauthenticated);
    }
    if (selected == SERVICE || selected == MANAGED || signed_session) && !(signature && input) {
        return Err(SignatureRequired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use SelectorError::*;
    use ServiceOperationId::*;

    use super::*;

    #[test]
    fn registry_categories_apply_before_proof_validation() {
        assert_eq!(ServiceOperationId::ALL.len(), 183);
        let mut public = 0;
        for &op in ServiceOperationId::ALL {
            let mask = allowed(op);
            assert_eq!(
                mask == ANONYMOUS,
                matches!(
                    op,
                    EdgeAppletReadDescribeV1
                        | FindDirectoryReadDescribeV1
                        | GateAccountErasureRequestCommandRecoverV1
                        | GateStationEndpointReconfirmationCommandExchangeV1
                        | OpenDevicePairingReadStatusV1
                        | OpenInviteLocatorReadResolveV1
                        | OpenMimiProviderDirectoryResourceGetV1
                        | OpenPrincipalResolutionResourceGetV1
                        | OpenRealmAuthorityBundleReadResolveV1
                        | OpenServiceResolutionResourceGetV1
                        | ServerReadDescribeV1
                ),
                "{op:?}"
            );
            if mask == ANONYMOUS {
                public += 1;
            }
            for (selector, flag) in [
                ("Authorization", SESSION),
                ("Source-Service-ID", SERVICE),
                ("Arkret-Managed-Device", MANAGED),
            ] {
                assert_eq!(
                    check(op, [selector, "Signature", "Signature-Input"], false, false).is_ok(),
                    mask & flag != 0,
                    "{op:?}"
                );
                for retired in [
                    "Arkret-Realm-Actor-Control",
                    "X-ARKRET-UNKNOWN",
                    "Arkret-Future",
                ] {
                    assert_eq!(
                        check(op, [selector, retired], false, false),
                        Err(Unauthenticated)
                    );
                }
            }
            assert_eq!(check(op, ["Signature"], false, false), Err(Unauthenticated));
            assert_eq!(
                check(op, ["DPoP", "source-service-id"], false, false),
                Err(Unauthenticated)
            );
            assert_eq!(
                check(op, ["x-arkret-wait-for"], false, false).is_ok(),
                mask & ANONYMOUS != 0
            );
        }
        assert_eq!(public, 11);
        for operation in [
            EdgeAppletProtocolResourceGetV1,
            EdgeAppletRealmReadResolveV1,
            EdgeAppletThirdPartyLocationReadResolveV1,
        ] {
            assert_eq!(allowed(operation), SERVICE);
            assert_eq!(check(operation, [], false, false), Err(SignatureRequired));
        }
        assert_eq!(allowed(OpenDevicePairingReadResolveV1), ANONYMOUS | SESSION);
    }

    #[test]
    fn shared_routes_do_not_fall_back_to_another_subject() {
        let op = SelfRealmActorMaterialReadResolveV1;
        assert_eq!(
            check(op, ["arkret-managed-device"], false, false),
            Err(Unauthenticated)
        );
        assert_eq!(
            check(op, ["Source-Service-ID", "Signature"], false, false),
            Err(SignatureRequired)
        );
        assert_eq!(
            check(op, ["Authorization"], false, true),
            Err(SignatureRequired)
        );
        assert_eq!(
            check(op, ["Authorization", "DPoP"], false, true),
            Err(Unauthenticated)
        );
        assert_eq!(check(op, ["Authorization", "DPoP"], false, false), Ok(()));
        assert_eq!(
            check(OpenDevicePairingReadResolveV1, [], false, false),
            Ok(())
        );
        assert_eq!(
            check(GateAccountSessionGrantCommandIssueV1, [], false, false),
            Err(Unauthenticated)
        );
        assert_eq!(
            check(
                GateAccountSessionGrantCommandIssueV1,
                ["DPoP"],
                false,
                false
            ),
            Ok(())
        );
        for op in [SelfBlobResourceGetV1, SelfBlobResourceHeadV1] {
            assert_eq!(check(op, [], true, false), Ok(()));
            assert_eq!(
                check(op, ["authorization"], true, false),
                Err(PresignWithAuthorization)
            );
            assert_eq!(
                check(op, ["Source-Service-ID"], true, false),
                Err(Unauthenticated)
            );
        }
    }
}
