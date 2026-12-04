//! Route middleware for device tokens (PHP `AuthenticateDevice`, `AuthenticateUserOrDevice`).
//!
//! A device token is a JWT whose subject type is `device`. It must never pass where a user is
//! expected: `AuthenticateJwt`, the scope middleware and `JwtGuard` refuse it
//! (`SpJwtServices::reject_subject_types`), and these middleware are the only way in.
//!
//! - [`AuthenticateDevice`]: `401` unless the bearer token is a live device token whose device
//!   row exists and is not revoked. Stores a [`DevicePrincipal`] in the request extensions and
//!   deliberately **no** bare `JwtPrincipal` (a later user middleware would otherwise reuse it).
//! - [`AuthenticateUserOrDevice`]: a device token gives a [`DevicePrincipal`], any other valid
//!   token the usual `JwtPrincipal`.

use laravel::http::{Middleware, Next, Request, Response};

use crate::contracts::JwtPrincipal;
use crate::error::SpJwtError;
use crate::guards::{authenticate_bearer, rejected_subject};
use crate::modules::devices::{DEVICE_SUBJECT_TYPE, DeviceRecord};
use crate::provider::SpJwtServices;

/// The authenticated device of a request: read it with `request.extension::<DevicePrincipal>()`.
#[derive(Debug, Clone)]
pub struct DevicePrincipal {
    pub principal: JwtPrincipal,
    pub device: DeviceRecord,
}

enum Outcome {
    Device(Box<DevicePrincipal>),
    User(JwtPrincipal),
    Unauthenticated,
    Failed,
}

async fn authenticate(request: &mut Request) -> (Option<std::sync::Arc<SpJwtServices>>, Outcome) {
    let Ok(services) =
        laravel::http::__extract::<laravel::container::Inject<SpJwtServices>>(request).await
    else {
        return (None, Outcome::Failed);
    };
    let services: std::sync::Arc<SpJwtServices> = services.into();
    let outcome = classify(request, &services).await;
    (Some(services), outcome)
}

async fn classify(request: &Request, services: &SpJwtServices) -> Outcome {
    let principal = match authenticate_bearer(request.headers(), services).await {
        Ok(principal) => principal,
        Err(
            SpJwtError::Unauthenticated
            | SpJwtError::Forbidden
            | SpJwtError::CsrfMismatch
            | SpJwtError::InvalidInput { .. }
            | SpJwtError::RateLimited { .. },
        ) => return Outcome::Unauthenticated,
        Err(_) => return Outcome::Failed,
    };
    if principal.subject_type != DEVICE_SUBJECT_TYPE {
        return if rejected_subject(services, &principal) {
            Outcome::Unauthenticated
        } else {
            Outcome::User(principal)
        };
    }
    let Some(devices) = &services.devices else {
        return Outcome::Unauthenticated;
    };
    match devices.device_for_principal(&principal).await {
        Ok(device) => {
            devices
                .note_seen(&device, services.config.last_used_interval_minutes)
                .await;
            Outcome::Device(Box::new(DevicePrincipal { principal, device }))
        }
        Err(SpJwtError::Unauthenticated) => Outcome::Unauthenticated,
        Err(_) => Outcome::Failed,
    }
}

/// `401` unless the request carries a live device token.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthenticateDevice;

impl Middleware for AuthenticateDevice {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let (services, outcome) = authenticate(&mut request).await;
        let Some(services) = services else {
            return Ok(crate::guards::failure_response_plain(500, "Server Error."));
        };
        match outcome {
            Outcome::Device(device) => {
                request.extensions_mut().insert(*device);
                Ok(next.run(request).await)
            }
            Outcome::User(_) | Outcome::Unauthenticated => Ok(crate::guards::failure_response(
                &services,
                401,
                "Unauthenticated.",
            )),
            Outcome::Failed => Ok(crate::guards::failure_response(
                &services,
                500,
                "Server Error.",
            )),
        }
    }
}

/// A live user token or a live device token; `401` otherwise.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthenticateUserOrDevice;

impl Middleware for AuthenticateUserOrDevice {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let (services, outcome) = authenticate(&mut request).await;
        let Some(services) = services else {
            return Ok(crate::guards::failure_response_plain(500, "Server Error."));
        };
        match outcome {
            Outcome::Device(device) => {
                request.extensions_mut().insert(*device);
                Ok(next.run(request).await)
            }
            Outcome::User(principal) => {
                request.extensions_mut().insert(principal);
                Ok(next.run(request).await)
            }
            Outcome::Unauthenticated => Ok(crate::guards::failure_response(
                &services,
                401,
                "Unauthenticated.",
            )),
            Outcome::Failed => Ok(crate::guards::failure_response(
                &services,
                500,
                "Server Error.",
            )),
        }
    }
}
