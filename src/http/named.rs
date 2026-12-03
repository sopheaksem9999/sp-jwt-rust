//! Host middleware registered by name (`session_routes.middleware` lists names, as PHP lists
//! Laravel middleware strings).
//!
//! `laravel::http::Middleware` returns an `impl Future` and so cannot be a trait object; this
//! object-safe wrapper is implemented for every `Middleware`, so a host registers
//! `Arc::new(Throttle::per_minute(60))` (or its own middleware) under a name.

use std::sync::Arc;

use laravel::http::{Middleware, Next, Request, Response};

use crate::error::BoxFuture;

/// An object-safe middleware. Implemented for every [`Middleware`].
pub trait NamedMiddleware: Send + Sync + 'static {
    fn handle_named<'a>(
        &'a self,
        request: Request,
        next: Next,
    ) -> BoxFuture<'a, laravel::Result<Response>>;
}

impl<M: Middleware> NamedMiddleware for M {
    fn handle_named<'a>(
        &'a self,
        request: Request,
        next: Next,
    ) -> BoxFuture<'a, laravel::Result<Response>> {
        Box::pin(Middleware::handle(self, request, next))
    }
}

#[cfg_attr(not(feature = "sessions"), allow(dead_code))]
/// Puts a registered [`NamedMiddleware`] back into a route's middleware stack.
#[derive(Clone)]
pub(crate) struct Registered(pub(crate) Arc<dyn NamedMiddleware>);

impl Middleware for Registered {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        self.0.handle_named(request, next).await
    }
}
