use crate::contracts::subject::{JwtSubject, TokenContext};
use crate::error::{BoxFuture, SpJwtResult};

/// Runs before every token issue (the PHP `TokenContextValidator`). Return an error to refuse.
pub trait TokenContextValidator: Send + Sync {
    fn validate<'a>(
        &'a self,
        subject: &'a dyn JwtSubject,
        ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<()>>;
}
