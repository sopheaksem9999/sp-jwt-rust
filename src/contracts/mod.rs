//! Contracts a host implements or consumes: the subject of a token, the context an issue runs
//! with, validators, and the authenticated principal.

mod subject;
mod validator;

pub use subject::{
    JwtPrincipal, JwtSubject, RESERVED_CLAIMS, SubjectResolver, TokenContext, validate_scopes,
};
pub use validator::TokenContextValidator;
