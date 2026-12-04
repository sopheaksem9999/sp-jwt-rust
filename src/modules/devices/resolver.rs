//! The subject of a device token and the resolvers that route `subject_type == "device"` to the
//! device store, so a host resolver can never mint or resolve a device subject.

use std::sync::Arc;

use super::{DeviceRecord, DeviceStore};
use crate::contracts::{JwtSubject, SubjectResolver};
use crate::error::{BoxFuture, SpJwtResult};

/// The subject type of every device token.
pub const DEVICE_SUBJECT_TYPE: &str = "device";

/// A device as a token subject: id = the device row id, type `"device"`, scopes =
/// `devices.default_scopes`, no custom claims.
#[derive(Debug, Clone)]
pub struct DeviceSubject {
    record: DeviceRecord,
    scopes: Vec<String>,
}

impl DeviceSubject {
    pub fn new(record: DeviceRecord, scopes: Vec<String>) -> Self {
        Self { record, scopes }
    }

    pub fn record(&self) -> &DeviceRecord {
        &self.record
    }
}

impl JwtSubject for DeviceSubject {
    fn jwt_subject_id(&self) -> String {
        self.record.id.clone()
    }
    fn jwt_subject_type(&self) -> &str {
        DEVICE_SUBJECT_TYPE
    }
    fn jwt_scopes(&self) -> Vec<String> {
        self.scopes.clone()
    }
}

/// Resolves `("device", id)`; `None` for a missing or revoked device, so a revoked device's
/// refresh token is refused.
pub struct DeviceSubjectResolver {
    store: Arc<dyn DeviceStore>,
    scopes: Vec<String>,
}

impl DeviceSubjectResolver {
    pub fn new(store: Arc<dyn DeviceStore>, default_scopes: Vec<String>) -> Self {
        Self {
            store,
            scopes: default_scopes,
        }
    }
}

impl SubjectResolver for DeviceSubjectResolver {
    fn find<'a>(
        &'a self,
        subject_type: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            if subject_type != DEVICE_SUBJECT_TYPE {
                return Ok(None);
            }
            Ok(self
                .store
                .find(id)
                .await?
                .filter(|d| !d.is_revoked())
                .map(|d| {
                    Arc::new(DeviceSubject::new(d, self.scopes.clone())) as Arc<dyn JwtSubject>
                }))
        })
    }
}

/// Routes `"device"` to the device resolver and everything else to the host's. The host's
/// resolver is never asked for `"device"`, and a subject of type `"device"` it returns for
/// another type is refused.
pub struct ChainedSubjectResolver {
    device: Option<Arc<dyn SubjectResolver>>,
    host: Option<Arc<dyn SubjectResolver>>,
}

impl ChainedSubjectResolver {
    pub fn new(
        device: Option<Arc<dyn SubjectResolver>>,
        host: Option<Arc<dyn SubjectResolver>>,
    ) -> Self {
        Self { device, host }
    }
}

impl SubjectResolver for ChainedSubjectResolver {
    fn find<'a>(
        &'a self,
        subject_type: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            if subject_type == DEVICE_SUBJECT_TYPE {
                let Some(device) = &self.device else {
                    return Ok(None);
                };
                return Ok(device
                    .find(subject_type, id)
                    .await?
                    .filter(|s| s.jwt_subject_type() == DEVICE_SUBJECT_TYPE));
            }
            let Some(host) = &self.host else {
                return Ok(None);
            };
            Ok(host
                .find(subject_type, id)
                .await?
                .filter(|s| s.jwt_subject_type() != DEVICE_SUBJECT_TYPE))
        })
    }
}
