use std::ops::Deref;

use super::DeviceRecord;

/// Proof that the holder owns a device: only [`DeviceService::authenticate`] (the credential's
/// secret was checked) and [`DeviceService::proof_from_principal`] (a live device access token)
/// make one. Upgrading a device to a user needs one, so nobody who merely knows or can read a
/// device row can attach a user to it and end its guest sessions.
///
/// [`DeviceService::authenticate`]: super::DeviceService::authenticate
/// [`DeviceService::proof_from_principal`]: super::DeviceService::proof_from_principal
#[derive(Debug, Clone)]
pub struct DeviceProof {
    record: DeviceRecord,
}

impl DeviceProof {
    pub(super) fn new(record: DeviceRecord) -> Self {
        Self { record }
    }
}

impl Deref for DeviceProof {
    type Target = DeviceRecord;

    fn deref(&self) -> &DeviceRecord {
        &self.record
    }
}
