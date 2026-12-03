use rand::Rng;
use rand::rngs::OsRng;

use crate::secret::Secret;

/// A uniformly random numeric code of exactly `digits` ASCII digits (zero padded), drawn from
/// the operating system's CSPRNG. `Rng::gen_range` samples by rejection, so there is no modulo
/// bias. `digits` is clamped to `1..=18` (validated to `4..=10` by `sp-jwt:validate`).
pub fn generate_code(digits: u8) -> Secret {
    let digits = usize::from(digits.clamp(1, 18));
    let upper = 10u64.pow(u32::try_from(digits).unwrap_or(18));
    let value = OsRng.gen_range(0..upper);
    Secret::new(format!("{value:0digits$}"))
}
