pub mod audit;
pub mod kem;
pub mod measure;
pub mod sig;

use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;

pub(crate) fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}
