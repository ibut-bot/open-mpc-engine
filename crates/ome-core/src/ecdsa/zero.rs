//! Zero shares (paper Functionality 3.4, `F_Zero`; spec `02`, "Key shares").
//!
//! Every pair of parties shares a 32-byte seed from keygen. For a signing
//! session with id `sid`, party `i` computes
//! `ζ_i = Σ_{j∈S, j≠i} sgn(i,j) · H2S("sg/zero", seed_ij, sid)` with `sgn = −1` if
//! `i < j` and `+1` otherwise, so the shares of the signing set sum to zero.

use crate::group::Scalar;
use crate::hash::h2s;

/// `my_index` and `signers` are keygen wire indices; `seeds[j]` is the seed
/// shared with party `j`. Returns `None` if a signer index is out of range.
pub fn zero_share(my_index: u8, signers: &[u8], seeds: &[[u8; 32]], sid: &[u8; 32]) -> Option<Scalar> {
    let mut acc = Scalar::ZERO;
    for &j in signers {
        if j == my_index {
            continue;
        }
        if (j as usize) >= seeds.len() {
            return None;
        }
        let term = h2s("sg/zero", &[&seeds[j as usize], sid]);
        if my_index < j {
            acc -= term;
        } else {
            acc += term;
        }
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::scalar_is_zero;
    use crate::keyshare::testutil::dealer_shares;

    #[test]
    fn shares_sum_to_zero_for_every_signing_set() {
        let shares = dealer_shares(4, 3, &["a", "b", "c", "d", "e"]);
        let sid = [7u8; 32];
        for mask in 0u32..32 {
            let mut set = Vec::new();
            for i in 0..5u8 {
                if mask & (1 << i) != 0 {
                    set.push(i);
                }
            }
            if set.len() < 2 {
                continue;
            }
            let mut sum = Scalar::ZERO;
            let mut any_nonzero = false;
            for &i in &set {
                let z = zero_share(i, &set, &shares[i as usize].zero_seeds, &sid).unwrap();
                any_nonzero |= !scalar_is_zero(&z);
                sum += z;
            }
            assert!(scalar_is_zero(&sum), "set {:?}", set);
            assert!(any_nonzero);
        }
    }

    #[test]
    fn fresh_per_session() {
        let shares = dealer_shares(5, 2, &["a", "b", "c"]);
        let set = [0u8, 2u8];
        let z1 = zero_share(0, &set, &shares[0].zero_seeds, &[1u8; 32]).unwrap();
        let z2 = zero_share(0, &set, &shares[0].zero_seeds, &[2u8; 32]).unwrap();
        assert_ne!(z1, z2);
        assert!(zero_share(0, &[0, 9], &shares[0].zero_seeds, &[1u8; 32]).is_none());
    }
}
