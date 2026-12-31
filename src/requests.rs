//! Public request metadata from specs 020 and 043. This module has no byte
//! input or output, entropy source, cryptographic operation or secret state.

pub(crate) mod readiness;

use crate::poly::{MlDsa, ntt::matrix::MlKem};
use crate::slh::SlhDsa;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Field {
    KemD,
    KemZ,
    KemM,
    DsaXi,
    DsaRnd,
    SlhSkSeed,
    SlhSkPrf,
    SlhPkSeed,
    SlhAddrnd,
}

#[derive(Clone, Copy)]
pub(crate) enum KemOperation {
    Generate,
    Encapsulate,
    Decapsulate,
}

#[derive(Clone, Copy)]
pub(crate) enum SignatureOperation {
    Generate,
    RandomizedSign,
    DeterministicSign,
    Verify,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Strength,
    Source,
    Count,
}

// Each operation in T02 uses a single width for all of its fields.
pub(crate) struct Plan {
    fields: &'static [Field],
    width: usize,
    minimum_bits: usize,
}

impl Plan {
    const EMPTY: Self = Self {
        fields: &[],
        width: 0,
        minimum_bits: 0,
    };

    pub(crate) fn kem(set: MlKem, op: KemOperation) -> Self {
        let minimum_bits = match set {
            MlKem::Kem512 => 128,
            MlKem::Kem768 => 192,
            MlKem::Kem1024 => 256,
        };
        let fields: &'static [Field] = match op {
            KemOperation::Generate => &[Field::KemD, Field::KemZ],
            KemOperation::Encapsulate => &[Field::KemM],
            KemOperation::Decapsulate => return Self::EMPTY,
        };
        Self {
            fields,
            width: 32,
            minimum_bits,
        }
    }

    pub(crate) fn ml_dsa(set: MlDsa, op: SignatureOperation) -> Self {
        let minimum_bits = match set {
            // FIPS 204 §3.6.1 recommends >=192 for ML-DSA-44. The lower
            // permitted minimum alone supports only a category 1 claim.
            MlDsa::Dsa44 => 128,
            MlDsa::Dsa65 => 192,
            MlDsa::Dsa87 => 256,
        };
        let fields: &'static [Field] = match op {
            SignatureOperation::Generate => &[Field::DsaXi],
            SignatureOperation::RandomizedSign => &[Field::DsaRnd],
            SignatureOperation::DeterministicSign | SignatureOperation::Verify => {
                return Self::EMPTY;
            }
        };
        Self {
            fields,
            width: 32,
            minimum_bits,
        }
    }

    pub(crate) fn slh_dsa(set: SlhDsa, op: SignatureOperation) -> Self {
        let fields: &'static [Field] = match op {
            SignatureOperation::Generate => &[Field::SlhSkSeed, Field::SlhSkPrf, Field::SlhPkSeed],
            SignatureOperation::RandomizedSign => &[Field::SlhAddrnd],
            SignatureOperation::DeterministicSign | SignatureOperation::Verify => {
                return Self::EMPTY;
            }
        };
        let width = set.node_bytes();
        Self {
            fields,
            width,
            minimum_bits: 8 * width,
        } // n <= 32
    }

    // None records failure even if all positions were marked. A matching
    // count says nothing about the quality or actual contents of any bytes.
    pub(crate) fn check(
        &self,
        declared_bits: usize,
        mut report: impl FnMut(Field, usize) -> Option<usize>,
    ) -> Result<(), Error> {
        if declared_bits < self.minimum_bits {
            return Err(Error::Strength);
        }
        for &field in self.fields {
            let count = report(field, self.width).ok_or(Error::Source)?;
            if count != self.width {
                return Err(Error::Count);
            }
        }
        Ok(())
    }
}

// Pin private contracts in the non-test build while consumers are test-only.
const _: [KemOperation; 3] = [
    KemOperation::Generate,
    KemOperation::Encapsulate,
    KemOperation::Decapsulate,
];
const _: [SignatureOperation; 4] = [
    SignatureOperation::Generate,
    SignatureOperation::RandomizedSign,
    SignatureOperation::DeterministicSign,
    SignatureOperation::Verify,
];
const _: fn(MlKem, KemOperation) -> Plan = Plan::kem;
const _: fn(MlDsa, SignatureOperation) -> Plan = Plan::ml_dsa;
const _: fn(SlhDsa, SignatureOperation) -> Plan = Plan::slh_dsa;
type Reporter = fn(Field, usize) -> Option<usize>;
const _: fn(&Plan, usize, Reporter) -> Result<(), Error> = Plan::check;
