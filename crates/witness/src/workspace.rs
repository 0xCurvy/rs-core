//! Bounded evaluation buffers, exclusively borrowed during one calculation.
#[cfg(feature = "bn254")]
use ark_bn254::Fr;
use zeroize::Zeroize;

use crate::GraphField;

/// Optional retained witness buffers over the field `F`. The limit bounds idle
/// capacity, not peak calculation memory. Retained storage is zeroized even if
/// evaluation or the consumer fails or panics. Caller-owned inputs and copies
/// are not cleared.
pub struct FieldWorkspace<F: GraphField> {
    pub(crate) values: Vec<F>,
    pub(crate) assignment: Vec<F>,
    limit: usize,
}

/// Retained buffers for BN254 witness graphs.
#[cfg(feature = "bn254")]
#[deprecated(
    note = "BN254 is removed in a future release; use `curvy_witness::bls12_381::WitnessWorkspace`"
)]
pub type WitnessWorkspace = FieldWorkspace<Fr>;

impl<F: GraphField> FieldWorkspace<F> {
    pub fn new(max_retained_bytes: usize) -> Self {
        Self {
            values: Vec::new(),
            assignment: Vec::new(),
            limit: max_retained_bytes,
        }
    }
    pub fn retained_bytes(&self) -> usize {
        (self.values.capacity() + self.assignment.capacity()) * size_of::<F>()
    }
    pub fn clear(&mut self) {
        self.values.zeroize();
        self.assignment.zeroize();
        if self.retained_bytes() > self.limit {
            self.values = Vec::new();
            self.assignment = Vec::new();
        }
    }
}
impl<F: GraphField> Drop for FieldWorkspace<F> {
    fn drop(&mut self) {
        self.clear();
    }
}
pub(crate) struct Lease<'a, F: GraphField>(pub(crate) &'a mut FieldWorkspace<F>);
impl<F: GraphField> Drop for Lease<'_, F> {
    fn drop(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    // This only shows the lease empties the buffers, which `Vec::clear` would
    // satisfy too. That the retained bytes are zeroed is checked by
    // `tests/workspace_zeroize.rs`, which can read spare capacity.
    fn lease_clears_on_unwind_and_enforces_retention_limit<F: GraphField>() {
        let mut workspace = FieldWorkspace::<F>::new(1024);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let lease = Lease(&mut workspace);
            lease.0.values.push(F::from(99_u64));
            panic!("consumer failed");
        }));
        assert!(workspace.values.is_empty());
        assert!(workspace.retained_bytes() > 0);
        workspace.limit = 0;
        workspace.clear();
        assert_eq!(workspace.retained_bytes(), 0);
    }

    for_each_field!(lease_clears_on_unwind_and_enforces_retention_limit,);
}
