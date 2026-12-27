// Small Rust source fixture used by the VibeSecOps scanner examples.
// This file is reviewed as input; it is not part of the VibeSecOps binary.

pub fn lookup_record(record_id: i64) -> Option<i64> {
    (record_id > 0).then_some(record_id)
}
