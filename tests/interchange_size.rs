use std::mem::size_of;

use trussed_core::api::{Reply, Request};

// Used to keep track
#[test]
#[ignore]
fn interchange_size() {
    trussed::pipe::initialize_boxes();
    assert_eq!((size_of::<Reply>(), size_of::<Request>()), (2408, 2416));
}
