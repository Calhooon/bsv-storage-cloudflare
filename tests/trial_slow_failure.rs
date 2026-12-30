//! A trial of the gate: a slow test that fails.

#[test]
fn a_slow_test_that_fails() {
    let start = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert_eq!(start.elapsed().as_secs(), 0);
}
