//! `agentbox doctor` reports the host capabilities a run depends on.

mod common;

use common::{stderr, stdout, Fixture};

#[test]
fn doctor_reports_kernel_and_bubblewrap() {
    let fixture = Fixture::new();

    let output = fixture
        .agentbox()
        .arg("doctor")
        .output()
        .expect("run agentbox doctor");

    assert_eq!(
        output.status.code(),
        Some(0),
        "doctor must succeed on a host with bubblewrap; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );

    let report = stdout(&output);
    assert!(
        report.contains("bubblewrap"),
        "doctor must report bubblewrap availability: {report}"
    );
    assert!(
        report.contains("kernel"),
        "doctor must report the kernel: {report}"
    );
    assert!(
        report.contains("landlock:") && report.contains("ABI"),
        "doctor must report the Landlock ABI: {report}"
    );
}
