//! Repo-config check: `release.yml` must install the cargo-dist version that
//! `dist-workspace.toml` pins. `allow-dirty = ["ci"]` stops dist from
//! regenerating the workflow, and `just dist-check` runs the locally installed
//! tool, so a stale installer URL passes locally and fails `dist plan` in CI.

#[test]
fn release_workflow_installs_pinned_cargo_dist() {
    let root = env!("CARGO_MANIFEST_DIR");
    let config = std::fs::read_to_string(format!("{root}/dist-workspace.toml"))
        .expect("read dist-workspace.toml");
    let version = config
        .lines()
        .find_map(|line| line.strip_prefix("cargo-dist-version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("dist-workspace.toml has a cargo-dist-version line");
    let workflow = std::fs::read_to_string(format!("{root}/.github/workflows/release.yml"))
        .expect("read release.yml");
    assert!(
        workflow.contains(&format!("cargo-dist/releases/download/v{version}/")),
        "release.yml does not install cargo-dist v{version}: update its installer URL"
    );
}
