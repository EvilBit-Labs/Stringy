//! Repo-config check: `release.yml` must install the cargo-dist version that
//! `dist-workspace.toml` pins. `allow-dirty = ["ci"]` means dist neither
//! regenerates nor checks the workflow, and `just dist-check` runs the dist
//! pinned in `mise.toml`, so only the release workflow's `plan` job, which
//! rejects a dist that differs from the pinned version, sees a stale URL.

#[test]
fn test_release_workflow_installs_pinned_cargo_dist() {
    let root = env!("CARGO_MANIFEST_DIR");
    let config = std::fs::read_to_string(format!("{root}/dist-workspace.toml"))
        .expect("read dist-workspace.toml");
    let version = config
        .lines()
        .find_map(|line| line.strip_prefix("cargo-dist-version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("dist-workspace.toml has a line of the form cargo-dist-version = \"X.Y.Z\"");
    let workflow = std::fs::read_to_string(format!("{root}/.github/workflows/release.yml"))
        .expect("read release.yml");
    assert!(
        workflow.contains(&format!("cargo-dist/releases/download/v{version}/")),
        ".github/workflows/release.yml does not install cargo-dist v{version} \
         (pinned in dist-workspace.toml): update its installer URL"
    );
}
