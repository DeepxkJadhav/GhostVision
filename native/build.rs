use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

/// Locate a resource compiler for the active linker toolchain.
///
/// The MSVC toolchain embeds the application manifest directly. The GNU
/// toolchain has no `/MANIFEST:EMBED` equivalent, so the manifest is compiled
/// into a resource object with `windres` and linked into the binaries.
fn find_windres() -> Option<String> {
    if let Ok(explicit) = env::var("WINDERS") {
        if !explicit.trim().is_empty() {
            return Some(explicit);
        }
    }
    for candidate in [
        "x86_64-w64-mingw32-windres",
        "i686-w64-mingw32-windres",
        "windres",
    ] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn embed_manifest_with_windres(manifest: &Path) -> Result<(), String> {
    let windres = find_windres().ok_or_else(|| {
        "no windres executable was found; install the MinGW binutils or set WINDERS".to_owned()
    })?;
    let out_dir = PathBuf::from(
        env::var_os("OUT_DIR")
            .ok_or_else(|| "OUT_DIR is not set for the build script".to_owned())?,
    );
    let manifest_text = manifest.to_string_lossy().replace('\\', "/");
    let resource_script = out_dir.join("win-doctor-helper.rc");
    std::fs::write(&resource_script, format!("1 24 \"{manifest_text}\"\n"))
        .map_err(|error| format!("failed to write '{}': {error}", resource_script.display()))?;

    // GCC automatically links its own `default-manifest.o`. Put the project
    // manifest under the same name in a project-local `-B` prefix so GCC
    // replaces (rather than duplicates) the default manifest resource.
    let prefix = out_dir.join("gnu-manifest-prefix");
    std::fs::create_dir_all(&prefix)
        .map_err(|error| format!("failed to create '{}': {error}", prefix.display()))?;
    let object = prefix.join("default-manifest.o");
    let status = Command::new(&windres)
        .arg("-i")
        .arg(&resource_script)
        .arg("-o")
        .arg(&object)
        .status()
        .map_err(|error| format!("failed to run '{windres}': {error}"))?;
    if !status.success() {
        return Err(format!(
            "'{windres}' failed to compile the application manifest resource"
        ));
    }

    println!("cargo:rustc-link-arg-bins=-B{}", prefix.display());
    Ok(())
}

fn main() {
    println!("cargo:rerun-if-changed=win-doctor-helper.manifest");
    println!("cargo:rerun-if-changed=build.rs");
    println!(
        "cargo:rustc-env=WD_BUILD_VERSION={}",
        env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "unknown".to_owned())
    );

    // Embed the application manifest. This keeps the worker usable without
    // elevation while permitting an elevated launch for explicitly approved
    // repair actions.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default())
            .join("win-doctor-helper.manifest");
        let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
        if target_env == "msvc" {
            println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
            println!(
                "cargo:rustc-link-arg-bins=/MANIFESTINPUT:\"{}\"",
                manifest.display()
            );
        } else if let Err(error) = embed_manifest_with_windres(&manifest) {
            // A missing manifest only changes the requested execution level of
            // the helper; the repair path still requires an explicit elevated
            // launch, so warn instead of failing the whole build.
            println!("cargo:warning=application manifest was not embedded: {error}");
        }
    }
}
