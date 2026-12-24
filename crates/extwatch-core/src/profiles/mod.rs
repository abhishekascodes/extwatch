use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct DiscoveredExtension {
    pub browser: String,
    pub profile: String,
    pub id: String,
    pub path: PathBuf,
}

fn chromium_user_data_dirs() -> Vec<(&'static str, PathBuf)> {
    let mut dirs = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let base = PathBuf::from(local);
            dirs.push(("chrome", base.join(r"Google\Chrome\User Data")));
            dirs.push(("edge", base.join(r"Microsoft\Edge\User Data")));
            dirs.push(("brave", base.join(r"BraveSoftware\Brave-Browser\User Data")));
            dirs.push(("chromium", base.join(r"Chromium\User Data")));
            dirs.push(("vivaldi", base.join(r"Vivaldi\User Data")));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let base = PathBuf::from(home).join("Library/Application Support");
            dirs.push(("chrome", base.join("Google/Chrome")));
            dirs.push(("edge", base.join("Microsoft Edge")));
            dirs.push(("brave", base.join("BraveSoftware/Brave-Browser")));
            dirs.push(("chromium", base.join("Chromium")));
            dirs.push(("vivaldi", base.join("Vivaldi")));
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let base = PathBuf::from(home).join(".config");
            dirs.push(("chrome", base.join("google-chrome")));
            dirs.push(("edge", base.join("microsoft-edge")));
            dirs.push(("brave", base.join("BraveSoftware/Brave-Browser")));
            dirs.push(("chromium", base.join("chromium")));
            dirs.push(("vivaldi", base.join("vivaldi")));
        }
    }

    dirs
}

fn firefox_profiles_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(roaming) = std::env::var("APPDATA") {
            dirs.push(PathBuf::from(roaming).join(r"Mozilla\Firefox\Profiles"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join("Library/Application Support/Firefox/Profiles"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join(".mozilla/firefox"));
        }
    }
    dirs
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
}

/// Discovers installed extensions in read-only mode across supported browsers.
/// Never follows symlinks and never modifies profile directories.
pub fn discover_installed_extensions(browser_filter: Option<&str>) -> Vec<DiscoveredExtension> {
    let mut found = Vec::new();
    let filter_lower = browser_filter.map(|s| s.to_ascii_lowercase());

    for (browser, user_data) in chromium_user_data_dirs() {
        if let Some(ref f) = filter_lower {
            if f != browser && f != "all" {
                continue;
            }
        }
        if !user_data.is_dir() || is_symlink(&user_data) {
            continue;
        }
        let Ok(profiles) = fs::read_dir(&user_data) else {
            continue;
        };
        for entry in profiles.flatten() {
            let profile_path = entry.path();
            if is_symlink(&profile_path) || !profile_path.is_dir() {
                continue;
            }
            let profile_name = entry.file_name().to_string_lossy().to_string();
            let is_profile = profile_name == "Default"
                || profile_name.starts_with("Profile ")
                || profile_name == "Guest Profile";
            if !is_profile {
                continue;
            }
            let ext_dir = profile_path.join("Extensions");
            if !ext_dir.is_dir() || is_symlink(&ext_dir) {
                continue;
            }
            let Ok(ext_ids) = fs::read_dir(&ext_dir) else {
                continue;
            };
            for id_entry in ext_ids.flatten() {
                let id_path = id_entry.path();
                if is_symlink(&id_path) || !id_path.is_dir() {
                    continue;
                }
                let id = id_entry.file_name().to_string_lossy().to_string();
                let Ok(versions) = fs::read_dir(&id_path) else {
                    continue;
                };
                // Pick the latest lexicographic version directory containing manifest.json
                let mut version_dirs: Vec<PathBuf> = versions
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| !is_symlink(p) && p.is_dir() && p.join("manifest.json").is_file())
                    .collect();
                version_dirs.sort();
                if let Some(latest) = version_dirs.pop() {
                    found.push(DiscoveredExtension {
                        browser: browser.to_string(),
                        profile: profile_name.clone(),
                        id,
                        path: latest,
                    });
                }
            }
        }
    }

    // Firefox .xpi extensions
    if filter_lower.as_deref().unwrap_or("all") == "all"
        || filter_lower.as_deref() == Some("firefox")
    {
        for profiles_root in firefox_profiles_dirs() {
            if !profiles_root.is_dir() || is_symlink(&profiles_root) {
                continue;
            }
            let Ok(profiles) = fs::read_dir(&profiles_root) else {
                continue;
            };
            for entry in profiles.flatten() {
                let profile_path = entry.path();
                if is_symlink(&profile_path) || !profile_path.is_dir() {
                    continue;
                }
                let profile_name = entry.file_name().to_string_lossy().to_string();
                let ext_dir = profile_path.join("extensions");
                if !ext_dir.is_dir() || is_symlink(&ext_dir) {
                    continue;
                }
                let Ok(files) = fs::read_dir(&ext_dir) else {
                    continue;
                };
                for xpi in files.flatten() {
                    let p = xpi.path();
                    if is_symlink(&p) || !p.is_file() {
                        continue;
                    }
                    if p.extension().and_then(|e| e.to_str()) == Some("xpi") {
                        let id = p
                            .file_stem()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| "unknown".into());
                        found.push(DiscoveredExtension {
                            browser: "firefox".to_string(),
                            profile: profile_name.clone(),
                            id,
                            path: p,
                        });
                    }
                }
            }
        }
    }

    found.sort_by(|a, b| {
        a.browser
            .cmp(&b.browser)
            .then_with(|| a.profile.cmp(&b.profile))
            .then_with(|| a.id.cmp(&b.id))
    });
    found
}
