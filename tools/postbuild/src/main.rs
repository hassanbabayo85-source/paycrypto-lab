//! Trunk post_build hook for PayCrypto Lab (ARCHITECTURE.md section 7.3).
//!
//! Release: check the staged site, then write sw.js with the precache list and BUILD_ID.
//! Debug: write an inert sw.js so a dev server never serves stale cached builds.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sha2::{Digest, Sha256};

const SW_NAME: &str = "sw.js";
const TEMPLATE_PATH: &str = "tools/postbuild/sw.template.js";
const HEADERS_PATH: &str = "netlify.toml";
const BUILD_ID_BYTES: usize = 8;
const INERT_SW: &str = "// Development build: this service worker caches nothing.\n";
const REQUIRED: [&str; 8] = [
    "index.html",
    "boot.js",
    "register-sw.js",
    "manifest.json",
    "icons/icon-192.png",
    "icons/icon-512.png",
    "icons/icon-maskable-512.png",
    "icons/apple-touch-icon.png",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    Debug,
    Release,
}

fn parse_profile(text: &str) -> Result<Profile, String> {
    match text {
        "debug" => Ok(Profile::Debug),
        "release" => Ok(Profile::Release),
        other => Err(format!("unknown TRUNK_PROFILE: {other}")),
    }
}

/// One start tag. `body` is filled only for raw-text elements.
struct Tag {
    name: String,
    attrs: Vec<(String, String)>,
    body: String,
}

fn is_space(c: char) -> bool {
    c.is_ascii_whitespace()
}

fn take_until(text: &str, stop: impl FnMut(char) -> bool) -> (&str, &str) {
    let end = text.find(stop).unwrap_or(text.len());
    text.split_at(end)
}

/// Small HTML scanner that tolerates minified output (unquoted, reordered attributes).
/// Anything unterminated is an error, so a check can never be skipped silently.
fn scan_html(html: &str) -> Result<Vec<Tag>, String> {
    let mut tags = Vec::new();
    let mut rest = html;
    while let Some((_, after)) = rest.split_once('<') {
        if after.starts_with("!--") {
            let (_, tail) = after.split_once("-->").ok_or("unterminated HTML comment")?;
            rest = tail;
            continue;
        }
        if after.starts_with(['!', '/', '?']) {
            let (_, tail) = after.split_once('>').ok_or("unterminated markup")?;
            rest = tail;
            continue;
        }
        if !after.starts_with(|c: char| c.is_ascii_alphabetic()) {
            rest = after;
            continue;
        }

        let (name, mut tail) = take_until(after, |c| is_space(c) || c == '/' || c == '>');
        let name = name.to_ascii_lowercase();
        let mut attrs = Vec::new();
        loop {
            tail = tail.trim_start_matches(|c: char| is_space(c) || c == '/');
            if let Some(t) = tail.strip_prefix('>') {
                tail = t;
                break;
            }
            if tail.is_empty() {
                return Err(format!("unterminated <{name}> tag"));
            }
            let end = tail
                .char_indices()
                .skip(1)
                .find(|&(_, c)| is_space(c) || c == '/' || c == '>' || c == '=')
                .map_or(tail.len(), |(i, _)| i);
            let (attr, t) = tail.split_at(end);
            tail = t.trim_start_matches(is_space);
            let mut value = "";
            if let Some(t) = tail.strip_prefix('=') {
                let t = t.trim_start_matches(is_space);
                if let Some(quote) = t.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    let (v, t) = t
                        .split_at(1)
                        .1
                        .split_once(quote)
                        .ok_or_else(|| format!("unterminated value in <{name}>"))?;
                    value = v;
                    tail = t;
                } else {
                    let (v, t) = take_until(t, |c| is_space(c) || c == '>');
                    value = v;
                    tail = t;
                }
            }
            attrs.push((attr.to_ascii_lowercase(), value.to_owned()));
        }

        let mut body = String::new();
        if matches!(name.as_str(), "script" | "style" | "title" | "textarea") {
            let end = tail
                .to_ascii_lowercase()
                .find(&format!("</{name}"))
                .ok_or_else(|| format!("unterminated <{name}> element"))?;
            let (inner, t) = tail.split_at(end);
            body = inner.to_owned();
            tail = t;
        }
        tags.push(Tag { name, attrs, body });
        rest = tail;
    }
    Ok(tags)
}

/// Reject what the CSP would block: inline scripts, styles and event handlers.
fn check_inline(tags: &[Tag]) -> Result<(), String> {
    for tag in tags {
        if tag.name == "style" {
            return Err(String::from("inline <style> element"));
        }
        if let Some((name, _)) = tag.attrs.iter().find(|(k, _)| k.starts_with("on")) {
            return Err(format!("inline event handler {name} on <{}>", tag.name));
        }
        if tag.attrs.iter().any(|(k, _)| k == "style") {
            return Err(format!("style attribute on <{}>", tag.name));
        }
        if tag.name == "script" {
            let has_src = tag.attrs.iter().any(|(k, v)| k == "src" && !v.is_empty());
            if !has_src || !tag.body.trim().is_empty() {
                return Err(String::from("inline <script>"));
            }
        }
    }
    Ok(())
}

/// Every file the page refers to must be in the staged output.
fn check_references(tags: &[Tag], files: &BTreeSet<String>) -> Result<(), String> {
    for (key, value) in tags.iter().flat_map(|t| &t.attrs) {
        if !matches!(key.as_str(), "src" | "href" | "data-js" | "data-wasm") {
            continue;
        }
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        let path = value.split(['?', '#']).next().unwrap_or(value);
        let path = path.strip_prefix('/').unwrap_or(path);
        if !files.contains(path) {
            return Err(format!("index.html refers to a missing file: {value}"));
        }
    }
    Ok(())
}

fn check_required(files: &BTreeSet<String>) -> Result<(), String> {
    if let Some(missing) = REQUIRED.iter().find(|name| !files.contains(**name)) {
        return Err(format!("missing file: {missing}"));
    }
    let app_js = |f: &String| {
        f.ends_with(".js") && !f.contains('/') && f != "boot.js" && f != "register-sw.js"
    };
    if !files.iter().any(app_js) {
        return Err(String::from("missing the application .js file"));
    }
    for suffix in ["_bg.wasm", ".css"] {
        if !files.iter().any(|f| f.ends_with(suffix)) {
            return Err(format!("missing a file ending in {suffix}"));
        }
    }
    Ok(())
}

fn walk(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("cannot list {}: {e}", dir.display());
    for entry in fs::read_dir(dir).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|n| format!("file name is not UTF-8: {}", n.to_string_lossy()))?;
        // Hidden entries such as .trunk-lock are tool files, not part of the site.
        if name.starts_with('.') {
            continue;
        }
        let relative = format!("{prefix}{name}");
        let kind = entry.file_type().map_err(fail)?;
        if kind.is_dir() {
            walk(&entry.path(), &format!("{relative}/"), out)?;
        } else if !kind.is_file() {
            return Err(format!("not a regular file: {relative}"));
        } else if relative != SW_NAME {
            out.insert(relative);
        }
    }
    Ok(())
}

/// Root-relative URL with everything outside the unreserved set percent-encoded.
fn url_for(path: &str) -> String {
    let mut url = String::from("/");
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            url.push(char::from(byte));
        } else {
            url.push_str(&format!("%{byte:02X}"));
        }
    }
    url
}

/// SHA-256 over (label, content hash) pairs, truncated for readability.
fn build_id(entries: &[(String, Vec<u8>)]) -> String {
    let mut hasher = Sha256::new();
    for (label, content) in entries {
        hasher.update(label.as_bytes());
        hasher.update([0u8]);
        hasher.update(Sha256::digest(content));
    }
    hasher
        .finalize()
        .iter()
        .take(BUILD_ID_BYTES)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn render(template: &str, id: &str, urls: &[String]) -> Result<String, String> {
    for placeholder in ["__BUILD_ID__", "__PRECACHE__"] {
        let count = template.matches(placeholder).count();
        if count != 1 {
            return Err(format!("template has {count} of {placeholder}, expected 1"));
        }
    }
    let list = urls
        .iter()
        .map(|u| format!("\"{u}\""))
        .collect::<Vec<_>>()
        .join(",");
    Ok(template
        .replace("__BUILD_ID__", id)
        .replace("__PRECACHE__", &format!("[{list}]")))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn read_text(path: &Path) -> Result<String, String> {
    String::from_utf8(read(path)?).map_err(|_| format!("not UTF-8: {}", path.display()))
}

fn write_sw(staging: &Path, content: &str) -> Result<(), String> {
    fs::write(staging.join(SW_NAME), content).map_err(|e| format!("cannot write sw.js: {e}"))
}

fn run(staging: &Path, source: &Path, profile: Profile) -> Result<String, String> {
    if profile == Profile::Debug {
        write_sw(staging, INERT_SW)?;
        return Ok(String::from("debug build: wrote an inert sw.js"));
    }

    let mut files = BTreeSet::new();
    walk(staging, "", &mut files)?;
    check_required(&files)?;
    let tags = scan_html(&read_text(&staging.join("index.html"))?)?;
    check_inline(&tags)?;
    check_references(&tags, &files)?;

    let template = read_text(&source.join(TEMPLATE_PATH))?;
    let mut entries = Vec::new();
    for file in &files {
        entries.push((file.clone(), read(&staging.join(file))?));
    }
    for extra in [TEMPLATE_PATH, HEADERS_PATH] {
        entries.push((format!("source:{extra}"), read(&source.join(extra))?));
    }
    let id = build_id(&entries);
    let urls: Vec<String> = files.iter().map(|f| url_for(f)).collect();
    write_sw(staging, &render(&template, &id, &urls)?)?;
    Ok(format!(
        "release build: wrote sw.js, BUILD_ID {id}, {} precached files",
        urls.len()
    ))
}

fn env_var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|e| format!("{name}: {e}"))
}

fn run_from_env() -> Result<String, String> {
    let staging = PathBuf::from(env_var("TRUNK_STAGING_DIR")?);
    let source = PathBuf::from(env_var("TRUNK_SOURCE_DIR")?);
    let profile = parse_profile(&env_var("TRUNK_PROFILE")?)?;
    run(&staging, &source, profile)
}

fn main() -> ExitCode {
    match run_from_env() {
        Ok(summary) => {
            println!("postbuild: {summary}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("postbuild: FAILED: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEMPLATE: &str = "const ID = \"__BUILD_ID__\";\nconst PRECACHE = __PRECACHE__;\n";
    const PAGE: &str = "<!doctype html><link href=/main-1.css rel=stylesheet>\
        <script data-js=/app-1.js data-wasm=/app-1_bg.wasm src=/boot.js type=module></script>";

    fn check(html: &str) -> Result<(), String> {
        check_inline(&scan_html(html)?)
    }

    /// A throwaway staging and source tree under the system temp directory.
    fn site(label: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = env::temp_dir().join(format!("postbuild-{label}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let (staging, source) = (root.join("staging"), root.join("source"));
        fs::create_dir_all(staging.join("icons")).unwrap();
        fs::create_dir_all(source.join("tools/postbuild")).unwrap();
        for name in REQUIRED {
            fs::write(staging.join(name), name).unwrap();
        }
        for name in ["app-1.js", "app-1_bg.wasm", "main-1.css", "sw.js"] {
            fs::write(staging.join(name), name).unwrap();
        }
        fs::write(staging.join("index.html"), PAGE).unwrap();
        fs::write(source.join(TEMPLATE_PATH), TEMPLATE).unwrap();
        fs::write(source.join(HEADERS_PATH), "a").unwrap();
        (root, staging, source)
    }

    #[test]
    fn accepts_minified_external_script() {
        assert!(check(PAGE).is_ok());
        assert!(check("<!-- <style> --><p data-x=\"style=1\">a < b</p>").is_ok());
    }

    #[test]
    fn rejects_inline_script_and_style() {
        for html in [
            "<script>go()</script>",
            "<script src=/a.js>go()</script>",
            "<p style=x>",
            "<p class=a STYLE='x'>",
            "<p style = \"x\">",
            "<style>p{}</style>",
            "<body onload=go()>",
            "<img src=/a.png OnError='go()'>",
        ] {
            assert!(check(html).is_err(), "accepted: {html}");
        }
    }

    #[test]
    fn rejects_unterminated_markup() {
        for html in [
            "<p class=a",
            "<p class=\"a>",
            "<!-- x",
            "<script src=/a.js>",
        ] {
            assert!(scan_html(html).is_err(), "accepted: {html}");
        }
    }

    #[test]
    fn encodes_urls() {
        assert_eq!(url_for("icons/a b\".png"), "/icons/a%20b%22.png");
    }

    #[test]
    fn render_needs_each_placeholder_once() {
        assert!(render("__BUILD_ID__", "1", &[]).is_err());
        assert!(render("__BUILD_ID____BUILD_ID____PRECACHE__", "1", &[]).is_err());
    }

    #[test]
    fn release_lists_files_and_tracks_source_changes() {
        let (root, staging, source) = site("release");
        fs::write(staging.join(".trunk-lock"), "").unwrap();
        run(&staging, &source, Profile::Release).unwrap();
        let first = fs::read_to_string(staging.join(SW_NAME)).unwrap();
        assert!(first.contains("\"/index.html\""));
        assert!(first.contains("\"/icons/icon-192.png\""));
        assert!(!first.contains("\"/sw.js\""));
        assert!(!first.contains(".trunk-lock"));

        run(&staging, &source, Profile::Release).unwrap();
        assert_eq!(first, fs::read_to_string(staging.join(SW_NAME)).unwrap());

        fs::write(source.join(HEADERS_PATH), "b").unwrap();
        run(&staging, &source, Profile::Release).unwrap();
        let second = fs::read_to_string(staging.join(SW_NAME)).unwrap();
        assert_ne!(first, second);

        let changed = format!("{TEMPLATE}// changed\n");
        fs::write(source.join(TEMPLATE_PATH), changed).unwrap();
        run(&staging, &source, Profile::Release).unwrap();
        let third = fs::read_to_string(staging.join(SW_NAME)).unwrap();
        assert_ne!(second.lines().next(), third.lines().next());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn release_fails_on_a_missing_file() {
        let (root, staging, source) = site("missing");
        fs::write(staging.join("index.html"), "<link href=/gone.css>").unwrap();
        assert!(run(&staging, &source, Profile::Release).is_err());
        fs::write(staging.join("index.html"), PAGE).unwrap();
        fs::remove_file(staging.join("boot.js")).unwrap();
        assert!(run(&staging, &source, Profile::Release).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn debug_writes_an_inert_worker() {
        let (root, staging, source) = site("debug");
        run(&staging, &source, Profile::Debug).unwrap();
        assert_eq!(fs::read_to_string(staging.join(SW_NAME)).unwrap(), INERT_SW);
        fs::remove_dir_all(root).unwrap();
    }
}
