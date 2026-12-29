//! Audited container image layers: the expected digest of every executable of an overlayfs
//! lower layer, written by `eyelidd manifest image` and checked by the `image_mismatch` rule.
//!
//! One file per layer in the images directory, named by [`layer_file_name`]. It uses the
//! manifest line format (`<blake3-hash>  <path>`) with paths as they appear inside the
//! container, plus `#@ layer <path>`, `#@ image <name>` and `#@ created <RFC3339>` lines.

use std::collections::HashMap;

use eyelid_common::util::hex_encode_32;

use crate::checksum::parse_checksum_line;

const LAYER_PREFIX: &str = "#@ layer ";
const IMAGE_PREFIX: &str = "#@ image ";
const CREATED_PREFIX: &str = "#@ created ";

/// Longest image name `--name` accepts.
pub const MAX_IMAGE_NAME_LEN: usize = 200;

/// File name of the manifest of `layer` (its canonical path): the first 16 hex characters of
/// the BLAKE3 digest of the path, plus `.b3`.
pub fn layer_file_name(layer: &str) -> String {
    let mut hex = hex_encode_32(blake3::hash(layer.as_bytes()).as_bytes());
    hex.truncate(16);
    hex.push_str(".b3");
    hex
}

/// Whether `name` can be recorded as an image name: non-empty, at most
/// [`MAX_IMAGE_NAME_LEN`] bytes, no whitespace or control characters.
pub fn is_image_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_IMAGE_NAME_LEN
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Whether `path` survives a render/parse round trip as an entry: absolute, no control
/// characters, no surrounding whitespace and no `#` after whitespace (an inline comment).
pub fn is_listable_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.chars().any(char::is_control)
        && path.trim() == path
        && !path.contains(" #")
}

/// The audited executables of one layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerManifest {
    /// Canonical path of the layer directory on the host.
    pub layer: String,
    /// Image name given when the layer was audited.
    pub image: Option<String>,
    /// Audit time, `YYYY-MM-DDTHH:MM:SSZ`.
    pub created: Option<String>,
    entries: HashMap<String, [u8; 32]>,
}

impl LayerManifest {
    /// Parses a layer manifest. Fails without exactly one `#@ layer <absolute path>` line;
    /// entries whose path is not absolute are ignored, the last line of a path wins.
    pub fn parse(content: &str) -> Result<Self, String> {
        let (mut layer, mut image, mut created) = (None, None, None);
        let mut entries = HashMap::new();
        for line in content.lines() {
            if let Some(p) = line.strip_prefix(LAYER_PREFIX) {
                if layer.replace(p.to_string()).is_some() {
                    return Err("more than one layer annotation".to_string());
                }
            } else if let Some(n) = line.strip_prefix(IMAGE_PREFIX) {
                image = Some(n.to_string());
            } else if let Some(c) = line.strip_prefix(CREATED_PREFIX) {
                created = Some(c.to_string());
            } else if let Some((hash, path)) = parse_checksum_line(line) {
                if path.starts_with('/') {
                    entries.insert(path.to_string(), hash);
                }
            }
        }
        let layer = layer
            .filter(|l| l.starts_with('/'))
            .ok_or("no '#@ layer <absolute path>' annotation")?;
        Ok(Self {
            layer,
            image,
            created,
            entries,
        })
    }

    /// Parses `content` of the file named `file_name` and requires the layer annotation to be
    /// the path that name is derived from: a file copied or renamed to another layer's name
    /// would otherwise vouch for the wrong layer.
    pub fn parse_named(file_name: &str, content: &str) -> Result<Self, String> {
        let manifest = Self::parse(content)?;
        if layer_file_name(&manifest.layer) != file_name {
            return Err(format!(
                "layer annotation '{}' does not belong to this file name",
                manifest.layer
            ));
        }
        Ok(manifest)
    }

    /// Renders a manifest file: annotations, then entries sorted by path. Inverse of
    /// [`parse`](Self::parse) for listable paths and names.
    pub fn render(
        layer: &str,
        image: Option<&str>,
        created: &str,
        entries: &[(String, [u8; 32])],
    ) -> String {
        let mut out = format!("# eyelid audited image layer; written by eyelidd manifest image\n{LAYER_PREFIX}{layer}\n");
        if let Some(image) = image {
            out.push_str(&format!("{IMAGE_PREFIX}{image}\n"));
        }
        out.push_str(&format!("{CREATED_PREFIX}{created}\n"));
        let mut sorted: Vec<&(String, [u8; 32])> = entries.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        for (path, digest) in sorted {
            out.push_str(&format!("{}  {path}\n", hex_encode_32(digest)));
        }
        out
    }

    /// Expected digest of `path` (as it appears inside the container).
    pub fn get(&self, path: &str) -> Option<&[u8; 32]> {
        self.entries.get(path)
    }

    /// Number of listed executables.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no executable is listed.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<(String, [u8; 32])> {
        vec![
            ("/usr/bin/true".to_string(), [2; 32]),
            ("/bin/with space".to_string(), [1; 32]),
        ]
    }

    #[test]
    fn render_parse_round_trip_keeps_paths_with_spaces() {
        let text = LayerManifest::render(
            "/srv/l/a",
            Some("example.com/app:1"),
            "2026-01-02T03:04:05Z",
            &entries(),
        );
        let m = LayerManifest::parse_named(&layer_file_name("/srv/l/a"), &text).unwrap();
        assert_eq!(m.layer, "/srv/l/a");
        assert_eq!(m.image.as_deref(), Some("example.com/app:1"));
        assert_eq!(m.created.as_deref(), Some("2026-01-02T03:04:05Z"));
        assert_eq!(m.len(), 2);
        assert_eq!(m.get("/usr/bin/true"), Some(&[2; 32]));
        assert_eq!(m.get("/bin/with space"), Some(&[1; 32]));
        assert_eq!(m.get("/usr/bin/false"), None);
        assert!(text.find("/bin/with space").unwrap() < text.find("/usr/bin/true").unwrap());
    }

    #[test]
    fn file_name_is_sixteen_hex_of_the_layer_path_hash() {
        let name = layer_file_name("/srv/l/a");
        assert_eq!(name.len(), 16 + 3);
        assert!(name.ends_with(".b3"));
        assert!(name[..16].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(name, layer_file_name("/srv/l/b"));
        assert_eq!(name, layer_file_name("/srv/l/a"));
    }

    #[test]
    fn a_manifest_vouches_only_for_the_layer_its_file_name_hashes() {
        let text = LayerManifest::render("/srv/l/a", None, "2026-01-02T03:04:05Z", &entries());
        assert!(LayerManifest::parse_named(&layer_file_name("/srv/l/b"), &text).is_err());
        assert!(LayerManifest::parse_named("copied.b3", &text).is_err());
    }

    #[test]
    fn parse_needs_exactly_one_absolute_layer_annotation() {
        let line = format!("{}  /usr/bin/true\n", hex_encode_32(&[3; 32]));
        assert!(LayerManifest::parse(&line).is_err());
        assert!(LayerManifest::parse(&format!("#@ layer rel/a\n{line}")).is_err());
        assert!(LayerManifest::parse(&format!("#@ layer /a\n#@ layer /b\n{line}")).is_err());
        let m =
            LayerManifest::parse(&format!("#@ layer /a\n{line}relative  not-a-hash\n")).unwrap();
        assert_eq!(m.len(), 1);
        let empty = LayerManifest::parse("#@ layer /a\n").unwrap();
        assert!(empty.is_empty() && empty.image.is_none());
    }

    #[test]
    fn entry_paths_and_names_that_would_not_round_trip_are_refused() {
        assert!(is_listable_path("/usr/bin/true"));
        assert!(is_listable_path("/a b/c"));
        for bad in ["rel", "/a\nb", "/a ", "/a #b", "/a\tb\u{7f}"] {
            assert!(!is_listable_path(bad), "{bad:?}");
        }
        assert!(is_image_name("example.com/app:1"));
        assert!(!is_image_name(""));
        assert!(!is_image_name("a b"));
        assert!(!is_image_name(&"a".repeat(MAX_IMAGE_NAME_LEN + 1)));
    }
}
