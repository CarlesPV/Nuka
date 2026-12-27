//! Parser and invariant validator for `config/llama_presets*.ini`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::AiAdapterError;

/// Parsed section from a `llama-server` Router Mode preset INI file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlamaPreset {
    pub section: String,
    pub model: String,
    pub mmproj: Option<String>,
    pub image_max_tokens: Option<u32>,
    pub n_gpu_layers: Option<i32>,
    pub ctx_size: u32,
    pub parallel: u32,
    pub cache_ram: u64,
    pub slots: bool,
    pub jinja: bool,
    pub chat_template_file: String,
    pub reasoning_format: String,
    pub reasoning_budget: u32,
    pub flash_attn: Option<String>,
    pub cache_type_k: Option<String>,
    pub cache_type_v: Option<String>,
    pub override_tensor: Option<String>,
    has_embedded_api_key: bool,
}

/// Collection of `llama-server` presets parsed from an INI file.
#[derive(Debug, Clone)]
pub struct LlamaPresetFile {
    path: PathBuf,
    sections: BTreeMap<String, LlamaPreset>,
}

impl LlamaPresetFile {
    /// Parses a preset INI file from disk.
    pub fn from_file(path: &Path) -> Result<Self, AiAdapterError> {
        let content = fs::read_to_string(path).map_err(|err| AiAdapterError::Io {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?;
        Self::parse(path, &content)
    }

    fn parse(path: &Path, content: &str) -> Result<Self, AiAdapterError> {
        let mut raw_sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut current: Option<String> = None;

        for (idx, raw_line) in content.lines().enumerate() {
            let lineno = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line[1..line.len() - 1].trim();
                if sec.is_empty() {
                    return Err(AiAdapterError::PresetConfig {
                        path: path.to_path_buf(),
                        reason: format!("empty section header at line {lineno}"),
                    });
                }
                if raw_sections.contains_key(sec) {
                    return Err(AiAdapterError::PresetConfig {
                        path: path.to_path_buf(),
                        reason: format!("duplicate section `[{sec}]` at line {lineno}"),
                    });
                }
                raw_sections.insert(sec.to_owned(), BTreeMap::new());
                current = Some(sec.to_owned());
                continue;
            }

            let Some(ref sec_name) = current else {
                return Err(AiAdapterError::PresetConfig {
                    path: path.to_path_buf(),
                    reason: format!("key-value pair outside section at line {lineno}"),
                });
            };
            let Some((key, val)) = line.split_once('=') else {
                return Err(AiAdapterError::PresetConfig {
                    path: path.to_path_buf(),
                    reason: format!("malformed line {lineno} in `[{sec_name}]`"),
                });
            };
            let norm_key = key.trim().to_ascii_lowercase();
            let norm_val = val.trim().to_owned();
            if let Some(map) = raw_sections.get_mut(sec_name) {
                map.insert(norm_key, norm_val);
            }
        }

        let mut sections = BTreeMap::new();
        for (sec, kv) in raw_sections {
            let has_embedded_api_key = kv.contains_key("api-key") || kv.contains_key("api_key");
            if has_embedded_api_key {
                return Err(AiAdapterError::PresetConfig {
                    path: path.to_path_buf(),
                    reason: format!(
                        "section `[{sec}]` must not embed `api-key`; use `--api-key-file`"
                    ),
                });
            }

            let preset = LlamaPreset {
                section: sec.clone(),
                model: kv.get("model").cloned().unwrap_or_default(),
                mmproj: kv.get("mmproj").cloned(),
                image_max_tokens: parse_opt_u32(path, &sec, "image-max-tokens", &kv)?,
                n_gpu_layers: parse_opt_i32(path, &sec, "n-gpu-layers", &kv)?,
                ctx_size: parse_opt_u32(path, &sec, "ctx-size", &kv)?.unwrap_or(0),
                parallel: parse_opt_u32(path, &sec, "parallel", &kv)?.unwrap_or(0),
                cache_ram: parse_opt_u64(path, &sec, "cache-ram", &kv)?.unwrap_or(u64::MAX),
                slots: parse_bool(path, &sec, "slots", &kv)?,
                jinja: parse_bool(path, &sec, "jinja", &kv)?,
                chat_template_file: kv.get("chat-template-file").cloned().unwrap_or_default(),
                reasoning_format: kv.get("reasoning-format").cloned().unwrap_or_default(),
                reasoning_budget: parse_opt_u32(path, &sec, "reasoning-budget", &kv)?
                    .unwrap_or(u32::MAX),
                flash_attn: kv.get("flash-attn").cloned(),
                cache_type_k: kv.get("cache-type-k").cloned(),
                cache_type_v: kv.get("cache-type-v").cloned(),
                override_tensor: kv.get("override-tensor").cloned(),
                has_embedded_api_key,
            };
            sections.insert(sec, preset);
        }

        Ok(Self {
            path: path.to_path_buf(),
            sections,
        })
    }

    /// Returns a preset section by name.
    pub fn get(&self, section: &str) -> Option<&LlamaPreset> {
        self.sections.get(section)
    }

    /// Returns all section names defined in this preset file.
    pub fn section_names(&self) -> Vec<&str> {
        self.sections.keys().map(String::as_str).collect()
    }

    /// Validates Nuka v5.4.0 dev/service security invariants:
    /// - `[qwen3.5-4b]` single resident preset exists
    /// - zero embedded `api-key`
    /// - `cache_ram == 0`
    /// - `slots == true`
    /// - `jinja == true`
    /// - non-empty `chat_template_file`
    /// - `reasoning_format == "deepseek"`
    /// - `reasoning_budget <= 1024`
    /// - `parallel == 1`
    /// - `ctx_size` in `{4096, 8192}`
    pub fn validate_dev_service_invariants(&self) -> Result<(), AiAdapterError> {
        if !self.sections.contains_key("qwen3.5-4b") {
            return Err(AiAdapterError::PresetConfig {
                path: self.path.clone(),
                reason: "missing required single resident section `[qwen3.5-4b]`".to_owned(),
            });
        }

        for preset in self.sections.values() {
            if preset.has_embedded_api_key {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!("section `[{}]` contains embedded api-key", preset.section),
                });
            }
            if preset.model.trim().is_empty() {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!("section `[{}]` has empty model", preset.section),
                });
            }
            if preset.cache_ram != 0 {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!(
                        "section `[{}]` must set cache-ram = 0 (found {})",
                        preset.section, preset.cache_ram
                    ),
                });
            }
            if !preset.slots {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!("section `[{}]` must set slots = true", preset.section),
                });
            }
            if !preset.jinja {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!("section `[{}]` must set jinja = true", preset.section),
                });
            }
            if preset.chat_template_file.trim().is_empty() {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!(
                        "section `[{}]` must define a non-empty chat-template-file",
                        preset.section
                    ),
                });
            }
            if preset.reasoning_format != "deepseek" {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!(
                        "section `[{}]` must set reasoning-format = deepseek (found `{}`)",
                        preset.section, preset.reasoning_format
                    ),
                });
            }
            if preset.reasoning_budget > 1024 {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!(
                        "section `[{}]` reasoning-budget must be <= 1024 (found {})",
                        preset.section, preset.reasoning_budget
                    ),
                });
            }
            if preset.parallel != 1 {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!(
                        "section `[{}]` must set parallel = 1 (found {})",
                        preset.section, preset.parallel
                    ),
                });
            }
            if !matches!(preset.ctx_size, 4096 | 8192) {
                return Err(AiAdapterError::PresetConfig {
                    path: self.path.clone(),
                    reason: format!(
                        "section `[{}]` ctx-size must be 4096 or 8192 (found {})",
                        preset.section, preset.ctx_size
                    ),
                });
            }
        }

        Ok(())
    }
}

fn parse_opt_u32(
    path: &Path,
    sec: &str,
    key: &str,
    kv: &BTreeMap<String, String>,
) -> Result<Option<u32>, AiAdapterError> {
    let Some(val) = kv.get(key) else {
        return Ok(None);
    };
    val.parse::<u32>()
        .map(Some)
        .map_err(|_| AiAdapterError::PresetConfig {
            path: path.to_path_buf(),
            reason: format!("invalid u32 for `{key}` in `[{sec}]`: `{val}`"),
        })
}

fn parse_opt_u64(
    path: &Path,
    sec: &str,
    key: &str,
    kv: &BTreeMap<String, String>,
) -> Result<Option<u64>, AiAdapterError> {
    let Some(val) = kv.get(key) else {
        return Ok(None);
    };
    val.parse::<u64>()
        .map(Some)
        .map_err(|_| AiAdapterError::PresetConfig {
            path: path.to_path_buf(),
            reason: format!("invalid u64 for `{key}` in `[{sec}]`: `{val}`"),
        })
}

fn parse_opt_i32(
    path: &Path,
    sec: &str,
    key: &str,
    kv: &BTreeMap<String, String>,
) -> Result<Option<i32>, AiAdapterError> {
    let Some(val) = kv.get(key) else {
        return Ok(None);
    };
    val.parse::<i32>()
        .map(Some)
        .map_err(|_| AiAdapterError::PresetConfig {
            path: path.to_path_buf(),
            reason: format!("invalid i32 for `{key}` in `[{sec}]`: `{val}`"),
        })
}

fn parse_bool(
    path: &Path,
    sec: &str,
    key: &str,
    kv: &BTreeMap<String, String>,
) -> Result<bool, AiAdapterError> {
    let Some(val) = kv.get(key) else {
        return Ok(false);
    };
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(AiAdapterError::PresetConfig {
            path: path.to_path_buf(),
            reason: format!("invalid boolean for `{key}` in `[{sec}]`: `{val}`"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_primary_and_bad_syntax() {
        let p = Path::new("mem.ini");
        let missing_primary = "[other]\nmodel = m.gguf\nctx-size = 4096\nparallel = 1\ncache-ram = 0\nslots = true\njinja = true\nchat-template-file = t.jinja\nreasoning-format = deepseek\nreasoning-budget = 512\n";
        let parsed = LlamaPresetFile::parse(p, missing_primary).unwrap();
        assert!(parsed.validate_dev_service_invariants().is_err());

        assert!(LlamaPresetFile::parse(p, "[]\n").is_err());
        assert!(LlamaPresetFile::parse(p, "orphan = 1\n").is_err());
        assert!(LlamaPresetFile::parse(p, "[a]\nmalformed\n").is_err());
    }

    #[test]
    fn accepts_4096_fallback_and_rejects_bad_parallel_or_format() {
        let p = Path::new("mem.ini");
        let ok = "[qwen3.5-4b]\nmodel = m.gguf\nctx-size = 4096\nparallel = 1\ncache-ram = 0\nslots = true\njinja = true\nchat-template-file = t.jinja\nreasoning-format = deepseek\nreasoning-budget = 1024\n";
        let parsed = LlamaPresetFile::parse(p, ok).unwrap();
        assert!(parsed.validate_dev_service_invariants().is_ok());
        assert_eq!(parsed.section_names(), vec!["qwen3.5-4b"]);

        let bad_par = ok.replace("parallel = 1", "parallel = 2");
        assert!(
            LlamaPresetFile::parse(p, &bad_par)
                .unwrap()
                .validate_dev_service_invariants()
                .is_err()
        );
        let bad_fmt = ok.replace("reasoning-format = deepseek", "reasoning-format = none");
        assert!(
            LlamaPresetFile::parse(p, &bad_fmt)
                .unwrap()
                .validate_dev_service_invariants()
                .is_err()
        );
    }
}
