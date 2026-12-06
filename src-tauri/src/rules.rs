use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::{ScannerRulesSync, Severity};

const EMBEDDED_SIGNATURES_JSON: &str =
    include_str!("../../data/scanner-signatures.json");
const MAX_RULES_SYNC_BYTES: usize = 2 * 1024 * 1024;
const MAX_SYNC_RULES: usize = 2_000;
const MAX_RULE_PATTERNS: usize = 200;
const MAX_PATTERN_CHARS: usize = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default = "default_target")]
    pub target_type: String,
    #[serde(default)]
    pub target_types: Vec<String>,
    #[serde(default = "default_match_mode")]
    pub match_mode: String,
    #[serde(default)]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_category() -> String {
    "cheat_client".to_string()
}

fn default_target() -> String {
    "file".to_string()
}

fn default_match_mode() -> String {
    "contains".to_string()
}

fn default_true() -> bool {
    true
}

impl ScanRule {
    pub fn applies_to(&self, target: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let target_norm = target.trim().to_ascii_lowercase();
        if self.target_types.is_empty() {
            return self.target_type.trim().eq_ignore_ascii_case(&target_norm);
        }
        self.target_types
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case(&target_norm))
    }
}

#[derive(Debug, Clone)]
pub struct AllowedModMeta {
    pub sha256: String,
    pub name: Option<String>,
    pub mod_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmbeddedSignaturesDoc {
    #[serde(default)]
    version: Value,
    #[serde(default)]
    rules: Vec<ScanRule>,
}

#[derive(Debug, Clone)]
pub struct RuleEngine {
    pub version: String,
    pub rules: Vec<ScanRule>,
    pub allowed_sha256: HashMap<String, AllowedModMeta>,
    pub conditional_mods: HashSet<String>,
    pub live_synced: bool,
}

impl RuleEngine {
    pub fn from_embedded() -> Self {
        let parsed: EmbeddedSignaturesDoc =
            serde_json::from_str(EMBEDDED_SIGNATURES_JSON).unwrap_or(EmbeddedSignaturesDoc {
                version: Value::String("embedded".to_string()),
                rules: Vec::new(),
            });
        let version = match parsed.version {
            Value::String(s) => s,
            other => other.to_string(),
        };
        Self {
            version,
            rules: parsed.rules,
            allowed_sha256: HashMap::new(),
            conditional_mods: HashSet::new(),
            live_synced: false,
        }
    }

    pub async fn load_with_live_sync(
        client: &reqwest::Client,
        api_base_url: &str,
        one_time_token: Option<&str>,
    ) -> Self {
        let mut engine = Self::from_embedded();
        let Ok(base) = crate::trailer::normalize_http_url(api_base_url) else {
            return engine;
        };

        let url = format!("{base}/api/scanner/rules");
        let mut req = client.get(&url).timeout(Duration::from_secs(6));
        if let Some(tok) = one_time_token.filter(|t| !t.trim().is_empty()) {
            req = req.bearer_auth(tok.trim());
        }

        let Ok(mut resp) = req.send().await else {
            return engine;
        };
        if !resp.status().is_success() {
            return engine;
        }
        if let Some(content_len) = resp.content_length() {
            if content_len > MAX_RULES_SYNC_BYTES as u64 {
                return engine;
            }
        }
        let mut bytes = Vec::with_capacity(
            resp.content_length()
                .map(|n| (n as usize).min(MAX_RULES_SYNC_BYTES))
                .unwrap_or(0),
        );
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_RULES_SYNC_BYTES {
                        return engine;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => return engine,
            }
        }
        if bytes.is_empty() || bytes.len() > MAX_RULES_SYNC_BYTES {
            return engine;
        }
        let Ok(sync_doc) = serde_json::from_slice::<ScannerRulesSync>(&bytes) else {
            return engine;
        };

        engine.apply_sync_doc(sync_doc);
        engine
    }

    pub fn apply_sync_doc(&mut self, doc: ScannerRulesSync) {
        if let Value::Array(items) = doc.rules {
            let mut parsed_rules = Vec::with_capacity(items.len().min(MAX_SYNC_RULES));
            for item in items.into_iter().take(MAX_SYNC_RULES) {
                if let Ok(mut rule) = serde_json::from_value::<ScanRule>(item) {
                    rule.id = rule.id.trim().to_string();
                    rule.name = rule.name.trim().to_string();
                    if rule.id.is_empty() || rule.name.is_empty() {
                        continue;
                    }
                    rule.patterns = rule
                        .patterns
                        .into_iter()
                        .filter_map(|pat| {
                            let trimmed = pat.trim();
                            if trimmed.is_empty() || trimmed.chars().count() > MAX_PATTERN_CHARS {
                                None
                            } else {
                                Some(trimmed.to_string())
                            }
                        })
                        .take(MAX_RULE_PATTERNS)
                        .collect();
                    if rule.patterns.is_empty() {
                        continue;
                    }
                    parsed_rules.push(rule);
                }
            }
            if !parsed_rules.is_empty() {
                self.rules = parsed_rules;
            }
        }

        match &doc.version {
            Value::String(s) if !s.trim().is_empty() => self.version = s.clone(),
            Value::Number(n) => self.version = n.to_string(),
            _ => {}
        }

        self.allowed_sha256 = parse_allowed_sha256(&doc.allowed_mod_sha256);
        self.conditional_mods = parse_conditional_mods(&doc.conditional_mods);
        self.live_synced = true;
    }

    pub fn is_allowed_sha256(&self, sha256_hex: &str) -> Option<&AllowedModMeta> {
        let key = sha256_hex.trim().to_ascii_lowercase();
        self.allowed_sha256.get(&key)
    }

    pub fn is_conditional_mod(&self, identifier: &str) -> bool {
        let norm = identifier.trim().to_ascii_lowercase();
        !norm.is_empty() && self.conditional_mods.contains(&norm)
    }

    pub fn matching_rules<'a>(
        &'a self,
        target: &str,
        candidate: &str,
    ) -> Vec<(&'a ScanRule, String)> {
        if candidate.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for rule in &self.rules {
            if let Some(pat) = match_rule_for_target(rule, target, candidate) {
                hits.push((rule, pat));
            }
        }
        hits
    }

    pub fn rules_for_target<'a>(&'a self, target: &str) -> Vec<&'a ScanRule> {
        self.rules
            .iter()
            .filter(|r| r.applies_to(target))
            .collect()
    }
}

fn parse_allowed_sha256(val: &Value) -> HashMap<String, AllowedModMeta> {
    let mut map = HashMap::new();
    match val {
        Value::Array(arr) => {
            for item in arr {
                match item {
                    Value::String(hex) => {
                        let norm = hex.trim().to_ascii_lowercase();
                        if norm.len() == 64 && norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                            map.insert(
                                norm.clone(),
                                AllowedModMeta {
                                    sha256: norm,
                                    name: None,
                                    mod_id: None,
                                },
                            );
                        }
                    }
                    Value::Object(obj) => {
                        let hash_raw = obj
                            .get("sha256")
                            .or_else(|| obj.get("hash"))
                            .and_then(|v| v.as_str());
                        if let Some(hex) = hash_raw {
                            let norm = hex.trim().to_ascii_lowercase();
                            if norm.len() == 64 && norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                                map.insert(
                                    norm.clone(),
                                    AllowedModMeta {
                                        sha256: norm,
                                        name: obj
                                            .get("name")
                                            .and_then(|v| v.as_str())
                                            .map(|s| s.to_string()),
                                        mod_id: obj
                                            .get("modId")
                                            .or_else(|| obj.get("id"))
                                            .and_then(|v| v.as_str())
                                            .map(|s| s.to_string()),
                                    },
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Value::Object(obj) => {
            for (k, v) in obj {
                let norm = k.trim().to_ascii_lowercase();
                if norm.len() == 64 && norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let (name, mod_id) = match v {
                        Value::String(s) => (Some(s.clone()), None),
                        Value::Object(meta) => (
                            meta.get("name")
                                .and_then(|x| x.as_str())
                                .map(|s| s.to_string()),
                            meta.get("modId")
                                .or_else(|| meta.get("id"))
                                .and_then(|x| x.as_str())
                                .map(|s| s.to_string()),
                        ),
                        _ => (None, None),
                    };
                    map.insert(
                        norm.clone(),
                        AllowedModMeta {
                            sha256: norm,
                            name,
                            mod_id,
                        },
                    );
                }
            }
        }
        _ => {}
    }
    map
}

fn parse_conditional_mods(val: &Value) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Value::Array(arr) = val {
        for item in arr {
            match item {
                Value::String(s) => {
                    let norm = s.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        set.insert(norm);
                    }
                }
                Value::Object(obj) => {
                    for key in ["modId", "id", "name", "slug"] {
                        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                            let norm = s.trim().to_ascii_lowercase();
                            if !norm.is_empty() {
                                set.insert(norm);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    set
}

pub fn match_rule_for_target(rule: &ScanRule, target: &str, candidate: &str) -> Option<String> {
    if !rule.applies_to(target) {
        return None;
    }
    match_rule(rule, candidate)
}

pub fn match_rule(rule: &ScanRule, candidate: &str) -> Option<String> {
    if !rule.enabled || candidate.is_empty() {
        return None;
    }
    let cand_lower = candidate.to_lowercase();
    let mode = rule.match_mode.trim().to_ascii_lowercase();

    for pat in &rule.patterns {
        let pat_trimmed = pat.trim();
        if pat_trimmed.is_empty() {
            continue;
        }
        let pat_lower = pat_trimmed.to_lowercase();

        let matched = match mode.as_str() {
            "exact" | "sha256" => cand_lower == pat_lower,
            "prefix" => cand_lower.starts_with(&pat_lower),
            "suffix" => cand_lower.ends_with(&pat_lower),
            "glob" => wildcard_match(&pat_lower, &cand_lower),
            "regex" => bounded_regex_match(pat_trimmed, candidate),
            // "contains" and any unknown mode default safely to substring search
            _ => cand_lower.contains(&pat_lower),
        };

        if matched {
            return Some(pat_trimmed.to_string());
        }
    }

    None
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// Bounded regex matcher (case-insensitive, supports anchors ^/$, groups (...)/(?:...),
// alternation |, classes [...], escapes \d \w \s \b \., and quantifiers ? * +).
#[derive(Debug, Clone)]
enum RegexNode {
    Literal(char),
    AnyChar,
    Digit,
    Word,
    Space,
    WordBoundary,
    CharClass { negated: bool, items: Vec<ClassItem> },
    Seq(Vec<RegexNode>),
    Alt(Vec<RegexNode>),
    Repeat { inner: Box<RegexNode>, min: usize, max: Option<usize> },
}

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit,
    Word,
    Space,
}

impl ClassItem {
    fn matches(&self, ch: char) -> bool {
        match *self {
            Self::Single(c) => ch == c,
            Self::Range(a, b) => ch >= a && ch <= b,
            Self::Digit => ch.is_ascii_digit(),
            Self::Word => ch.is_alphanumeric() || ch == '_',
            Self::Space => ch.is_whitespace(),
        }
    }
}

struct RegexParser<'a> {
    chars: &'a [char],
    pos: usize,
}

impl<'a> RegexParser<'a> {
    fn parse_alt(&mut self) -> RegexNode {
        let mut branches = vec![self.parse_seq()];
        while self.pos < self.chars.len() && self.chars[self.pos] == '|' {
            self.pos += 1;
            branches.push(self.parse_seq());
        }
        if branches.len() == 1 {
            branches.pop().unwrap()
        } else {
            RegexNode::Alt(branches)
        }
    }

    fn parse_seq(&mut self) -> RegexNode {
        let mut items = Vec::new();
        while self.pos < self.chars.len() {
            let ch = self.chars[self.pos];
            if ch == ')' || ch == '|' {
                break;
            }
            let atom = self.parse_atom();
            let node = self.parse_quantifier(atom);
            items.push(node);
        }
        if items.len() == 1 {
            items.pop().unwrap()
        } else {
            RegexNode::Seq(items)
        }
    }

    fn parse_quantifier(&mut self, inner: RegexNode) -> RegexNode {
        if self.pos >= self.chars.len() {
            return inner;
        }
        let q = match self.chars[self.pos] {
            '?' => Some((0, Some(1))),
            '*' => Some((0, None)),
            '+' => Some((1, None)),
            _ => None,
        };
        if let Some((min, max)) = q {
            self.pos += 1;
            if self.pos < self.chars.len() && self.chars[self.pos] == '?' {
                self.pos += 1; // accept lazy modifier '?'
            }
            RegexNode::Repeat {
                inner: Box::new(inner),
                min,
                max,
            }
        } else {
            inner
        }
    }

    fn parse_atom(&mut self) -> RegexNode {
        let ch = self.chars[self.pos];
        self.pos += 1;
        match ch {
            '.' => RegexNode::AnyChar,
            '(' => {
                // Skip non-capturing "(?:" or inline flags "(?i)"
                if self.pos + 1 < self.chars.len() && self.chars[self.pos] == '?' {
                    if self.chars[self.pos + 1] == ':' {
                        self.pos += 2;
                    } else {
                        while self.pos < self.chars.len()
                            && self.chars[self.pos] != ':'
                            && self.chars[self.pos] != ')'
                        {
                            self.pos += 1;
                        }
                        if self.pos < self.chars.len() && self.chars[self.pos] == ':' {
                            self.pos += 1;
                        } else if self.pos < self.chars.len() && self.chars[self.pos] == ')' {
                            self.pos += 1;
                            return RegexNode::Seq(Vec::new());
                        }
                    }
                }
                let node = self.parse_alt();
                if self.pos < self.chars.len() && self.chars[self.pos] == ')' {
                    self.pos += 1;
                }
                node
            }
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape(),
            other => RegexNode::Literal(other),
        }
    }

    fn parse_escape(&mut self) -> RegexNode {
        if self.pos >= self.chars.len() {
            return RegexNode::Literal('\\');
        }
        let ch = self.chars[self.pos];
        self.pos += 1;
        match ch {
            'd' => RegexNode::Digit,
            'w' => RegexNode::Word,
            's' => RegexNode::Space,
            'b' => RegexNode::WordBoundary,
            other => RegexNode::Literal(other),
        }
    }

    fn parse_char_class(&mut self) -> RegexNode {
        let mut negated = false;
        if self.pos < self.chars.len() && self.chars[self.pos] == '^' {
            negated = true;
            self.pos += 1;
        }
        let mut items = Vec::new();
        while self.pos < self.chars.len() && self.chars[self.pos] != ']' {
            let cur = if self.chars[self.pos] == '\\' && self.pos + 1 < self.chars.len() {
                self.pos += 1;
                let esc = self.chars[self.pos];
                self.pos += 1;
                match esc {
                    'd' => {
                        items.push(ClassItem::Digit);
                        continue;
                    }
                    'w' => {
                        items.push(ClassItem::Word);
                        continue;
                    }
                    's' => {
                        items.push(ClassItem::Space);
                        continue;
                    }
                    other => other,
                }
            } else {
                let c = self.chars[self.pos];
                self.pos += 1;
                c
            };

            if self.pos + 1 < self.chars.len()
                && self.chars[self.pos] == '-'
                && self.chars[self.pos + 1] != ']'
            {
                self.pos += 1;
                let end = self.chars[self.pos];
                self.pos += 1;
                items.push(ClassItem::Range(cur.min(end), cur.max(end)));
            } else {
                items.push(ClassItem::Single(cur));
            }
        }
        if self.pos < self.chars.len() && self.chars[self.pos] == ']' {
            self.pos += 1;
        }
        RegexNode::CharClass { negated, items }
    }
}

fn eval_node(
    node: &RegexNode,
    text: &[char],
    pos: usize,
    steps: &mut usize,
) -> Vec<usize> {
    if *steps > 50_000 {
        return Vec::new();
    }
    *steps += 1;

    match node {
        RegexNode::Literal(c) => {
            if pos < text.len() && text[pos] == *c {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        RegexNode::AnyChar => {
            if pos < text.len() {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        RegexNode::Digit => {
            if pos < text.len() && text[pos].is_ascii_digit() {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        RegexNode::Word => {
            if pos < text.len() && (text[pos].is_alphanumeric() || text[pos] == '_') {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        RegexNode::Space => {
            if pos < text.len() && text[pos].is_whitespace() {
                vec![pos + 1]
            } else {
                Vec::new()
            }
        }
        RegexNode::WordBoundary => {
            let is_word = |idx: usize| -> bool {
                idx < text.len() && (text[idx].is_alphanumeric() || text[idx] == '_')
            };
            let prev = pos > 0 && is_word(pos - 1);
            let next = is_word(pos);
            if prev != next {
                vec![pos]
            } else {
                Vec::new()
            }
        }
        RegexNode::CharClass { negated, items } => {
            if pos < text.len() {
                let matched = items.iter().any(|item| item.matches(text[pos]));
                if matched != *negated {
                    vec![pos + 1]
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        }
        RegexNode::Seq(seq) => {
            let mut cur_positions = vec![pos];
            for child in seq {
                let mut next_set = HashSet::new();
                for p in cur_positions {
                    for np in eval_node(child, text, p, steps) {
                        next_set.insert(np);
                    }
                }
                if next_set.is_empty() {
                    return Vec::new();
                }
                cur_positions = next_set.into_iter().collect();
            }
            cur_positions
        }
        RegexNode::Alt(branches) => {
            let mut out = HashSet::new();
            for br in branches {
                for np in eval_node(br, text, pos, steps) {
                    out.insert(np);
                }
            }
            out.into_iter().collect()
        }
        RegexNode::Repeat { inner, min, max } => {
            let mut results = HashSet::new();
            let mut frontier = vec![pos];
            let mut count = 0usize;
            if *min == 0 {
                results.insert(pos);
            }
            let max_iters = max.unwrap_or(text.len().saturating_sub(pos) + 1);
            while count < max_iters && !frontier.is_empty() && *steps <= 50_000 {
                let mut next_frontier = HashSet::new();
                for p in frontier {
                    for np in eval_node(inner, text, p, steps) {
                        if np > p {
                            next_frontier.insert(np);
                        }
                    }
                }
                count += 1;
                if next_frontier.is_empty() {
                    break;
                }
                if count >= *min {
                    for &np in &next_frontier {
                        results.insert(np);
                    }
                }
                frontier = next_frontier.into_iter().collect();
            }
            results.into_iter().collect()
        }
    }
}

pub fn bounded_regex_match(pattern: &str, candidate: &str) -> bool {
    let mut pat = pattern.trim();
    if pat.is_empty() || pat.len() > 512 {
        return false;
    }

    if let Some(rest) = pat.strip_prefix("(?i)") {
        pat = rest;
    }

    let anchor_start = pat.starts_with('^');
    if anchor_start {
        pat = &pat[1..];
    }
    let anchor_end = pat.ends_with('$') && !pat.ends_with("\\$");
    if anchor_end {
        pat = &pat[..pat.len() - 1];
    }

    let pat_chars: Vec<char> = pat.to_lowercase().chars().collect();
    let text_chars: Vec<char> = candidate.to_lowercase().chars().collect();

    if pat_chars.is_empty() {
        return true;
    }

    let mut parser = RegexParser {
        chars: &pat_chars,
        pos: 0,
    };
    let ast = parser.parse_alt();

    let start_range = if anchor_start {
        0..1
    } else {
        0..(text_chars.len() + 1)
    };

    let mut steps = 0usize;
    for start in start_range {
        if start > text_chars.len() {
            break;
        }
        let ends = eval_node(&ast, &text_chars, start, &mut steps);
        if anchor_end {
            if ends.contains(&text_chars.len()) {
                return true;
            }
        } else if !ends.is_empty() {
            return true;
        }
        if steps > 50_000 {
            break;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_rule(mode: &str, patterns: &[&str]) -> ScanRule {
        ScanRule {
            id: "test-rule".to_string(),
            name: "Test Rule".to_string(),
            category: "cheat_client".to_string(),
            severity: Severity::Critical,
            target_type: "file".to_string(),
            target_types: vec!["file".to_string(), "jar".to_string()],
            match_mode: mode.to_string(),
            patterns: patterns.iter().map(|s| s.to_string()).collect(),
            description: String::new(),
            enabled: true,
        }
    }

    #[test]
    fn loads_embedded_signatures_without_error() {
        let engine = RuleEngine::from_embedded();
        assert!(!engine.rules.is_empty());
        assert!(engine.rules.iter().any(|r| r.id == "cheat-nursultan"));
    }

    #[test]
    fn supports_all_match_modes() {
        assert_eq!(
            match_rule(&make_rule("contains", &["Nursultan"]), "C:\\Temp\\nursultan_dlc.jar"),
            Some("Nursultan".to_string())
        );
        assert_eq!(
            match_rule(&make_rule("exact", &["vec.dll"]), "VEC.DLL"),
            Some("vec.dll".to_string())
        );
        assert!(match_rule(&make_rule("exact", &["vec.dll"]), "other_vec.dll").is_none());
        assert_eq!(
            match_rule(&make_rule("prefix", &["celestial"]), "CelestialClient-1.21.jar"),
            Some("celestial".to_string())
        );
        assert_eq!(
            match_rule(&make_rule("suffix", &[".dvm"]), "assets/runtime/payload.DVM"),
            Some(".dvm".to_string())
        );
        assert_eq!(
            match_rule(&make_rule("glob", &["*expensive*3.1*.jar"]), "C:\\Mods\\Expensive_3.1_fix.jar"),
            Some("*expensive*3.1*.jar".to_string())
        );
        assert_eq!(
            match_rule(
                &make_rule("regex", &[r"^(?:killaura|triggerbot)_[0-9]+\.class$"]),
                "KillAura_12.class"
            ),
            Some(r"^(?:killaura|triggerbot)_[0-9]+\.class$".to_string())
        );
        assert!(
            match_rule(
                &make_rule("regex", &[r"^(?:killaura|triggerbot)_[0-9]+\.class$"]),
                "KillAura_abc.class"
            )
            .is_none()
        );
    }

    #[test]
    fn allowed_sha256_lookup_normalizes_hex() {
        let mut engine = RuleEngine::from_embedded();
        let hash = "2cd674e8b1bd8171c2e809c22af302bee7c09c68ec0a3732c4ae42adb19dc496";
        engine.apply_sync_doc(ScannerRulesSync {
            version: json!("2026.12.06"),
            generated_at: None,
            rules: json!([]),
            allowed_mod_sha256: json!([
                { "sha256": hash.to_uppercase(), "name": "TapeMouse", "modId": "tapemouse" }
            ]),
            conditional_mods: json!(["replaymod"]),
        });

        let found = engine
            .is_allowed_sha256(hash)
            .expect("hash must be found");
        assert_eq!(found.name.as_deref(), Some("TapeMouse"));
        assert!(engine.is_conditional_mod("ReplayMod"));
        assert!(engine.live_synced);
    }

    #[test]
    fn apply_sync_doc_enforces_rule_and_pattern_limits_and_preserves_non_empty_rules() {
        let mut engine = RuleEngine::from_embedded();
        let initial_count = engine.rules.len();
        assert!(initial_count > 0);

        // Empty or invalid-only rule list must not overwrite existing rules.
        engine.apply_sync_doc(ScannerRulesSync {
            version: json!("empty-test"),
            generated_at: None,
            rules: json!([
                { "id": "bad-empty-pats", "name": "Bad", "patterns": ["", "   "] },
                { "id": "bad-long-pat", "name": "TooLong", "patterns": ["a".repeat(MAX_PATTERN_CHARS + 1)] }
            ]),
            allowed_mod_sha256: json!([]),
            conditional_mods: json!([]),
        });
        assert_eq!(engine.rules.len(), initial_count);

        // Excess rules (> MAX_SYNC_RULES) and excess patterns (> MAX_RULE_PATTERNS) are capped.
        let mut many_patterns: Vec<String> = (0..(MAX_RULE_PATTERNS + 25))
            .map(|i| format!("pat_{i}"))
            .collect();
        many_patterns.insert(0, "x".repeat(MAX_PATTERN_CHARS + 5));
        many_patterns.insert(1, "   ".to_string());

        let many_rules: Vec<Value> = (0..(MAX_SYNC_RULES + 50))
            .map(|i| {
                json!({
                    "id": format!("rule-{i}"),
                    "name": format!("Rule {i}"),
                    "patterns": if i == 0 { many_patterns.clone() } else { vec!["ok".to_string()] }
                })
            })
            .collect();

        engine.apply_sync_doc(ScannerRulesSync {
            version: json!("capped"),
            generated_at: None,
            rules: Value::Array(many_rules),
            allowed_mod_sha256: json!([]),
            conditional_mods: json!([]),
        });

        assert_eq!(engine.rules.len(), MAX_SYNC_RULES);
        assert_eq!(engine.rules[0].patterns.len(), MAX_RULE_PATTERNS);
        assert!(engine.rules[0]
            .patterns
            .iter()
            .all(|p| !p.is_empty() && p.chars().count() <= MAX_PATTERN_CHARS));
    }

    #[tokio::test]
    async fn load_with_live_sync_rejects_oversized_response() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rules server");
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept rules request");
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            let oversized = MAX_RULES_SYNC_BYTES + 128;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(header.as_bytes());
        });

        let client = crate::telemetry::build_http_client().expect("build http client");
        let engine =
            RuleEngine::load_with_live_sync(&client, &format!("http://{addr}"), Some("fsk_test_1234"))
                .await;
        let _ = handle.join();

        assert!(!engine.live_synced);
        assert!(!engine.rules.is_empty());
    }
}
