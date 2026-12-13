//! Data policy: which action applies to a value, decided by its Redis key.
//!
//! `policy.toml` holds rules `{ prefix, action, subject_from? }` and a `default_action`.
//! The longest matching prefix wins. Keys are compared as bytes, because Redis keys don't
//! have to be UTF-8.
//!
//! The file may say `encrypt`, but until the encrypted read path is wired up, loading such a
//! policy fails with a clear error. It never falls back to another action.

use std::path::Path;

use serde::Deserialize;

use crate::error::PolicyError;

/// What the proxy does with a value before storing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Store unchanged.
    Allow,
    /// Replace detected PII with typed placeholders.
    Redact,
    /// Store an encrypted envelope under the subject's own data key.
    Encrypt,
}

/// Actions as written in the file, including ones not implemented yet.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FileAction {
    Allow,
    Redact,
    Encrypt,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePolicy {
    default_action: FileAction,
    #[serde(default)]
    rules: Vec<FileRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRule {
    prefix: String,
    action: FileAction,
    subject_from: Option<String>,
}

/// Where in a key the data subject's id sits, e.g. `user:{id}:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectPattern {
    before: String,
    after: String,
}

impl SubjectPattern {
    const PLACEHOLDER: &'static str = "{id}";

    fn parse(prefix: &str, pattern: &str) -> Result<SubjectPattern, PolicyError> {
        let invalid = |reason| PolicyError::InvalidSubject {
            prefix: prefix.to_string(),
            pattern: pattern.to_string(),
            reason,
        };
        if pattern.matches(Self::PLACEHOLDER).count() != 1 {
            return Err(invalid("must contain {id} exactly once"));
        }
        let (before, after) = pattern
            .split_once(Self::PLACEHOLDER)
            .ok_or_else(|| invalid("must contain {id} exactly once"))?;
        if before.is_empty() {
            return Err(invalid("needs literal text before {id}"));
        }
        if !before.starts_with(prefix) {
            return Err(invalid(
                "the text before {id} must start with the rule's prefix",
            ));
        }
        if after.contains(['{', '}']) || before.contains(['{', '}']) {
            return Err(invalid("only the {id} placeholder is supported"));
        }
        Ok(SubjectPattern {
            before: before.to_string(),
            after: after.to_string(),
        })
    }

    /// The subject id inside `key`, or `None` if the key doesn't fit the pattern or the id
    /// would be empty. `user:{id}:` on `user:42:email` gives `42`; with nothing after
    /// `{id}`, the id runs to the end of the key.
    pub fn subject_id<'k>(&self, key: &'k [u8]) -> Option<&'k [u8]> {
        let rest = key.strip_prefix(self.before.as_bytes())?;
        let id = if self.after.is_empty() {
            rest
        } else {
            let after = self.after.as_bytes();
            let end = rest.windows(after.len()).position(|w| w == after)?;
            &rest[..end]
        };
        (!id.is_empty()).then_some(id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub prefix: String,
    pub action: Action,
    pub subject: Option<SubjectPattern>,
}

#[derive(Debug, Clone)]
pub struct Policy {
    default_action: Action,
    /// Sorted by prefix length, longest first, so the first match is the longest.
    rules: Vec<Rule>,
}

impl Policy {
    /// No rules; everything is allowed. Used when a test doesn't care about policy.
    pub fn allow_all() -> Policy {
        Policy {
            default_action: Action::Allow,
            rules: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Policy, PolicyError> {
        let text = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Policy::from_toml_str(&text)
    }

    pub fn from_toml_str(text: &str) -> Result<Policy, PolicyError> {
        let file: FilePolicy = toml::from_str(text)?;
        let default_action = resolve_action(file.default_action, || "default_action is".into())?;

        let mut rules: Vec<Rule> = Vec::with_capacity(file.rules.len());
        for r in file.rules {
            if r.prefix.is_empty() {
                return Err(PolicyError::EmptyPrefix);
            }
            if rules.iter().any(|existing| existing.prefix == r.prefix) {
                return Err(PolicyError::DuplicatePrefix(r.prefix));
            }
            let action = resolve_action(r.action, || {
                format!("rule for prefix \"{}\" uses action", r.prefix)
            })?;
            let subject = r
                .subject_from
                .as_deref()
                .map(|p| SubjectPattern::parse(&r.prefix, p))
                .transpose()?;
            rules.push(Rule {
                prefix: r.prefix,
                action,
                subject,
            });
        }
        rules.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        Ok(Policy {
            default_action,
            rules,
        })
    }

    /// The rule with the longest prefix matching `key`, if any.
    pub fn rule_for(&self, key: &[u8]) -> Option<&Rule> {
        self.rules
            .iter()
            .find(|r| key.starts_with(r.prefix.as_bytes()))
    }

    pub fn action_for(&self, key: &[u8]) -> Action {
        self.rule_for(key).map_or(self.default_action, |r| r.action)
    }

    /// The data subject's id in `key`, from the longest matching rule's `subject_from`.
    /// `None` if no rule matches, the rule has no `subject_from`, or the key doesn't fit it.
    pub fn subject_for<'k>(&self, key: &'k [u8]) -> Option<&'k [u8]> {
        self.rule_for(key)?.subject.as_ref()?.subject_id(key)
    }

    /// Build a policy directly, skipping the file-level checks. Unit tests use it for
    /// actions the file format doesn't accept yet.
    #[cfg(test)]
    pub(crate) fn for_tests(
        default_action: Action,
        rules: &[(&str, Action, Option<&str>)],
    ) -> Policy {
        let mut rules: Vec<Rule> = rules
            .iter()
            .map(|&(prefix, action, subject)| Rule {
                prefix: prefix.to_string(),
                action,
                subject: subject.map(|p| SubjectPattern::parse(prefix, p).unwrap()),
            })
            .collect();
        rules.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        Policy {
            default_action,
            rules,
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }
}

fn resolve_action(
    action: FileAction,
    place: impl FnOnce() -> String,
) -> Result<Action, PolicyError> {
    match action {
        FileAction::Allow => Ok(Action::Allow),
        FileAction::Redact => Ok(Action::Redact),
        FileAction::Encrypt => Err(PolicyError::EncryptNotYetSupported { place: place() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(text: &str) -> Policy {
        Policy::from_toml_str(text).unwrap()
    }

    fn error(text: &str) -> String {
        Policy::from_toml_str(text).unwrap_err().to_string()
    }

    const SAMPLE: &str = r#"
        default_action = "allow"

        [[rules]]
        prefix = "user:"
        action = "redact"
        subject_from = "user:{id}:"

        [[rules]]
        prefix = "user:public:"
        action = "allow"
    "#;

    #[test]
    fn shipped_policy_toml_parses() {
        let p = policy(include_str!("../config/policy.toml"));
        assert_eq!(p.action_for(b"user:42:email"), Action::Redact);
        assert_eq!(p.action_for(b"cache:x"), Action::Allow);
    }

    #[test]
    fn longest_prefix_wins() {
        let p = policy(SAMPLE);
        assert_eq!(p.action_for(b"user:42:note"), Action::Redact);
        assert_eq!(p.action_for(b"user:public:banner"), Action::Allow);
    }

    #[test]
    fn unmatched_keys_get_the_default_action() {
        assert_eq!(policy(SAMPLE).action_for(b"session:abc"), Action::Allow);
        let p = policy(r#"default_action = "redact""#);
        assert_eq!(p.action_for(b"anything"), Action::Redact);
    }

    #[test]
    fn prefix_matching_is_bytewise_and_handles_non_utf8_keys() {
        let p = policy(SAMPLE);
        assert_eq!(p.action_for(b"user:\xff\xfe"), Action::Redact);
        assert_eq!(p.action_for(b"USER:42"), Action::Allow);
    }

    #[test]
    fn encrypt_rule_refuses_to_load() {
        let text = r#"
            default_action = "allow"
            [[rules]]
            prefix = "user:"
            action = "encrypt"
        "#;
        assert_eq!(
            error(text),
            r#"policy rule for prefix "user:" uses action "encrypt": encrypt arrives in Phase 3"#
        );
    }

    #[test]
    fn encrypt_default_refuses_to_load() {
        assert_eq!(
            error(r#"default_action = "encrypt""#),
            r#"policy default_action is "encrypt": encrypt arrives in Phase 3"#
        );
    }

    #[test]
    fn unknown_action_or_field_is_a_parse_error() {
        assert!(error(r#"default_action = "drop""#).starts_with("invalid policy file"));
        assert!(error("default_action = \"allow\"\nmode = 1").starts_with("invalid policy file"));
        assert!(error("").starts_with("invalid policy file")); // default_action is required
    }

    #[test]
    fn duplicate_and_empty_prefixes_are_rejected() {
        let dup = r#"
            default_action = "allow"
            [[rules]]
            prefix = "a:"
            action = "allow"
            [[rules]]
            prefix = "a:"
            action = "redact"
        "#;
        assert!(matches!(
            Policy::from_toml_str(dup),
            Err(PolicyError::DuplicatePrefix(_))
        ));
        let empty = "default_action = \"allow\"\n[[rules]]\nprefix = \"\"\naction = \"redact\"";
        assert!(matches!(
            Policy::from_toml_str(empty),
            Err(PolicyError::EmptyPrefix)
        ));
    }

    fn subject_rule(pattern: &str) -> Result<Policy, PolicyError> {
        Policy::from_toml_str(&format!(
            "default_action = \"allow\"\n[[rules]]\nprefix = \"user:\"\naction = \"redact\"\nsubject_from = \"{pattern}\""
        ))
    }

    #[test]
    fn subject_from_validation() {
        assert!(subject_rule("user:{id}:").is_ok());
        assert!(subject_rule("user:{id}").is_ok());
        for bad in [
            "user:",
            "user:{id}:{id}",
            "{id}:",
            "acct:{id}:",
            "user:{id}:{x}",
        ] {
            assert!(
                matches!(subject_rule(bad), Err(PolicyError::InvalidSubject { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn subject_id_extraction() {
        let p = policy(SAMPLE);
        let subject = p
            .rule_for(b"user:42:email")
            .unwrap()
            .subject
            .clone()
            .unwrap();
        assert_eq!(subject.subject_id(b"user:42:email"), Some(&b"42"[..]));
        assert_eq!(subject.subject_id(b"user:abc-9:x:y"), Some(&b"abc-9"[..]));
        assert_eq!(subject.subject_id(b"user::email"), None); // empty id
        assert_eq!(subject.subject_id(b"user:42"), None); // no ':' after the id
        assert_eq!(subject.subject_id(b"acct:42:x"), None);

        let to_end = SubjectPattern::parse("user:", "user:{id}").unwrap();
        assert_eq!(to_end.subject_id(b"user:42"), Some(&b"42"[..]));
    }

    /// blobasaur hash keys can't contain ':', so hashes use `user_{id}`: nothing after
    /// `{id}`, and the id is the rest of the key.
    #[test]
    fn shipped_user_underscore_rule_takes_the_rest_of_the_key_as_id() {
        let p = policy(include_str!("../config/policy.toml"));
        let rule = p.rule_for(b"user_42").unwrap();
        assert_eq!(rule.prefix, "user_");
        assert_eq!(rule.action, Action::Redact);
        let subject = rule.subject.as_ref().unwrap();
        assert_eq!(subject.subject_id(b"user_42"), Some(&b"42"[..]));
        assert_eq!(subject.subject_id(b"user_abc_9"), Some(&b"abc_9"[..]));
        assert_eq!(subject.subject_id(b"user_"), None); // empty id
    }

    #[test]
    fn subject_for_uses_the_longest_matching_rule() {
        let p = policy(SAMPLE);
        assert_eq!(p.subject_for(b"user:42:note"), Some(&b"42"[..]));
        assert_eq!(
            p.subject_for(b"user:public:banner"),
            None,
            "rule has no subject_from"
        );
        assert_eq!(
            p.subject_for(b"user:42"),
            None,
            "key doesn't fit user:{{id}}:"
        );
        assert_eq!(p.subject_for(b"session:1"), None, "no rule");
    }

    #[test]
    fn allow_all_allows_everything() {
        assert_eq!(Policy::allow_all().action_for(b"user:1"), Action::Allow);
    }
}
