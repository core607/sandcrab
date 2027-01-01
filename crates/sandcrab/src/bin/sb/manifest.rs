use super::Result;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    version: u32,
    pub commands: Vec<Tool>,
    #[serde(default)]
    pub groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    pub description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub args: Vec<Arg>,
    #[serde(default, deserialize_with = "present")]
    pub exec: Option<Vec<String>>,
    #[serde(default)]
    host: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arg {
    pub name: String,
    pub kind: Kind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub positional: bool,
    #[serde(default)]
    pub multiple: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default, deserialize_with = "present")]
    pub default: Option<Value>,
}

// Explicit null is not an omitted field.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize, PartialEq, Clone, Copy, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Str,
    Int,
    Bool,
    File,
}

fn word(name: &str) -> bool {
    name.len() <= 64
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 || self.commands.len() > 256 {
            return Err("expected version 1 and at most 256 commands".into());
        }
        let mut names = HashSet::new();
        for tool in &self.commands {
            let name = tool.name.as_str();
            if !name.split(' ').all(word) || name.split(' ').count() > 8 || !names.insert(name) {
                return Err(format!("invalid or duplicate command {name:?}").into());
            }
            tool.validate()?;
        }
        let mut prefixes = HashSet::new();
        for name in &names {
            for (i, _) in name.match_indices(' ') {
                let prefix = &name[..i];
                if names.contains(prefix) {
                    return Err(format!("command and group overlap in {name}").into());
                }
                prefixes.insert(prefix);
            }
        }
        for group in &self.groups {
            if !prefixes.remove(group.name.as_str()) || group.description.trim().is_empty() {
                return Err(format!("invalid or duplicate group {:?}", group.name).into());
            }
        }
        Ok(())
    }
}

impl Tool {
    fn validate(&self) -> Result<()> {
        if self.host == self.exec.is_some()
            || self.exec.as_ref().is_some_and(|argv| {
                argv.first().is_none_or(String::is_empty) || argv.iter().any(|s| s.contains('\0'))
            })
        {
            return Err(format!(
                "{} needs exactly one target, exec argv or host: true",
                self.name
            )
            .into());
        }
        if self.args.len() > 64 {
            return Err("at most 64 arguments per command".into());
        }
        let mut flags = HashSet::from(["help".to_owned()]);
        let mut optional = false;
        let mut variadic = false;
        for arg in &self.args {
            if !word(&arg.name)
                || arg.name.contains('-')
                || !flags.insert(arg.name.clone())
                || (arg.kind == Kind::Bool && !flags.insert(format!("no_{}", arg.name)))
                || !arg.valid_default()
            {
                return Err(
                    format!("invalid name or default for {} in {}", arg.name, self.name).into(),
                );
            }
            if arg.positional {
                if variadic || (arg.required && optional) {
                    return Err(
                        format!("unreachable positional {} in {}", arg.name, self.name).into(),
                    );
                }
                optional = !arg.required;
                variadic = arg.multiple;
            }
        }
        Ok(())
    }
}

impl Arg {
    fn valid_default(&self) -> bool {
        let Some(value) = &self.default else {
            return true;
        };
        let matches = |v: &Value| match self.kind {
            Kind::Str | Kind::File => v.is_string(),
            Kind::Int => v.is_i64(),
            Kind::Bool => v.is_boolean(),
        };
        !self.required
            && if self.multiple {
                value
                    .as_array()
                    .is_some_and(|values| values.iter().all(matches))
            } else {
                matches(value)
            }
    }
}
