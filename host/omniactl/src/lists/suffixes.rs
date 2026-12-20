//! The public suffix list (publicsuffix.org): names such as co.uk or github.io, below
//! which anybody can have a name.

use std::collections::HashSet;

use super::read::parents;

#[derive(Default)]
pub struct Suffixes {
    rules: HashSet<String>,
}

impl Suffixes {
    /// Names in other scripts are left out: lists have them in another form.
    pub fn read(text: &str) -> Result<Self, &'static str> {
        let lines = text
            .lines()
            .filter_map(|l| l.split_ascii_whitespace().next());
        let rules = lines.filter(|l| !l.starts_with("//") && l.is_ascii());
        let rules: HashSet<String> = rules.map(str::to_ascii_lowercase).collect();
        match rules.contains("com") && rules.contains("co.uk") {
            true => Ok(Self { rules }),
            false => Err("this is not the public suffix list"),
        }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn contains(&self, name: &str) -> bool {
        let is_rule = |rule: &str| self.rules.contains(rule);
        let parent = parents(name).nth(1);
        // "*.ck" covers every name of two labels there, except for "!www.ck".
        is_rule(name)
            || parent.is_none()
            || parent.is_some_and(|p| is_rule(&format!("*.{p}"))) && !is_rule(&format!("!{name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_rules_with_a_star_and_exceptions() {
        let text = "// comment\ncom\n\nuk\nco.uk\n*.ck\n!www.ck\ngithub.io\n";
        let list = Suffixes::read(text).unwrap();
        for name in ["com", "net", "co.uk", "github.io", "any.ck"] {
            assert!(list.contains(name), "{name}");
        }
        for name in [
            "a.com",
            "a.co.uk",
            "me.github.io",
            "www.ck",
            "a.any.ck",
            "ads.net",
        ] {
            assert!(!list.contains(name), "{name}");
        }
        assert!(Suffixes::read("<html>").is_err());
    }
}
