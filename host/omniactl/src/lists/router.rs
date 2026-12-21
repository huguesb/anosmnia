//! The lists in a router.

use std::fmt::Write;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use admin::{Arrival, Kept, Lists, OUTDATED_SECS, Refusal, Why, is_ahead};

use crate::client::{self, Client};
use crate::failure::{Kind, failure};
use crate::{Result, show};

/// The router checks the largest lists in seconds, and stores them in less than a minute.
const LIMIT: Duration = Duration::from_secs(120);

pub fn get(client: &mut Client) -> Result<Lists> {
    client::parse(&client.get("/lists")?.body)
}

/// Brings a file, and waits until the router uses it and has it on its disk.
pub fn push(client: &mut Client, file: &[u8], force: bool) -> Result<()> {
    let query = if force { "?force=1" } else { "" };
    client.ask("PUT", &format!("/lists{query}"), file)?;
    let end = Instant::now() + LIMIT;
    let mut used = false;
    loop {
        let lists = get(client)?;
        match lists.arrival {
            Arrival::Refused(why) => {
                let text = Refusal::Lists(why).to_string();
                return Err(failure(Kind::Refused, text));
            }
            Arrival::Used if !used => {
                println!("the router uses them");
                used = true;
            }
            Arrival::None | Arrival::Receiving => {
                return Err(
                    "somebody else has sent other lists, or the router has restarted".into(),
                );
            }
            Arrival::Checking | Arrival::Used => {}
        }
        match lists.kept {
            Kept::Yes if used => {
                println!("they are stored");
                return Ok(());
            }
            Kept::Failed | Kept::NoRoom if used => {
                return Err(
                    "the router cannot store them: a restart brings back the old ones".into(),
                );
            }
            _ if Instant::now() > end => return Err("the router does not finish".into()),
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Encodes what may not be in a query.
fn quoted(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' => out.push(b.into()),
            _ => _ = write!(out, "%{b:02X}"),
        }
    }
    out
}

pub fn ask(client: &mut Client, what: &str) -> Result<()> {
    let answer = client.get(&format!("/lists/why?of={}", quoted(what)))?;
    let why: Why = client::parse(&answer.body)?;
    println!("{what} {}", explain(&why));
    Ok(())
}

fn explain(why: &Why) -> String {
    let list = |all: &[admin::CategoryName]| {
        let names: Vec<&str> = all.iter().map(|c| c.as_str()).collect();
        names.join(", ")
    };
    match (&why.categories[..], &why.blocked[..]) {
        ([], _) => "is not listed".into(),
        (all, _) if why.allowed => {
            format!(
                "is not blocked: the config allows it, though it is in {}",
                list(all)
            )
        }
        (all, []) => format!("is not blocked now, though it is in {}", list(all)),
        (_, blocked) => format!("is blocked as {}", list(blocked)),
    }
}

pub fn switch(client: &mut Client, category: Option<&str>, off: Option<u32>) -> Result<()> {
    let seconds = off.map(|s| format!("seconds={s}"));
    let category = category.map(|c| format!("category={}", quoted(c)));
    let fields: Vec<String> = seconds.into_iter().chain(category).collect();
    let what = if off.is_some() { "off" } else { "on" };
    let mark = if fields.is_empty() { "" } else { "?" };
    let target = format!("/lists/{what}{mark}{}", fields.join("&"));
    let lists: Lists = client::parse(&client.ask("POST", &target, &[])?.body)?;
    print!("{}", describe(&lists));
    Ok(())
}

/// One line about all, and one for each category.
pub fn describe(lists: &Lists) -> String {
    let mut out = summary(lists) + "\n";
    for c in &lists.categories {
        let state = match (c.wanted, c.off_seconds) {
            (false, _) => "not blocked, as in the config".into(),
            (true, 0) => "blocked".into(),
            (true, s) => format!("NOT BLOCKED for {}", show::time(s)),
        };
        let (name, names, addresses) = (&c.name, c.names, c.addresses);
        out += &format!("  {name}: {names} names, {addresses} addresses, {state}\n");
    }
    out
}

/// What the status says.
pub fn summary(lists: &Lists) -> String {
    let mut out = match lists.made {
        None if lists.loading => "STILL LOADING, nothing is blocked yet".into(),
        None => "none".into(),
        Some(made) => {
            // The router may not know the time.
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let now = now.map_or(made, |n| n.as_secs());
            let age = lists.age_secs.unwrap_or(now.saturating_sub(made));
            let is_ahead = match lists.age_secs {
                Some(_) => lists.from_future,
                None => is_ahead(made, now),
            };
            let old = if is_ahead {
                ", MADE IN THE FUTURE: a clock is wrong"
            } else if age > OUTDATED_SECS {
                ", OUT OF DATE"
            } else {
                ""
            };
            let age = show::time(u32::try_from(age).unwrap_or(u32::MAX));
            let (names, ranges) = (lists.names, lists.ranges);
            format!("{names} names and {ranges} address ranges, {age} old{old}")
        }
    };
    out += match (lists.made, lists.kept) {
        (None, _) | (_, Kept::Yes) => "",
        (_, Kept::Writing) => ", being stored",
        _ => ", NOT STORED",
    };
    match lists.arrival {
        Arrival::Receiving => out += ", new ones arrive",
        Arrival::Checking => out += ", new ones are checked",
        Arrival::Refused(why) => {
            let _ = write!(
                out,
                ", THE LAST NEW ONES WERE REFUSED: {}",
                Refusal::Lists(why)
            );
        }
        Arrival::None | Arrival::Used => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use admin::ListsRefusal;

    use super::*;

    #[test]
    fn the_state_of_the_lists_is_explained() {
        let mut lists = Lists {
            loading: true,
            ..Lists::default()
        };
        assert_eq!(summary(&lists), "STILL LOADING, nothing is blocked yet");
        lists.loading = false;
        assert_eq!(summary(&lists), "none");
        lists.made = Some(1_797_000_000);
        lists.age_secs = Some(86_400);
        lists.kept = Kept::Yes;
        assert_eq!(summary(&lists), "0 names and 0 address ranges, 1d0h old");
        lists.age_secs = Some(0);
        lists.from_future = true;
        assert_eq!(
            summary(&lists),
            "0 names and 0 address ranges, 0s old, MADE IN THE FUTURE: a clock is wrong"
        );
        lists.from_future = false;
        lists.age_secs = Some(15 * 86_400);
        lists.kept = Kept::Failed;
        lists.arrival = Arrival::Refused(ListsRefusal::Damaged);
        assert_eq!(
            summary(&lists),
            "0 names and 0 address ranges, 15d0h old, OUT OF DATE, NOT STORED, \
             THE LAST NEW ONES WERE REFUSED: the lists are damaged"
        );
    }

    #[test]
    fn an_answer_about_a_name_says_why() {
        let mut why = Why::default();
        assert_eq!(explain(&why), "is not listed");
        why.categories.push("ads".try_into().unwrap()).unwrap();
        assert_eq!(explain(&why), "is not blocked now, though it is in ads");
        why.blocked = why.categories.clone();
        assert_eq!(explain(&why), "is blocked as ads");
        why.allowed = true;
        assert!(explain(&why).starts_with("is not blocked: the config allows it"));
    }

    #[test]
    fn a_query_has_no_other_fields() {
        assert_eq!(quoted("a-B_9.x&y=ü"), "a-B_9.x%26y%3D%C3%BC");
    }
}
