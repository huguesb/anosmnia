use crate::{CATEGORIES, Category, Header};

/// What is not blocked for some time, by the names of the categories, so that it also
/// holds for the next lists. Times are in any unit, and 0 is over.
#[derive(Default)]
pub struct Off {
    /// Nothing is blocked until then, also what new lists bring.
    all: u64,
    /// For these, this counts instead.
    single: [Option<(Category, u64)>; CATEGORIES],
}

impl Off {
    /// Until when a category is not blocked, unless that is over.
    pub fn until(&self, category: &Category, now: u64) -> Option<u64> {
        let mut single = self.single.iter().flatten();
        let single = single.find(|(c, _)| c.name() == category.name());
        let until = single.map_or(self.all, |(_, until)| *until);
        (until > now).then_some(until)
    }

    pub fn set_all(&mut self, until: u64) {
        *self = Self {
            all: until,
            ..Self::default()
        };
    }

    /// For one of the categories in `header`.
    pub fn set(&mut self, category: &Category, until: u64, header: &Header) {
        // Those of earlier lists would take the places. The others are different ones, so
        // there is one left.
        let stays = |name: &str| {
            name != category.name() && header.categories.iter().any(|c| c.name() == name)
        };
        for place in &mut self.single {
            *place = place.filter(|(c, _)| stays(c.name()));
        }
        if let Some(place) = self.single.iter_mut().find(|p| p.is_none()) {
            *place = Some((*category, until));
        }
    }
}
