//! Ancestry primitives for already verified histories. Not a cryptographic verifier.
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct EventId([u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { InvalidId, InvalidHistory, AnchorMismatch }

impl EventId {
    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.len() != 64 { return Err(Error::InvalidId); }
        let nibble = |x: u8| -> Result<u8,Error> {
            match x { b'0'..=b'9'=>Ok(x-b'0'), b'a'..=b'f'=>Ok(x-b'a'+10),
                      _=>Err(Error::InvalidId) }
        };
        let mut bytes=[0u8;32];
        for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
            bytes[i]=(nibble(chunk[0])? << 4)|nibble(chunk[1])?;
        }
        Ok(Self(bytes))
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct History { ids: Vec<EventId> }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Relation { DifferentObject, Equal, AAncestor, BAncestor, ForkQuarantine }

impl History {
    /// Caller must first validate signatures, authorization and event linkage.
    pub fn from_verified_ids(ids: Vec<EventId>) -> Result<Self,Error> {
        if ids.is_empty() || ids.len()>256 || ids.iter().copied().collect::<HashSet<_>>().len()!=ids.len() {
            return Err(Error::InvalidHistory);
        }
        Ok(Self{ids})
    }
    pub fn object(&self)->EventId {self.ids[0]}
    pub fn head(&self)->EventId {*self.ids.last().expect("nonempty history invariant")}
    pub fn check_anchor(&self, object: EventId, head: EventId)->Result<(),Error> {
        if self.object()==object && self.head()==head {Ok(())} else {Err(Error::AnchorMismatch)}
    }
    pub fn relation(&self,other:&Self)->Relation {
        if self.object()!=other.object() {Relation::DifferentObject}
        else if self.ids==other.ids {Relation::Equal}
        else if other.ids.starts_with(&self.ids) {Relation::AAncestor}
        else if self.ids.starts_with(&other.ids) {Relation::BAncestor}
        else {Relation::ForkQuarantine}
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn id(c:&str)->EventId{EventId::parse(&c.repeat(64)).unwrap()}
    fn h(ids:&[&str])->History {History::from_verified_ids(ids.iter().map(|c|id(c)).collect()).unwrap()}
    #[test] fn strict_hex(){assert!(EventId::parse(&"A".repeat(64)).is_err());assert!(EventId::parse("ab").is_err());}
    #[test] fn rejects_empty_and_duplicates(){assert!(History::from_verified_ids(vec![]).is_err());assert!(History::from_verified_ids(vec![id("a"),id("a")]).is_err());}
    #[test] fn prefix(){assert_eq!(h(&["a"]).relation(&h(&["a","b"])),Relation::AAncestor);assert_eq!(h(&["a","b"]).relation(&h(&["a"])),Relation::BAncestor);}
    #[test] fn fork(){assert_eq!(h(&["a","b"]).relation(&h(&["a","c"])),Relation::ForkQuarantine);}
    #[test] fn equal_and_different(){assert_eq!(h(&["a"]).relation(&h(&["a"])),Relation::Equal);assert_eq!(h(&["a"]).relation(&h(&["b"])),Relation::DifferentObject);}
    #[test] fn pinned_head(){assert!(h(&["a","b"]).check_anchor(id("a"),id("b")).is_ok());assert_eq!(h(&["a","b"]).check_anchor(id("a"),id("c")),Err(Error::AnchorMismatch));}
}
