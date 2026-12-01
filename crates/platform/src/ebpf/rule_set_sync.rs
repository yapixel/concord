use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use aya::maps::Map;
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use ipnetwork::IpNetwork;

use super::abi::split_cidrs;
use super::policy::map_err;

#[derive(Clone, Debug, Default)]
pub(crate) struct ScopeBypassSync {
    static_v4: HashSet<(Ipv4Addr, u8)>,
    static_v6: HashSet<(Ipv6Addr, u8)>,
    vpn_v4: HashSet<(Ipv4Addr, u8)>,
    vpn_v6: HashSet<(Ipv6Addr, u8)>,
    dynamic_v4: HashSet<(Ipv4Addr, u8)>,
    dynamic_v6: HashSet<(Ipv6Addr, u8)>,
    vpn_ready: bool,
}

impl ScopeBypassSync {
    pub(crate) fn new(
        static_cidrs: &[IpNetwork],
        vpn_cidrs: &[IpNetwork],
        initial_dynamic: &[IpNetwork],
    ) -> Self {
        let (sv4, sv6) = split_cidrs(static_cidrs);
        let (vv4, vv6) = split_cidrs(vpn_cidrs);
        let (dv4, dv6) = split_cidrs(initial_dynamic);
        ScopeBypassSync {
            static_v4: sv4.into_iter().collect(),
            static_v6: sv6.into_iter().collect(),
            vpn_v4: vv4.into_iter().collect(),
            vpn_v6: vv6.into_iter().collect(),
            dynamic_v4: dv4.into_iter().collect(),
            dynamic_v6: dv6.into_iter().collect(),
            vpn_ready: false,
        }
    }

    pub(crate) fn set_vpn_ready_state(&mut self, ready: bool) {
        self.vpn_ready = ready;
    }

    pub(crate) fn has_any_v4(&self) -> bool {
        !self.static_v4.is_empty()
            || !self.dynamic_v4.is_empty()
            || (self.vpn_ready && !self.vpn_v4.is_empty())
    }

    pub(crate) fn has_any_v6(&self) -> bool {
        !self.static_v6.is_empty()
            || !self.dynamic_v6.is_empty()
            || (self.vpn_ready && !self.vpn_v6.is_empty())
    }

    pub(crate) fn keep_v4_entries(&self) -> Vec<(Ipv4Addr, u8)> {
        self.static_v4
            .iter()
            .chain(self.dynamic_v4.iter())
            .copied()
            .collect()
    }

    pub(crate) fn keep_v6_entries(&self) -> Vec<(Ipv6Addr, u8)> {
        self.static_v6
            .iter()
            .chain(self.dynamic_v6.iter())
            .copied()
            .collect()
    }

    pub(crate) fn sync_dynamic_v4(
        &mut self,
        map4: Option<&mut Map>,
        desired: &[IpNetwork],
    ) -> io::Result<bool> {
        let (nv4_vec, _) = split_cidrs(desired);
        let nv4: HashSet<(Ipv4Addr, u8)> = nv4_vec.into_iter().collect();

        if nv4 != self.dynamic_v4
            && let Some(m4) = map4
        {
            let mut trie = LpmTrie::<_, [u8; 4], u8>::try_from(m4).map_err(map_err)?;
            let protected = |k: &(Ipv4Addr, u8)| {
                self.static_v4.contains(k) || (self.vpn_ready && self.vpn_v4.contains(k))
            };
            let to_add: Vec<(Ipv4Addr, u8)> = nv4.difference(&self.dynamic_v4).copied().collect();
            for (ip, p) in &to_add {
                trie.insert(&LpmKey::new(u32::from(*p), ip.octets()), &1, 0)
                    .map_err(map_err)?;
            }
            for old in self.dynamic_v4.difference(&nv4) {
                if !protected(old) && !nv4.contains(old) {
                    let _ = trie.remove(&LpmKey::new(u32::from(old.1), old.0.octets()));
                }
            }
            self.dynamic_v4 = nv4;
        }
        Ok(self.has_any_v4())
    }

    pub(crate) fn sync_dynamic_v6(
        &mut self,
        map6: Option<&mut Map>,
        desired: &[IpNetwork],
    ) -> io::Result<bool> {
        let (_, nv6_vec) = split_cidrs(desired);
        let nv6: HashSet<(Ipv6Addr, u8)> = nv6_vec.into_iter().collect();

        if nv6 != self.dynamic_v6
            && let Some(m6) = map6
        {
            let mut trie = LpmTrie::<_, [u8; 16], u8>::try_from(m6).map_err(map_err)?;
            let protected = |k: &(Ipv6Addr, u8)| {
                self.static_v6.contains(k) || (self.vpn_ready && self.vpn_v6.contains(k))
            };
            let to_add: Vec<(Ipv6Addr, u8)> = nv6.difference(&self.dynamic_v6).copied().collect();
            for (ip, p) in &to_add {
                trie.insert(&LpmKey::new(u32::from(*p), ip.octets()), &1, 0)
                    .map_err(map_err)?;
            }
            for old in self.dynamic_v6.difference(&nv6) {
                if !protected(old) && !nv6.contains(old) {
                    let _ = trie.remove(&LpmKey::new(u32::from(old.1), old.0.octets()));
                }
            }
            self.dynamic_v6 = nv6;
        }
        Ok(self.has_any_v6())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_entries_preserves_static_and_dynamic_overlap() {
        let static_cidrs = vec!["10.0.0.0/8".parse().unwrap()];
        let dyn_cidrs = vec![
            "10.0.0.0/8".parse().unwrap(),
            "223.5.5.0/24".parse().unwrap(),
        ];
        let sync = ScopeBypassSync::new(&static_cidrs, &[], &dyn_cidrs);
        assert!(sync.has_any_v4());
        assert!(!sync.has_any_v6());
        let kept = sync.keep_v4_entries();
        assert!(kept.contains(&(Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(kept.contains(&(Ipv4Addr::new(223, 5, 5, 0), 24)));
    }
}
