//! Passpoint / Hotspot 2.0 credential and profile matcher (zero-allocation).

use crate::anqp::{decode_anqp_payload, parse_anqp_element, ParsedAnqpElement, Plmn};
use crate::ie::RoamingConsortiumIe;

/// Priority order of a Passpoint credential match (lower variant = higher preference).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchPriority {
    HomeOi = 0,
    HomeDomain = 1,
    NaiRealm = 2,
    Plmn = 3,
    RoamingOi = 4,
    DomainSuffix = 5,
}

/// Specific credential attribute that matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchReason {
    HomeOi(usize),
    HomeDomain,
    NaiRealm,
    Plmn,
    RoamingOi(usize),
    DomainSuffix,
}

/// Result of matching a [`PasspointProfile`] against beacon IEs and/or ANQP data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchResult<'a> {
    pub priority: MatchPriority,
    pub reason: MatchReason,
    pub matched_oi: Option<&'a [u8]>,
    pub matched_realm: Option<&'a [u8]>,
    pub matched_plmn: Option<Plmn>,
    pub matched_domain: Option<&'a [u8]>,
}

/// Zero-allocation Passpoint credential profile.
#[derive(Clone, Copy, Debug, Default)]
pub struct PasspointProfile<'a> {
    pub home_ois: &'a [&'a [u8]],
    pub roaming_ois: &'a [&'a [u8]],
    pub nai_realms: &'a [&'a [u8]],
    pub plmns: &'a [Plmn],
    pub domains: &'a [&'a [u8]],
    /// If non-empty, NAI Realm matching requires at least one of these EAP method IDs.
    pub required_eap_methods: &'a [u8],
}

/// Matches an advertised OI slice against a list of configured OIs.
pub fn match_oi(advertised_oi: &[u8], configured_ois: &[&[u8]]) -> Option<usize> {
    configured_ois.iter().position(|oi| *oi == advertised_oi)
}

/// Matches a 3GPP PLMN against a list of configured PLMNs.
pub fn match_plmn(advertised: &Plmn, configured_plmns: &[Plmn]) -> Option<usize> {
    configured_plmns.iter().position(|p| p.matches(advertised))
}

/// Case-insensitive check for an advertised semicolon-delimited NAI realm list.
///
/// Returns the matching realm slice from `advertised_list` on success.
pub fn match_realm_list<'a>(
    advertised_list: &'a [u8],
    configured_realms: &[&[u8]],
) -> Option<&'a [u8]> {
    for part in advertised_list.split(|&b| b == b';') {
        if part.is_empty() {
            continue;
        }
        if configured_realms
            .iter()
            .any(|target| eq_ascii_ignore_case(part, target))
        {
            return Some(part);
        }
    }
    None
}

/// Case-insensitive domain match.
///
/// Returns `Some(true)` on exact match, `Some(false)` on label-boundary subdomain match
/// (e.g. `ap.jupiter.au` matches `jupiter.au`), or `None` if no match.
pub fn match_domain(advertised: &[u8], configured: &[u8]) -> Option<bool> {
    if eq_ascii_ignore_case(advertised, configured) {
        return Some(true);
    }
    if advertised.len() > configured.len() {
        let split = advertised.len() - configured.len();
        if advertised[split - 1] == b'.'
            && eq_ascii_ignore_case(&advertised[split..], configured)
        {
            return Some(false);
        }
    }
    None
}

/// Matches a [`PasspointProfile`] against a beacon/probe [`RoamingConsortiumIe`].
pub fn match_profile_against_rc_ie<'a>(
    profile: &PasspointProfile<'_>,
    rc_ie: &RoamingConsortiumIe<'a>,
) -> Option<MatchResult<'a>> {
    let mut best: Option<MatchResult<'a>> = None;
    for oi in rc_ie.iter_ois() {
        if let Some(idx) = match_oi(oi, profile.home_ois) {
            consider_match(
                &mut best,
                MatchResult {
                    priority: MatchPriority::HomeOi,
                    reason: MatchReason::HomeOi(idx),
                    matched_oi: Some(oi),
                    matched_realm: None,
                    matched_plmn: None,
                    matched_domain: None,
                },
            );
        } else if let Some(idx) = match_oi(oi, profile.roaming_ois) {
            consider_match(
                &mut best,
                MatchResult {
                    priority: MatchPriority::RoamingOi,
                    reason: MatchReason::RoamingOi(idx),
                    matched_oi: Some(oi),
                    matched_realm: None,
                    matched_plmn: None,
                    matched_domain: None,
                },
            );
        }
    }
    best
}

/// Matches a [`PasspointProfile`] against an ANQP response payload and optional beacon RC IE.
///
/// Malformed ANQP elements are skipped safely without panicking.
pub fn match_profile<'a>(
    profile: &PasspointProfile<'_>,
    anqp_payload: &'a [u8],
    rc_ie: Option<&RoamingConsortiumIe<'a>>,
) -> Option<MatchResult<'a>> {
    let mut best: Option<MatchResult<'a>> =
        rc_ie.and_then(|ie| match_profile_against_rc_ie(profile, ie));

    for elem_res in decode_anqp_payload(anqp_payload) {
        let elem = match elem_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let parsed = match parse_anqp_element(elem) {
            Ok(p) => p,
            Err(_) => continue,
        };

        match parsed {
            ParsedAnqpElement::RoamingConsortium(ois) => {
                for oi_res in ois {
                    let oi = match oi_res {
                        Ok(o) => o,
                        Err(_) => break,
                    };
                    if let Some(idx) = match_oi(oi, profile.home_ois) {
                        consider_match(
                            &mut best,
                            MatchResult {
                                priority: MatchPriority::HomeOi,
                                reason: MatchReason::HomeOi(idx),
                                matched_oi: Some(oi),
                                matched_realm: None,
                                matched_plmn: None,
                                matched_domain: None,
                            },
                        );
                    } else if let Some(idx) = match_oi(oi, profile.roaming_ois) {
                        consider_match(
                            &mut best,
                            MatchResult {
                                priority: MatchPriority::RoamingOi,
                                reason: MatchReason::RoamingOi(idx),
                                matched_oi: Some(oi),
                                matched_realm: None,
                                matched_plmn: None,
                                matched_domain: None,
                            },
                        );
                    }
                }
            }
            ParsedAnqpElement::DomainName(domains) => {
                for dom_res in domains {
                    let dom = match dom_res {
                        Ok(d) => d,
                        Err(_) => break,
                    };
                    for target in profile.domains {
                        if let Some(exact) = match_domain(dom, target) {
                            let (priority, reason) = if exact {
                                (MatchPriority::HomeDomain, MatchReason::HomeDomain)
                            } else {
                                (MatchPriority::DomainSuffix, MatchReason::DomainSuffix)
                            };
                            consider_match(
                                &mut best,
                                MatchResult {
                                    priority,
                                    reason,
                                    matched_oi: None,
                                    matched_realm: None,
                                    matched_plmn: None,
                                    matched_domain: Some(dom),
                                },
                            );
                        }
                    }
                }
            }
            ParsedAnqpElement::NaiRealm(realms) => {
                for entry_res in realms {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(_) => break,
                    };
                    if let Some(matched) = match_realm_list(entry.realm, profile.nai_realms) {
                        let eap_ok = if profile.required_eap_methods.is_empty() {
                            true
                        } else {
                            let mut found = false;
                            for m_res in entry.eap_methods {
                                let m = match m_res {
                                    Ok(m) => m,
                                    Err(_) => break,
                                };
                                if profile.required_eap_methods.contains(&m.method) {
                                    found = true;
                                    break;
                                }
                            }
                            found
                        };
                        if eap_ok {
                            consider_match(
                                &mut best,
                                MatchResult {
                                    priority: MatchPriority::NaiRealm,
                                    reason: MatchReason::NaiRealm,
                                    matched_oi: None,
                                    matched_realm: Some(matched),
                                    matched_plmn: None,
                                    matched_domain: None,
                                },
                            );
                        }
                    }
                }
            }
            ParsedAnqpElement::Cellular3gpp(plmns) => {
                for plmn_res in plmns {
                    let plmn = match plmn_res {
                        Ok(p) => p,
                        Err(_) => break,
                    };
                    if match_plmn(&plmn, profile.plmns).is_some() {
                        consider_match(
                            &mut best,
                            MatchResult {
                                priority: MatchPriority::Plmn,
                                reason: MatchReason::Plmn,
                                matched_oi: None,
                                matched_realm: None,
                                matched_plmn: Some(plmn),
                                matched_domain: None,
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }

    best
}

fn consider_match<'a>(best: &mut Option<MatchResult<'a>>, candidate: MatchResult<'a>) {
    match best {
        None => *best = Some(candidate),
        Some(current) if candidate.priority < current.priority => *best = Some(candidate),
        Some(_) => {}
    }
}

fn eq_ascii_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anqp::{
        encode_3gpp_cellular_network, encode_domain_name_list, encode_nai_realm_list,
        encode_roaming_consortium,
    };

    #[test]
    fn oi_and_priority_matching() {
        let home_oi: &[u8] = &[0x5A, 0x03, 0xBA];
        let roam_oi: &[u8] = &[0x00, 0x1B, 0xC5, 0x04, 0xBD];
        let profile = PasspointProfile {
            home_ois: &[home_oi],
            roaming_ois: &[roam_oi],
            nai_realms: &[b"jupiter.au"],
            plmns: &[Plmn {
                mcc: 505,
                mnc: 1,
                mnc_digits: 2,
            }],
            domains: &[b"jupiter.au"],
            required_eap_methods: &[21],
        };

        let mut buf = [0u8; 256];
        let mut len = 0;
        len += encode_roaming_consortium(&[roam_oi], &mut buf[len..]).unwrap();
        len += encode_domain_name_list(&[b"ap.jupiter.au"], &mut buf[len..]).unwrap();
        len += encode_nai_realm_list(&[(0, b"other.org;JUPITER.AU", &[21])], &mut buf[len..])
            .unwrap();
        len += encode_3gpp_cellular_network(
            &[Plmn {
                mcc: 505,
                mnc: 1,
                mnc_digits: 2,
            }],
            &mut buf[len..],
        )
        .unwrap();

        // NAI realm beats PLMN, Roaming OI, and domain suffix
        let res = match_profile(&profile, &buf[..len], None).unwrap();
        assert_eq!(res.priority, MatchPriority::NaiRealm);
        assert_eq!(res.matched_realm, Some(&b"JUPITER.AU"[..]));

        // Adding Home OI in RC IE promotes result to HomeOi
        let mut rc_buf = [0u8; 16];
        let rc_len = RoamingConsortiumIe::encode_ie(1, &[home_oi], &mut rc_buf).unwrap();
        let rc_ie = RoamingConsortiumIe::parse_ie(&rc_buf[..rc_len]).unwrap();
        let res = match_profile(&profile, &buf[..len], Some(&rc_ie)).unwrap();
        assert_eq!(res.priority, MatchPriority::HomeOi);
        assert_eq!(res.reason, MatchReason::HomeOi(0));
        assert_eq!(res.matched_oi, Some(home_oi));
    }

    #[test]
    fn realm_eap_filter_and_domain_boundary() {
        let profile = PasspointProfile {
            nai_realms: &[b"example.org"],
            domains: &[b"jupiter.au"],
            required_eap_methods: &[23], // EAP-AKA only
            ..PasspointProfile::default()
        };

        let mut buf = [0u8; 128];
        // Advertises EAP-TTLS (21), not EAP-AKA (23)
        let n = encode_nai_realm_list(&[(0, b"example.org", &[21])], &mut buf).unwrap();
        assert_eq!(match_profile(&profile, &buf[..n], None), None);

        // Domain boundary prevents false match on eviljupiter.au
        assert_eq!(match_domain(b"eviljupiter.au", b"jupiter.au"), None);
        assert_eq!(match_domain(b"ap.jupiter.au", b"jupiter.au"), Some(false));
        assert_eq!(match_domain(b"JUPITER.AU", b"jupiter.au"), Some(true));

        // 2-digit MNC 01 != 3-digit MNC 001
        let p2 = Plmn {
            mcc: 505,
            mnc: 1,
            mnc_digits: 2,
        };
        let p3 = Plmn {
            mcc: 505,
            mnc: 1,
            mnc_digits: 3,
        };
        assert!(!p2.matches(&p3));
    }

    #[test]
    fn skips_malformed_element_and_continues_matching() {
        let home_oi: &[u8] = &[0x5A, 0x03, 0xBA];
        let profile = PasspointProfile {
            home_ois: &[home_oi],
            ..PasspointProfile::default()
        };

        // Prepend a valid element followed by a truncated trailing element to ensure
        // `match_profile` does not abort on `Err(_)`.
        let mut buf = [0u8; 64];
        let len = encode_roaming_consortium(&[home_oi], &mut buf).unwrap();
        // Append a malformed truncated element header (2 bytes instead of 4).
        buf[len] = 0x01;
        buf[len + 1] = 0x02;

        let res = match_profile(&profile, &buf[..len + 2], None).unwrap();
        assert_eq!(res.priority, MatchPriority::HomeOi);
        assert_eq!(res.matched_oi, Some(home_oi));
    }
}
