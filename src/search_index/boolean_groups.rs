// SPDX-License-Identifier: Apache-2.0
//! Complete inclusive timestamp proofs. Missing keys are unrestricted; empty
//! ranges prove absence. Every budget overflow widens, never truncates a proof.
use super::*;
use libwildcard::puffin::rowgroup::PlanBudget;
use std::collections::{BTreeMap, BTreeSet};

type Ranges = Vec<(i64, i64)>;
type Proofs = BTreeMap<String, Ranges>;

fn normalize(mut ranges: Ranges) -> Ranges {
    ranges.sort_unstable();
    let mut merged: Ranges = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }
    merged
}

fn intersection(left: &[(i64, i64)], right: &[(i64, i64)]) -> Ranges {
    let (mut a, mut b) = (0, 0);
    let mut result = Vec::new();
    while a < left.len() && b < right.len() {
        let lo = left[a].0.max(right[b].0);
        let hi = left[a].1.min(right[b].1);
        if lo <= hi {
            result.push((lo, hi));
        }
        if left[a].1 < right[b].1 {
            a += 1;
        } else {
            b += 1;
        }
    }
    normalize(result)
}

fn bounded(proofs: Proofs) -> Proofs {
    let limits = PlanBudget::default();
    if proofs.len() > segment_limits::MAX_FILES
        || proofs.values().filter(|ranges| !ranges.is_empty()).count() > limits.files
        || proofs.keys().map(String::len).sum::<usize>() > limits.path_bytes
        || proofs.values().map(Vec::len).sum::<usize>() > limits.ranges
    {
        Proofs::new()
    } else {
        proofs
    }
}

fn combine(mut left: Proofs, right: Proofs, is_and: bool) -> Proofs {
    if is_and {
        for (path, ranges) in right {
            left.entry(path)
                .and_modify(|previous| *previous = intersection(previous, &ranges))
                .or_insert(ranges);
        }
    } else {
        left.retain(|path, ranges| {
            if let Some(other) = right.get(path) {
                ranges.extend_from_slice(other);
                *ranges = normalize(std::mem::take(ranges));
                true
            } else {
                false
            }
        });
    }
    bounded(left)
}

fn prove(condition: &wildcard::NecessaryPatterns, index: &SearchIndex) -> Result<Proofs> {
    use wildcard::NecessaryPatterns::*;
    Ok(match condition {
        Unrestricted => Proofs::new(),
        And(a, b) => combine(prove(a, index)?, prove(b, index)?, true),
        Or(a, b) => combine(prove(a, index)?, prove(b, index)?, false),
        Pattern(kind, pattern, view) => {
            let Some(groups) = &index.groups else {
                return Ok(Proofs::new());
            };
            let plan = groups
                .plan(
                    groups.binding(),
                    *kind,
                    pattern,
                    *view,
                    PlanBudget::default(),
                )
                .map_err(|source| Unsupported::RowGroupPlan { source })?;
            if plan.full_scan {
                return Ok(Proofs::new());
            }
            let proofs = plan
                .files
                .into_iter()
                .filter_map(|file| file.ranges.map(|ranges| (file.path, ranges)))
                .collect();
            bounded(proofs)
        }
    })
}

// Ranges are normalized and inclusive. Looking up the first range whose end
// reaches this group also preserves gaps, without arithmetic on signed bounds.
fn excludes_group(ranges: &[(i64, i64)], bounds: (i64, i64)) -> bool {
    let i = ranges.partition_point(|&(_, hi)| hi < bounds.0);
    ranges.get(i).is_none_or(|&(lo, _)| lo > bounds.1)
}

fn retain_useful(proofs: &mut Proofs, index: &SearchIndex) {
    let mut useful = BTreeSet::new();
    if let Some(groups) = &index.groups {
        for group in groups.groups() {
            let Some(bounds) = group.bounds else { continue };
            let Some(file) = groups.files().get(group.file as usize) else {
                continue;
            };
            if let Some(ranges) = proofs.get(&file.path)
                && !ranges.is_empty()
                && excludes_group(ranges, bounds)
            {
                useful.insert(file.path.as_str());
            }
        }
    }
    // Dropping a proof widens to the existing file-level plan. Unknown bounds
    // cannot establish savings; empty proofs still prove whole-file absence.
    // This policy may forgo page/row-filter gains when all groups overlap.
    proofs.retain(|path, ranges| ranges.is_empty() || useful.contains(path.as_str()));
}

// Spend budgets only on complete final per-file proofs. Omitted files remain
// outside the guarded/excluded lists and are read by the existing fallback.
fn select_complete(proofs: &mut Proofs, incoming: Proofs, used: &mut (usize, usize)) {
    let limits = PlanBudget::default();
    for (path, ranges) in incoming {
        if proofs.contains_key(&path) {
            continue;
        } // stronger file exclusion
        if !ranges.is_empty() {
            if used.0 == limits.files || used.1 + ranges.len() > limits.ranges {
                continue;
            }
            used.0 += 1;
            used.1 += ranges.len();
        }
        proofs.insert(path, ranges);
    }
}

pub(super) fn plan(index: &SearchIndex, query: &Query) -> Result<Proofs> {
    let condition = wildcard::necessary_file_patterns(query);
    let mut proofs: Proofs = file_exclusions(index, query)?
        .into_iter()
        .map(|path| (path, Vec::new()))
        .collect();
    let mut used = (0, 0);
    for segment in index.all_segments() {
        // Complete AND/OR combination within this segment before global choice.
        // Segments have disjoint inventories; budgets must not erase all earlier
        // proofs merely because a later segment adds more files.
        let mut local = prove(&condition, segment)?;
        retain_useful(&mut local, segment);
        select_complete(&mut proofs, local, &mut used);
    }
    // Preserve the existing aggregate path and emitted-range envelopes. Empty
    // exclusions use the bounded inventory, not nonempty guard slots.
    Ok(bounded(proofs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected(proofs: &Proofs, path: &str, tick: i64) -> bool {
        proofs
            .get(path)
            .is_none_or(|ranges| ranges.iter().any(|&(lo, hi)| lo <= tick && tick <= hi))
    }

    #[test]
    fn group_exclusion_preserves_inclusive_endpoints_and_range_gaps() {
        let ranges = [(i64::MIN, -10), (0, 10), (20, i64::MAX)];
        for bounds in [
            (i64::MIN, i64::MIN),
            (-10, -10),
            (-10, 0),
            (10, 20),
            (i64::MAX, i64::MAX),
        ] {
            assert!(!excludes_group(&ranges, bounds));
        }
        for bounds in [(-9, -1), (11, 19)] {
            assert!(excludes_group(&ranges, bounds));
        }
    }

    #[test]
    fn interval_endpoints_unknown_paths_and_whole_proof_budgets() {
        assert_eq!(
            normalize(vec![
                (i64::MAX, i64::MAX),
                (i64::MIN, i64::MIN),
                (0, 1),
                (2, 3)
            ]),
            vec![(i64::MIN, i64::MIN), (0, 3), (i64::MAX, i64::MAX)]
        );
        assert_eq!(intersection(&[(0, 10)], &[(10, 20)]), vec![(10, 10)]);
        assert_eq!(intersection(&[(0, 9)], &[(10, 20)]), vec![]);
        let one = Proofs::from([("a".into(), vec![(1, 2)])]);
        assert!(combine(one.clone(), Proofs::new(), false).is_empty());
        assert_eq!(combine(one.clone(), Proofs::new(), true), one);
        let too_many = Proofs::from([("a".into(), (0..129).map(|n| (n * 3, n * 3)).collect())]);
        assert!(bounded(too_many).is_empty());
        let too_many_files = (0..32).map(|n| (n.to_string(), vec![(0, 1)])).collect();
        assert!(bounded(too_many_files).is_empty());
        let too_long = Proofs::from([("a".repeat(PlanBudget::default().path_bytes + 1), vec![])]);
        assert!(bounded(too_long).is_empty());
    }

    #[test]
    fn complete_file_selection_only_widens_and_empty_proofs_do_not_spend_slots() {
        for offset in 0..64 {
            let mut all = Proofs::new();
            let mut selected_proofs = Proofs::new();
            let mut used = (0, 0);
            for segment in 0..4 {
                let mut incoming = Proofs::new();
                for i in segment * 16..(segment + 1) * 16 {
                    let ranges: Ranges =
                        (0..(i + offset) % 7).map(|n| (n * 3, n * 3 + 1)).collect();
                    incoming.insert(format!("{i:03}"), ranges);
                }
                all.extend(incoming.clone());
                select_complete(&mut selected_proofs, incoming, &mut used);
            }
            assert!(used.0 <= 31 && used.1 <= 128);
            for (path, ranges) in &all {
                if ranges.is_empty() {
                    assert_eq!(selected_proofs.get(path), Some(ranges));
                }
                if let Some(kept) = selected_proofs.get(path) {
                    assert_eq!(kept, ranges);
                }
                for tick in -1..22 {
                    assert!(!selected(&all, path, tick) || selected(&selected_proofs, path, tick));
                }
            }
        }
        let exclusions: Proofs = (0..1024).map(|n| (n.to_string(), vec![])).collect();
        assert_eq!(bounded(exclusions).len(), 1024);
        let overflow = (0..1025).map(|n| (n.to_string(), vec![])).collect();
        assert!(bounded(overflow).is_empty());
    }

    #[test]
    fn seeded_boolean_interval_proofs_never_drop_a_possible_tick() {
        fn next(seed: &mut u64) -> u64 {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        }
        let mut seed = 0x177b004_u64;
        for _ in 0..512 {
            let mut plans = Vec::new();
            for _ in 0..4 {
                let mut plan = Proofs::new();
                for path in ["a", "b", "c"] {
                    if !next(&mut seed).is_multiple_of(3) {
                        let mut ranges = Vec::new();
                        for _ in 0..next(&mut seed) % 5 {
                            let a = (next(&mut seed) % 21) as i64 - 10;
                            let b = (next(&mut seed) % 21) as i64 - 10;
                            ranges.push((a.min(b), a.max(b)));
                        }
                        plan.insert(path.into(), normalize(ranges));
                    }
                }
                plans.push(plan);
            }
            let operators = [
                next(&mut seed).is_multiple_of(2),
                next(&mut seed).is_multiple_of(2),
                next(&mut seed).is_multiple_of(2),
            ];
            let result = combine(
                combine(plans[0].clone(), plans[1].clone(), operators[0]),
                combine(plans[2].clone(), plans[3].clone(), operators[1]),
                operators[2],
            );
            let op = |a, b, is_and| if is_and { a && b } else { a || b };
            for path in ["a", "b", "c", "unknown"] {
                for tick in -12..=12 {
                    let values: Vec<_> = plans.iter().map(|p| selected(p, path, tick)).collect();
                    let expected = op(
                        op(values[0], values[1], operators[0]),
                        op(values[2], values[3], operators[1]),
                        operators[2],
                    );
                    assert!(
                        !expected || selected(&result, path, tick),
                        "seed={seed}, path={path}, tick={tick}"
                    );
                }
            }
        }
    }
}
