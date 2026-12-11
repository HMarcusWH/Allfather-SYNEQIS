use crate::verify::{array, decoded, field, native_ref};
use crate::{ApiC9CB5F1064A2, VerifierV1};
use syneqis_wire::{Check, Coverage, ExpectedSet, FrozenPackage, NativeRef, Outcome, Status};

fn contains(list: &[NativeRef], identity: &NativeRef) -> bool {
    list.iter().any(|existing| existing.same_identity(identity))
}

impl ApiC9CB5F1064A2 for VerifierV1 {
    fn compare_expected(expected: &ExpectedSet, package: &FrozenPackage, checks: &[Check]) -> Outcome<Coverage> {
        let value = decoded(expected)?;
        let mut coverage = Coverage { expected: Vec::new(), present: Vec::new(), missing: Vec::new(), withheld: Vec::new(), unexpected: Vec::new(), unresolved: Vec::new() };
        for case in array(field(&value, "case_specs")?)? {
            for identity in array(field(case, "required_event_refs")?)? {
                let checked_identity = native_ref(identity)?;
                if contains(&coverage.expected, &checked_identity) {
                    continue;
                }
                if package.members().iter().any(|member| member.identity().same_identity(&checked_identity)) {
                    coverage.present.push(native_ref(identity)?);
                } else {
                    let explicit = checks.iter().find(|check| {
                        check.gap.as_ref().and_then(|gap| gap.reference.as_ref()).is_some_and(|target| target.same_identity(&checked_identity))
                    });
                    match explicit.and_then(|check| check.gap.as_ref().map(|gap| (&check.status, gap.code.as_str()))) {
                        Some((_, "WITHHELD")) => coverage.withheld.push(native_ref(identity)?),
                        Some((Status::Unverified, _)) => coverage.unresolved.push(native_ref(identity)?),
                        _ => coverage.missing.push(native_ref(identity)?),
                    }
                }
                coverage.expected.push(checked_identity);
            }
        }
        for member in package.members() {
            if !contains(&coverage.expected, member.identity()) && !contains(&coverage.unexpected, member.identity()) {
                coverage.unexpected.push(native_ref(&decoded(member.identity())?)?);
            }
        }
        Ok(coverage)
    }
}
