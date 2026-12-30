#[cfg(not(target_arch = "wasm32"))]
use crate::arena::EdgeSrc;
use crate::arena::ObjRef;
#[cfg(not(target_arch = "wasm32"))]
use crate::oracle::BadReachableRef;

/// Audit record written when the collector reclaims or evacuates a slot.
/// Read solely by `FaultClassifier` *after* `SafetyOracle` flags a `BadReachableRef`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotAuditEvent {
    SweptByMajor {
        target: ObjRef,
        alloc_seq: u32,
        step: u32,
        cycle: u32,
    },
    ReclaimedNursery {
        target: ObjRef,
        alloc_seq: u32,
        step: u32,
    },
    PromotedNursery {
        old_target: ObjRef,
        promoted_to: ObjRef,
        alloc_seq: u32,
        step: u32,
    },
}

/// Post-detection pedagogical fault label explaining why a reachable reference became invalid.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifiedFault {
    SweptLiveObject {
        target: ObjRef,
        alloc_seq: u32,
        freed_at_step: u32,
        bad_edge_src: EdgeSrc,
        witness_path: Vec<EdgeSrc>,
    },
    StaleUnforwardedRef {
        bad_edge_src: EdgeSrc,
        old_target: ObjRef,
        promoted_to: ObjRef,
        alloc_seq: u32,
        promoted_at_step: u32,
        witness_path: Vec<EdgeSrc>,
    },
    UntrackedInvalidReference {
        bad_edge_src: EdgeSrc,
        target: ObjRef,
        witness_path: Vec<EdgeSrc>,
    },
}

#[cfg(not(target_arch = "wasm32"))]
impl ClassifiedFault {
    pub fn target_identity(&self) -> ObjRef {
        match self {
            Self::SweptLiveObject { target, .. } => *target,
            Self::StaleUnforwardedRef { old_target, .. } => *old_target,
            Self::UntrackedInvalidReference { target, .. } => *target,
        }
    }
}

/// Post-detection fault classifier separated strictly from `SafetyOracle`.
#[cfg(not(target_arch = "wasm32"))]
pub struct FaultClassifier;

#[cfg(not(target_arch = "wasm32"))]
impl FaultClassifier {
    pub fn classify(
        bad_refs: &[BadReachableRef],
        audit_log: &[SlotAuditEvent],
    ) -> Vec<ClassifiedFault> {
        let mut out = Vec::with_capacity(bad_refs.len());
        for bad in bad_refs {
            let mut matched = None;
            for event in audit_log.iter().rev() {
                match *event {
                    SlotAuditEvent::SweptByMajor {
                        target,
                        alloc_seq,
                        step,
                        ..
                    } if target == bad.target => {
                        matched = Some(ClassifiedFault::SweptLiveObject {
                            target,
                            alloc_seq,
                            freed_at_step: step,
                            bad_edge_src: bad.bad_edge_src,
                            witness_path: bad.witness_path.clone(),
                        });
                        break;
                    }
                    SlotAuditEvent::ReclaimedNursery {
                        target,
                        alloc_seq,
                        step,
                    } if target == bad.target => {
                        matched = Some(ClassifiedFault::SweptLiveObject {
                            target,
                            alloc_seq,
                            freed_at_step: step,
                            bad_edge_src: bad.bad_edge_src,
                            witness_path: bad.witness_path.clone(),
                        });
                        break;
                    }
                    SlotAuditEvent::PromotedNursery {
                        old_target,
                        promoted_to,
                        alloc_seq,
                        step,
                    } if old_target == bad.target => {
                        matched = Some(ClassifiedFault::StaleUnforwardedRef {
                            bad_edge_src: bad.bad_edge_src,
                            old_target,
                            promoted_to,
                            alloc_seq,
                            promoted_at_step: step,
                            witness_path: bad.witness_path.clone(),
                        });
                        break;
                    }
                    _ => {}
                }
            }
            out.push(
                matched.unwrap_or_else(|| ClassifiedFault::UntrackedInvalidReference {
                    bad_edge_src: bad.bad_edge_src,
                    target: bad.target,
                    witness_path: bad.witness_path.clone(),
                }),
            );
        }
        out
    }
}
