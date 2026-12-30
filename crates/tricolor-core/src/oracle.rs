use std::collections::{BTreeSet, VecDeque};

use crate::arena::{
    EdgeSrc, ObjRef, PureHeapView, PureSlotState, NUM_FIBER_REGS, NUM_GLOBALS, NUM_OBJECT_FIELDS,
};

/// Witness of a reachable reference targeting either a `Free` slot or an `Occupied` slot
/// with a mismatched per-slot epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadReachableRef {
    pub witness_path: Vec<EdgeSrc>,
    pub bad_edge_src: EdgeSrc,
    pub target: ObjRef,
}

/// Collector-blind step reachability verdict derived exclusively from `PureHeapView`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleReport {
    pub live_valid: BTreeSet<ObjRef>,
    pub bad_reachable_refs: Vec<BadReachableRef>,
}

impl OracleReport {
    pub fn is_safe(&self) -> bool {
        self.bad_reachable_refs.is_empty()
    }

    pub fn has_bad_ref_to(&self, target: ObjRef) -> bool {
        self.bad_reachable_refs.iter().any(|b| b.target == target)
    }
}

type BfsVisitEntry = (ObjRef, Vec<EdgeSrc>, [Option<ObjRef>; NUM_OBJECT_FIELDS]);

/// Type-isolated safety oracle. By module signature and imports, `SafetyOracle` cannot
/// inspect tri-color bits, mark worklists, root colors, card tables, or forwarding state.
pub struct SafetyOracle;

impl SafetyOracle {
    pub fn check_step_safety(view: &PureHeapView<'_>) -> OracleReport {
        let mut live_valid = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut bad_reachable_refs = Vec::new();
        let mut queue: VecDeque<BfsVisitEntry> = VecDeque::new();

        for (g_idx, maybe_ref) in view.globals.iter().enumerate().take(NUM_GLOBALS) {
            if let Some(target) = *maybe_ref {
                let src = EdgeSrc::Global(g_idx as u8);
                Self::visit_edge(
                    view,
                    src,
                    vec![src],
                    target,
                    &mut live_valid,
                    &mut visited,
                    &mut bad_reachable_refs,
                    &mut queue,
                );
            }
        }

        let fiber_limit = usize::from(view.active_fibers).min(view.fiber_regs.len());
        for (f_idx, regs) in view.fiber_regs.iter().enumerate().take(fiber_limit) {
            for (r_idx, maybe_ref) in regs.iter().enumerate().take(NUM_FIBER_REGS) {
                if let Some(target) = *maybe_ref {
                    let src = EdgeSrc::FiberReg {
                        fiber: f_idx as u8,
                        reg: r_idx as u8,
                    };
                    Self::visit_edge(
                        view,
                        src,
                        vec![src],
                        target,
                        &mut live_valid,
                        &mut visited,
                        &mut bad_reachable_refs,
                        &mut queue,
                    );
                }
            }
        }

        while let Some((obj, path_to_obj, fields)) = queue.pop_front() {
            for (k_idx, maybe_target) in fields.iter().enumerate().take(NUM_OBJECT_FIELDS) {
                if let Some(target) = *maybe_target {
                    let src = EdgeSrc::HeapField {
                        obj,
                        field: k_idx as u8,
                    };
                    let mut next_path = path_to_obj.clone();
                    next_path.push(src);
                    Self::visit_edge(
                        view,
                        src,
                        next_path,
                        target,
                        &mut live_valid,
                        &mut visited,
                        &mut bad_reachable_refs,
                        &mut queue,
                    );
                }
            }
        }

        OracleReport {
            live_valid,
            bad_reachable_refs,
        }
    }

    /// Strictly observational pre-sweep check evaluated on `PureHeapView(t - 1)`.
    /// Returns `Some((slot, epoch))` when `slot` is occupied and reachable prior to
    /// `SweepSlot(slot)`. Callers never use this result to alter or skip `SweepSlot`.
    pub fn observational_pre_sweep_live(
        view_before_sweep: &PureHeapView<'_>,
        slot: u16,
    ) -> Option<ObjRef> {
        let idx = usize::from(slot);
        let PureSlotState::Occupied { epoch, .. } = *view_before_sweep.slots.get(idx)? else {
            return None;
        };
        let candidate = ObjRef { slot, epoch };
        let report = Self::check_step_safety(view_before_sweep);
        if report.live_valid.contains(&candidate) {
            Some(candidate)
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_edge(
        view: &PureHeapView<'_>,
        edge_src: EdgeSrc,
        witness_path: Vec<EdgeSrc>,
        target: ObjRef,
        live_valid: &mut BTreeSet<ObjRef>,
        visited: &mut BTreeSet<ObjRef>,
        bad_reachable_refs: &mut Vec<BadReachableRef>,
        queue: &mut VecDeque<BfsVisitEntry>,
    ) {
        let slot_idx = usize::from(target.slot);
        match view.slots.get(slot_idx) {
            Some(PureSlotState::Occupied { epoch, fields, .. }) if *epoch == target.epoch => {
                live_valid.insert(target);
                if visited.insert(target) {
                    queue.push_back((target, witness_path, *fields));
                }
            }
            _ => {
                bad_reachable_refs.push(BadReachableRef {
                    witness_path,
                    bad_edge_src: edge_src,
                    target,
                });
            }
        }
    }
}
