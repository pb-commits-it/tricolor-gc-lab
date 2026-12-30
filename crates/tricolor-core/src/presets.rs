#[cfg(not(target_arch = "wasm32"))]
use crate::arena::{
    AllocMarkColor, GenerationalConfig, InitialSlotSpec, ObjRef, MAX_FIBERS_CAPACITY,
    NUM_FIBER_REGS, NUM_GLOBALS,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::counterfactual::{ActorSlot, ScheduleTape};
use crate::policy::WitnessId;
#[cfg(not(target_arch = "wasm32"))]
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
#[cfg(not(target_arch = "wasm32"))]
use crate::vm::LegalMutatorOp;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresetId {
    LostObjectUaf,
    FloatingGarbageSatbVsIu,
    StackHideDropYuasa,
    StackHideDropDijkstra,
    StackHideDropDijkstraRescan,
    NurseryCardDropSoleRef,
    NurseryCardDropSoleRefSound,
    NurseryCardUnforwardedAlias,
    NurseryCardUnforwardedAliasSound,
    NurseryDeferCapacityNepotism,
    NurseryCapacityAbort,
    SafepointTtspLoop,
    SafepointTtspPolled,
    CyclicGarbageEpochAba,
    ConcurrentSweepAlloc,
    MidSweepTransientDrop,
    AllocWhiteIntoBlackHeap,
    AllocWhiteStackOnly,
    MarkTermAbortStw,
}

impl PresetId {
    pub const ALL: [Self; 19] = [
        Self::LostObjectUaf,
        Self::FloatingGarbageSatbVsIu,
        Self::StackHideDropYuasa,
        Self::StackHideDropDijkstra,
        Self::StackHideDropDijkstraRescan,
        Self::NurseryCardDropSoleRef,
        Self::NurseryCardDropSoleRefSound,
        Self::NurseryCardUnforwardedAlias,
        Self::NurseryCardUnforwardedAliasSound,
        Self::NurseryDeferCapacityNepotism,
        Self::NurseryCapacityAbort,
        Self::SafepointTtspLoop,
        Self::SafepointTtspPolled,
        Self::CyclicGarbageEpochAba,
        Self::ConcurrentSweepAlloc,
        Self::MidSweepTransientDrop,
        Self::AllocWhiteIntoBlackHeap,
        Self::AllocWhiteStackOnly,
        Self::MarkTermAbortStw,
    ];

    pub fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "lost-object-uaf" | "T1" | "F1" => Some(Self::LostObjectUaf),
            "floating-garbage-satb-vs-iu" | "T2" | "F2" => Some(Self::FloatingGarbageSatbVsIu),
            "stack-hide-drop-yuasa" | "T3a" | "F3a" => Some(Self::StackHideDropYuasa),
            "stack-hide-drop-dijkstra" | "T3b" | "F3b" => Some(Self::StackHideDropDijkstra),
            "stack-hide-drop-dijkstra-rescan" | "F3c" => Some(Self::StackHideDropDijkstraRescan),
            "nursery-card-drop-sole-ref" | "T4" | "F4a" => Some(Self::NurseryCardDropSoleRef),
            "nursery-card-table"
            | "nursery-card-drop-sole-ref-sound"
            | "T4-sound"
            | "F4a-sound" => Some(Self::NurseryCardDropSoleRefSound),
            "nursery-card-unforwarded-alias" | "F4b" => Some(Self::NurseryCardUnforwardedAlias),
            "nursery-card-unforwarded-alias-sound" | "F4b-sound" => {
                Some(Self::NurseryCardUnforwardedAliasSound)
            }
            "nursery-defer-capacity-nepotism" | "F4c" => Some(Self::NurseryDeferCapacityNepotism),
            "nursery-capacity-abort" | "F4c-capacity" => Some(Self::NurseryCapacityAbort),
            "safepoint-ttsp-loop" | "T5" | "F5" => Some(Self::SafepointTtspLoop),
            "safepoint-ttsp-polled" | "T5-polled" => Some(Self::SafepointTtspPolled),
            "cyclic-garbage-epoch-aba" | "F6" => Some(Self::CyclicGarbageEpochAba),
            "concurrent-sweep-alloc" | "F7" => Some(Self::ConcurrentSweepAlloc),
            "mid-sweep-transient-drop" | "F9" => Some(Self::MidSweepTransientDrop),
            "alloc-white-into-black-heap" | "F10a" => Some(Self::AllocWhiteIntoBlackHeap),
            "alloc-white-stack-only" | "F10b" => Some(Self::AllocWhiteStackOnly),
            "mark-term-abort-stw" | "F12" => Some(Self::MarkTermAbortStw),
            _ => None,
        }
    }

    pub const fn as_slug(self) -> &'static str {
        match self {
            Self::LostObjectUaf => "lost-object-uaf",
            Self::FloatingGarbageSatbVsIu => "floating-garbage-satb-vs-iu",
            Self::StackHideDropYuasa => "stack-hide-drop-yuasa",
            Self::StackHideDropDijkstra => "stack-hide-drop-dijkstra",
            Self::StackHideDropDijkstraRescan => "stack-hide-drop-dijkstra-rescan",
            Self::NurseryCardDropSoleRef => "nursery-card-drop-sole-ref",
            Self::NurseryCardDropSoleRefSound => "nursery-card-table",
            Self::NurseryCardUnforwardedAlias => "nursery-card-unforwarded-alias",
            Self::NurseryCardUnforwardedAliasSound => "nursery-card-unforwarded-alias-sound",
            Self::NurseryDeferCapacityNepotism => "nursery-defer-capacity-nepotism",
            Self::NurseryCapacityAbort => "nursery-capacity-abort",
            Self::SafepointTtspLoop => "safepoint-ttsp-loop",
            Self::SafepointTtspPolled => "safepoint-ttsp-polled",
            Self::CyclicGarbageEpochAba => "cyclic-garbage-epoch-aba",
            Self::ConcurrentSweepAlloc => "concurrent-sweep-alloc",
            Self::MidSweepTransientDrop => "mid-sweep-transient-drop",
            Self::AllocWhiteIntoBlackHeap => "alloc-white-into-black-heap",
            Self::AllocWhiteStackOnly => "alloc-white-stack-only",
            Self::MarkTermAbortStw => "mark-term-abort-stw",
        }
    }

    pub const fn for_witness(witness: WitnessId) -> Self {
        match witness {
            WitnessId::F1 => Self::LostObjectUaf,
            WitnessId::F3a => Self::StackHideDropYuasa,
            WitnessId::F3b => Self::StackHideDropDijkstra,
            WitnessId::F3c => Self::StackHideDropDijkstraRescan,
            WitnessId::F10a => Self::AllocWhiteIntoBlackHeap,
            WitnessId::F10b => Self::AllocWhiteStackOnly,
        }
    }
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::LostObjectUaf => 0,
            Self::FloatingGarbageSatbVsIu => 1,
            Self::StackHideDropYuasa => 2,
            Self::StackHideDropDijkstra => 3,
            Self::StackHideDropDijkstraRescan => 4,
            Self::NurseryCardDropSoleRef => 5,
            Self::NurseryCardDropSoleRefSound => 6,
            Self::NurseryCardUnforwardedAlias => 7,
            Self::NurseryCardUnforwardedAliasSound => 8,
            Self::NurseryDeferCapacityNepotism => 9,
            Self::NurseryCapacityAbort => 10,
            Self::SafepointTtspLoop => 11,
            Self::SafepointTtspPolled => 12,
            Self::CyclicGarbageEpochAba => 13,
            Self::ConcurrentSweepAlloc => 14,
            Self::MidSweepTransientDrop => 15,
            Self::AllocWhiteIntoBlackHeap => 16,
            Self::AllocWhiteStackOnly => 17,
            Self::MarkTermAbortStw => 18,
        }
    }

    pub const fn from_u16(v: u16) -> Option<Self> {
        if (v as usize) < Self::ALL.len() {
            Some(Self::ALL[v as usize])
        } else {
            None
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_presets {
    use super::*;

    #[derive(Clone, Debug)]
    pub struct PresetSpec {
        pub id: PresetId,
        pub default_policy: CollectorPolicy,
        pub tape: ScheduleTape,
    }

    pub fn build_preset(id: PresetId) -> PresetSpec {
        match id {
            PresetId::LostObjectUaf => build_t1_lost_object_uaf(),
            PresetId::FloatingGarbageSatbVsIu => build_t2_floating_garbage(),
            PresetId::StackHideDropYuasa => build_t3a_stack_hide_yuasa(),
            PresetId::StackHideDropDijkstra => build_t3b_stack_hide_dijkstra(false),
            PresetId::StackHideDropDijkstraRescan => build_t3b_stack_hide_dijkstra(true),
            PresetId::NurseryCardDropSoleRef => build_t4_nursery_card(true, false),
            PresetId::NurseryCardDropSoleRefSound => build_t4_nursery_card(true, true),
            PresetId::NurseryCardUnforwardedAlias => build_t4_nursery_card(false, false),
            PresetId::NurseryCardUnforwardedAliasSound => build_t4_nursery_card(false, true),
            PresetId::NurseryDeferCapacityNepotism => build_f4c_defer_and_nepotism(),
            PresetId::NurseryCapacityAbort => build_f4c_capacity_abort(),
            PresetId::SafepointTtspLoop => build_t5_safepoint_ttsp_loop(),
            PresetId::SafepointTtspPolled => build_t5_safepoint_ttsp_polled(),
            PresetId::CyclicGarbageEpochAba => build_f6_cyclic_aba(),
            PresetId::ConcurrentSweepAlloc => build_f7_concurrent_sweep_alloc(),
            PresetId::MidSweepTransientDrop => build_f9_mid_sweep_transient_drop(),
            PresetId::AllocWhiteIntoBlackHeap => build_f10a_alloc_white_into_black(),
            PresetId::AllocWhiteStackOnly => build_f10b_alloc_white_stack_only(),
            PresetId::MarkTermAbortStw => build_f12_mark_term_abort_stw(),
        }
    }

    const fn r(slot: u16, epoch: u32) -> ObjRef {
        ObjRef { slot, epoch }
    }

    /// Trace `T1` (`F1`): 4 slots (`A=0, B=1, C=2, Free=3`), `G0->A, G1->B->C`, 1 fiber `M0`.
    pub fn build_t1_lost_object_uaf() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));
        globals[1] = Some(r(1, 1));

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 0,
                global_idx: 0,
            },
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 1,
                global_idx: 1,
            },
            LegalMutatorOp::LoadField {
                fiber: 0,
                dst_reg: 2,
                obj_reg: 1,
                field_idx: 0,
            },
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 0,
                field_idx: 0,
                val_reg: Some(2),
            },
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 1,
                field_idx: 0,
                val_reg: None,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 2,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::LoadField {
                fiber: 0,
                dst_reg: 2,
                obj_reg: 0,
                field_idx: 0,
            },
            LegalMutatorOp::LoadField {
                fiber: 0,
                dst_reg: 3,
                obj_reg: 2,
                field_idx: 0,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 2,
            },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        let actor_slots = vec![
            C, m, C, C, C, m, m, m, m, m, m, C, C, m, C, C, C, C, C, m, m,
        ];

        PresetSpec {
            id: PresetId::LostObjectUaf,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 4,
                active_fibers: 1,
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 0,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 0,
                        fields: [None, None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 1,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 1,
                        fields: [Some(r(2, 1)), None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 2,
                        epoch: 1,
                        alloc_seq: 2,
                        label_id: 2,
                        fields: [None, None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Trace `T2` (`F2`): 5 slots (`A=0, B=1, D=2`, `3..4 Free`), `G0->A->B->D`, alloc `E`.
    pub fn build_t2_floating_garbage() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 0,
                label_id: 4,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 0,
            },
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 1,
                global_idx: 0,
            },
            LegalMutatorOp::LoadField {
                fiber: 0,
                dst_reg: 2,
                obj_reg: 1,
                field_idx: 0,
            },
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 2,
                field_idx: 0,
                val_reg: None,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 1,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 2,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        // Native SATB (`YuasaDelete, Atomic, rescan=false, Black`) schedule (`t=1..22`).
        let actor_slots = vec![
            C, m, C, C, C, m, m, m, m, m, m, m, m, C, C, C, C, C, C, C, C, C,
        ];

        PresetSpec {
            id: PresetId::FloatingGarbageSatbVsIu,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::YuasaDelete,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 5,
                active_fibers: 1,
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 0,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 0,
                        fields: [Some(r(1, 1)), None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 1,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 1,
                        fields: [Some(r(2, 1)), None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 2,
                        epoch: 1,
                        alloc_seq: 2,
                        label_id: 3,
                        fields: [None, None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Trace `T3a` (`F3a`): 3 slots `A, B, C`, `G0->A, G1->B->C`, 1 fiber `M0`.
    /// Witness for all 4 `(DijkstraInsert, *, false, *)` cells.
    pub fn build_t3a_stack_hide_yuasa() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));
        globals[1] = Some(r(1, 1));

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 0,
                global_idx: 1,
            },
            LegalMutatorOp::LoadField {
                fiber: 0,
                dst_reg: 1,
                obj_reg: 0,
                field_idx: 0,
            },
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 0,
                field_idx: 0,
                val_reg: None,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 0,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        let actor_slots = vec![C, m, C, C, m, C, C, m, m, m, m, m, C, C, C, C, C, C];

        PresetSpec {
            id: PresetId::StackHideDropYuasa,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::DijkstraInsert,
                root_scan: RootScanMode::IncrementalPerFiberSafepoint,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 3,
                active_fibers: 1,
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 0,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 0,
                        fields: [None, None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 1,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 1,
                        fields: [Some(r(2, 1)), None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 2,
                        epoch: 1,
                        alloc_seq: 2,
                        label_id: 2,
                        fields: [None, None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F6`: Detached 3-node cycle (`X->Y->Z->X` in slots `1..=3`, live root `G0->R` in slot `0`),
    /// reclaimed in 1 pass, slot `1` reallocated at `epoch = 2`, plus ABA stale-epoch probe under `None`.
    pub fn build_f6_cyclic_aba() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));
        globals[1] = Some(r(1, 1));

        let m0 = vec![
            // Detach the 3-node cycle `1 -> 2 -> 3 -> 1` before collection starts.
            LegalMutatorOp::StoreGlobal {
                fiber: 0,
                global_idx: 1,
                src_reg: None,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            // After cycle 1 sweeps slots 1..=3, reallocate into slot 1 -> receives epoch 2!
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 0,
                label_id: 10,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        let actor_slots = vec![m, C, m, C, C, C, C, m, C, C, C, C, C, m, m];

        PresetSpec {
            id: PresetId::CyclicGarbageEpochAba,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 4,
                active_fibers: 1,
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 0,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 0,
                        fields: [None, None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 1,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 1,
                        fields: [Some(r(2, 1)), None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 2,
                        epoch: 1,
                        alloc_seq: 2,
                        label_id: 2,
                        fields: [Some(r(3, 1)), None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 3,
                        epoch: 1,
                        alloc_seq: 3,
                        label_id: 3,
                        fields: [Some(r(1, 1)), None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F7`: Concurrent `Sweep { cursor }` interleaved with `Alloc` at `slot < cursor` (`White`)
    /// and `slot >= cursor` (`Black`), both surviving active `Sweep` and finishing `Idle` colored `White`.
    pub fn build_f7_concurrent_sweep_alloc() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(1, 1)); // Slot 0 Free, Slot 1 Live (`A`), Slots 2..3 Free.

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            // Executed when `Sweep { cursor: 2 }` has already passed slot 0 -> allocates slot 0 (`0 < 2` -> `White`)!
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 0,
                label_id: 7,
            },
            // Next free slot is slot 2 (`2 >= 2` -> born `Black`, reset to `White` when `SweepSlot(2)` runs)!
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 1,
                label_id: 8,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        // t=1 C Req(MarkStart), t=2 M0 Poll, t=3 C ScanGlobals([1]), t=4 C ScanStacks, t=5 C PopMarkGray(1),
        // t=6 C Req(MarkTerm), t=7 M0 Poll, t=8 C MarkTermFinishStw (Sweep cursor=0),
        // t=9 C SweepSlot(0), t=10 C SweepSlot(1) -> cursor=2!
        // t=11 M0 Alloc -> slot 0 (<2, White), t=12 M0 Alloc -> slot 2 (>=2, Black),
        // t=13 C SweepSlot(2 -> resets Black to White!), t=14 C SweepSlot(3 -> Idle), t=15 M0 Poll -> Idle.
        let actor_slots = vec![C, m, C, C, C, C, m, C, C, C, m, m, C, C, m];

        PresetSpec {
            id: PresetId::ConcurrentSweepAlloc,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 4,
                active_fibers: 1,
                initial_slots: vec![InitialSlotSpec {
                    slot: 1,
                    epoch: 1,
                    alloc_seq: 0,
                    label_id: 1,
                    fields: [None, None, None, None],
                }],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F9`: `None` sweeps live `C(1,1)` at `SweepSlot(1)`, then `M0` runs `ClearReg`
    /// dropping the sole dangling reference before `SweepSlot(2)` ends `Sweep`.
    pub fn build_f9_mid_sweep_transient_drop() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1)); // B(0,1).f0 -> C(1,1); slot 2 Free.

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 0,
                global_idx: 0,
            },
            // Load White `C(1,1)` into `M0.r1` while `M0` is already `ScannedOnce`.
            LegalMutatorOp::LoadField {
                fiber: 0,
                dst_reg: 1,
                obj_reg: 0,
                field_idx: 0,
            },
            // Detach `B.f0 := null` under `None` barrier -> `C(1,1)` stays `White`, reachable ONLY via `M0.r1`!
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 0,
                field_idx: 0,
                val_reg: None,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            // Executed right AFTER `SweepSlot(1)` frees `C(1,1)` and BEFORE `SweepSlot(2)` finishes `Sweep`!
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 1,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        // t=1 C Req(MarkStart), t=2 M0 Poll, t=3 C ScanGlobals([0]), t=4 C ScanStacks,
        // t=5..7 M0 LoadGlobal, LoadField(r1=C), StoreField(B.f0=null),
        // t=8 C PopMarkGray(0), t=9 C Req(MarkTerm), t=10 M0 Poll, t=11 C MarkTermFinishStw,
        // t=12 C SweepSlot(0), t=13 C SweepSlot(1 -> catches SweptLiveObject(C(1,1))!),
        // t=14 M0 ClearReg(r1 -> drops dangling ref!), t=15 C SweepSlot(2 -> Idle), t=16 M0 Poll -> Idle.
        let actor_slots = vec![C, m, C, C, m, m, m, C, C, m, C, C, C, m, C, m];

        PresetSpec {
            id: PresetId::MidSweepTransientDrop,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 3,
                active_fibers: 1,
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 0,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 0,
                        fields: [Some(r(1, 1)), None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 1,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 2,
                        fields: [None, None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F10a`: `ScannedOnce` `M0` allocates `White` `N`, stores `A.f0 := N` into `Black` `A`,
    /// and clears `M0` registers. Witness for all 8 `(YuasaDelete | Go18HybridConditional, *, *, White)` cells.
    pub fn build_f10a_alloc_white_into_black() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1)); // `A(0,1)`; slot 1 Free for `N`.

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 0,
                global_idx: 0,
            },
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 1,
                label_id: 9,
            },
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 0,
                field_idx: 0,
                val_reg: Some(1),
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 0,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 1,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        let actor_slots = vec![C, m, C, C, C, m, m, m, m, m, m, C, m, C, C, C];

        PresetSpec {
            id: PresetId::AllocWhiteIntoBlackHeap,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::White,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 2,
                active_fibers: 1,
                initial_slots: vec![InitialSlotSpec {
                    slot: 0,
                    epoch: 1,
                    alloc_seq: 0,
                    label_id: 0,
                    fields: [None, None, None, None],
                }],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F10b`: `ScannedOnce` `M0` allocates `White` `N` in `M0.r0` with zero heap/global stores.
    /// Witness for both `(HybridUnconditional, *, false, White)` cells; rescued when `rescan = true`.
    pub fn build_f10b_alloc_white_stack_only() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 0,
                label_id: 9,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        let actor_slots = vec![C, m, C, C, C, m, m, C, m, C, C, C];

        PresetSpec {
            id: PresetId::AllocWhiteStackOnly,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::HybridUnconditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::White,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 2,
                active_fibers: 1,
                initial_slots: vec![InitialSlotSpec {
                    slot: 0,
                    epoch: 1,
                    alloc_seq: 0,
                    label_id: 0,
                    fields: [None, None, None, None],
                }],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F12`: Under `rescan = false` (`DijkstraInsert, AtomicAllStacksStw, false, White`),
    /// `ScannedOnce` `M0` allocates `White` `N` in `M0.r1`; the collector empties `mark_worklist`
    /// and issues `RequestSafepoint(MarkTerm)` (`WaitingForMarkTerm`). Before polling safepoint,
    /// `M0` stores `A.f0 := N`, shading `N` `Gray` via the insertion barrier, then parks into
    /// `MarkTermStw`. Because `rescan = false` forbids `MarkTermDrainPop`, the collector executes
    /// `MarkTermAbortStw` (`stw_collector_ops += 1`, `mark_term_aborts += 1`), returns to `Marking`
    /// to pop `N` concurrently, and completes a second `MarkTerm` handshake with zero faults.
    pub fn build_f12_mark_term_abort_stw() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));

        let m0 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 0,
                global_idx: 0,
            },
            // `M0` (already `ScannedOnce`) allocates `White` `N(1,1)` in `M0.r1`.
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 1,
                label_id: 9,
            },
            // After Collector issues `RequestSafepoint(MarkTerm)` (`WaitingForMarkTerm`),
            // `M0` stores `A.f0 := N` under `DijkstraInsert` (`rescan=false`) -> shades `N` `Gray`!
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 0,
                field_idx: 0,
                val_reg: Some(1),
            },
            // `M0` parks for `MarkTerm` -> `Phase` enters `MarkTermStw` with `mark_worklist = [N]`!
            LegalMutatorOp::PollSafepoint { fiber: 0 },
            // After `MarkTermAbortStw` unparks `M0` and `Collector` pops `N` in `Marking` and requests `MarkTerm` again:
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 1,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        // t=1 C Req(MarkStart), t=2 M0 Poll, t=3 C ScanGlobals([A]), t=4 C ScanStacks, t=5 C PopMarkGray(A) -> worklist=[],
        // t=6 M0 LoadGlobal(r0=A), t=7 M0 Alloc(r1=N White),
        // t=8 C Req(MarkTerm) -> WaitingForMarkTerm!
        // t=9 M0 StoreField(A.f0 := N) -> Dijkstra barrier shades N Gray during WaitingForMarkTerm!
        // t=10 M0 PollSafepoint -> M0 Parked(MarkTerm), Phase -> MarkTermStw!
        // t=11 C MarkTermAbortStw -> unparks M0, Phase -> Marking, stw_ops += 1, mark_term_aborts = 1!
        // t=12 C PopMarkGray(N) -> N Black, worklist = []!
        // t=13 M0 ClearReg(r1), t=14 C Req(MarkTerm), t=15 M0 PollSafepoint (Idle -> MarkTermStw),
        // t=16 C MarkTermFinishStw, t=17 C SweepSlot(0), t=18 C SweepSlot(1) -> Idle, Retained={A, N}, 0 faults!
        let actor_slots = vec![C, m, C, C, C, m, m, C, m, m, C, C, m, C, m, C, C, C];

        PresetSpec {
            id: PresetId::MarkTermAbortStw,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::DijkstraInsert,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::White,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 2,
                active_fibers: 1,
                initial_slots: vec![InitialSlotSpec {
                    slot: 0,
                    epoch: 1,
                    alloc_seq: 0,
                    label_id: 0,
                    fields: [None, None, None, None],
                }],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Trace `T3b` (`F3b` with `rescan=false`, `F3c` with `rescan=true`):
    /// 2 slots `A=(0,1), C=(1,1)`, `G0->A`, `M0` `Idle` holding `M0.r0 = A`, `M1` `Running` holding `M1.r0 = C`.
    /// Witness for `(YuasaDelete, IncrementalPerFiberSafepoint, rescan, Black)`.
    pub fn build_t3b_stack_hide_dijkstra(rescan: bool) -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));

        let mut fiber_regs = [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY];
        fiber_regs[0][0] = Some(r(0, 1));
        fiber_regs[1][0] = Some(r(1, 1));

        let m0 = Vec::new();
        let m1 = vec![
            LegalMutatorOp::PollSafepoint { fiber: 1 },
            LegalMutatorOp::LoadGlobal {
                fiber: 1,
                dst_reg: 1,
                global_idx: 0,
            },
            LegalMutatorOp::StoreField {
                fiber: 1,
                obj_reg: 1,
                field_idx: 0,
                val_reg: Some(0),
            },
            LegalMutatorOp::ClearReg {
                fiber: 1,
                dst_reg: 0,
            },
            LegalMutatorOp::ClearReg {
                fiber: 1,
                dst_reg: 1,
            },
            LegalMutatorOp::PollSafepoint { fiber: 1 },
        ];

        use ActorSlot::{Collector as C, Mutator};
        let m1_slot = Mutator { fiber: 1 };
        let mut actor_slots = vec![
            C, m1_slot, C, C, C, m1_slot, m1_slot, m1_slot, m1_slot, C, m1_slot, C, C,
        ];
        if rescan {
            actor_slots.push(C);
            actor_slots.push(C);
        }
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(C);

        PresetSpec {
            id: if rescan {
                PresetId::StackHideDropDijkstraRescan
            } else {
                PresetId::StackHideDropDijkstra
            },
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::YuasaDelete,
                root_scan: RootScanMode::IncrementalPerFiberSafepoint,
                mark_term_rescan_stacks: rescan,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 2,
                active_fibers: 2,
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 0,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 0,
                        fields: [None, None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 1,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 2,
                        fields: [None, None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: fiber_regs,
                fiber_programs: vec![m0, m1],
                actor_slots,
            },
        }
    }

    /// Trace `T5` (`F5` primary unpolled loop): `20` `ComputeStep` ops before mandatory loop-exit
    /// `PollSafepoint` (followed by a final `PollSafepoint` for `MarkTerm`),
    /// crossing `SAFEPOINT_WARN_THRESHOLD = 16` at `t = 18` (`wait_ops = 17`) and parking at `t = 22` (`ttsp = 20`).
    pub fn build_t5_safepoint_ttsp_loop() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));

        let mut m0 = Vec::with_capacity(22);
        for _ in 0..20 {
            m0.push(LegalMutatorOp::ComputeStep { fiber: 0 });
        }
        m0.push(LegalMutatorOp::PollSafepoint { fiber: 0 });
        m0.push(LegalMutatorOp::PollSafepoint { fiber: 0 });

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        let mut actor_slots = Vec::with_capacity(30);
        actor_slots.push(C);
        for _ in 0..21 {
            actor_slots.push(m);
        }
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(m);
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(C);

        PresetSpec {
            id: PresetId::SafepointTtspLoop,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 2,
                active_fibers: 1,
                initial_slots: vec![InitialSlotSpec {
                    slot: 0,
                    epoch: 1,
                    alloc_seq: 0,
                    label_id: 0,
                    fields: [None, None, None, None],
                }],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Trace `T5` polled comparison: `M0` interleaves `PollSafepoint` every `4` `ComputeStep` ops
    /// (`25` total mutator ops, `safepoint_poll_density = 5 / 25`), parking at `t = 6` (`ttsp = 4 <= 16`, `0` warnings).
    pub fn build_t5_safepoint_ttsp_polled() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(0, 1));

        let mut m0 = Vec::with_capacity(25);
        for _ in 0..5 {
            for _ in 0..4 {
                m0.push(LegalMutatorOp::ComputeStep { fiber: 0 });
            }
            m0.push(LegalMutatorOp::PollSafepoint { fiber: 0 });
        }

        use ActorSlot::{Collector as C, Mutator};
        let m = Mutator { fiber: 0 };
        let mut actor_slots = Vec::with_capacity(33);
        actor_slots.push(C);
        for _ in 0..5 {
            actor_slots.push(m);
        }
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(C);
        for _ in 0..20 {
            actor_slots.push(m);
        }
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(C);
        actor_slots.push(C);

        PresetSpec {
            id: PresetId::SafepointTtspPolled,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                generational: None,
                total_slots: 2,
                active_fibers: 1,
                initial_slots: vec![InitialSlotSpec {
                    slot: 0,
                    epoch: 1,
                    alloc_seq: 0,
                    label_id: 0,
                    fields: [None, None, None, None],
                }],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Trace `T4` (`F4a` when `clear_reg_sole_ref = true`, `F4b` when `clear_reg_sole_ref = false`):
    /// 12 slots (`4` Nursery `0..3` + `8` OldGen `4..11`, `card_shift = 2`, `promotion_age = 1`).
    pub fn build_t4_nursery_card(
        clear_reg_sole_ref: bool,
        card_barrier_enabled: bool,
    ) -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        for g in 0..5u8 {
            globals[usize::from(g)] = Some(r(4 + u16::from(g), 1));
        }

        let mut m0 = vec![
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 0,
                label_id: 24,
            }, // t=1 YoungX(0,1), alloc_seq=5
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 1,
                global_idx: 0,
            }, // t=2 OldA(4,1)
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 1,
                field_idx: 0,
                val_reg: Some(0),
            }, // t=3 OldA.f0 := YoungX
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 2,
                global_idx: 1,
            }, // t=4 OldB(5,1)
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 2,
                field_idx: 0,
                val_reg: Some(1),
            }, // t=5 OldB.f0 := OldA (Old-to-Old false sharing neighbor in Card 0)
        ];
        if clear_reg_sole_ref {
            m0.push(LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 0,
            });
        }
        m0.push(LegalMutatorOp::PollSafepoint { fiber: 0 });

        use ActorSlot::{Collector as C, CollectorRequestMinor as CM, Mutator};
        let m = Mutator { fiber: 0 };
        let mut actor_slots = vec![m, m, m, m, m];
        if clear_reg_sole_ref {
            actor_slots.push(m); // t=6 ClearReg(r0)
        }
        actor_slots.push(CM); // RequestSafepoint(MinorScavenge)
        actor_slots.push(m); // PollSafepoint -> Idle
        actor_slots.push(C); // MinorScavenge!

        let id = match (clear_reg_sole_ref, card_barrier_enabled) {
            (true, false) => PresetId::NurseryCardDropSoleRef,
            (true, true) => PresetId::NurseryCardDropSoleRefSound,
            (false, false) => PresetId::NurseryCardUnforwardedAlias,
            (false, true) => PresetId::NurseryCardUnforwardedAliasSound,
        };

        PresetSpec {
            id,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                total_slots: 12,
                active_fibers: 1,
                generational: Some(GenerationalConfig {
                    nursery_slots: 4,
                    card_shift: 2,
                    promotion_age: 1,
                    card_barrier_enabled,
                }),
                initial_slots: (0..5u16)
                    .map(|i| InitialSlotSpec {
                        slot: 4 + i,
                        epoch: 1,
                        alloc_seq: u32::from(i),
                        label_id: 10 + i,
                        fields: [None, None, None, None],
                    })
                    .collect(),
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F4c` primary: (1) dead `OldGen` object in `DIRTY` card promotes young child tagged
    /// `NEPOTISM`, (2) minor scavenge requested during active Major `Marking` sets
    /// `minor_scavenge_deferred = true` and runs only at Major `Idle`, (3) Major GC reclaims both
    /// dead `OldGen` object and nepotistic survivor!
    pub fn build_f4c_defer_and_nepotism() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(4, 1)); // LiveOld(4,1)
        globals[1] = Some(r(5, 1)); // DeadOld(5,1), detached after dirtying Card 0!

        let m0 = vec![
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 0,
                label_id: 25,
            }, // NepotismYoung(0,1), seq=2
            LegalMutatorOp::LoadGlobal {
                fiber: 0,
                dst_reg: 1,
                global_idx: 1,
            }, // DeadOld(5,1)
            LegalMutatorOp::StoreField {
                fiber: 0,
                obj_reg: 1,
                field_idx: 0,
                val_reg: Some(0),
            }, // DeadOld.f0 := NepotismYoung (dirties Card 0!)
            LegalMutatorOp::StoreGlobal {
                fiber: 0,
                global_idx: 1,
                src_reg: None,
            }, // Detach DeadOld from G1!
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 0,
            },
            LegalMutatorOp::ClearReg {
                fiber: 0,
                dst_reg: 1,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 }, // Parks for MinorScavenge #1 -> promotes NepotismYoung as NEPOTISM!
            LegalMutatorOp::PollSafepoint { fiber: 0 }, // Parks for Major MarkStart!
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 2,
                label_id: 26,
            }, // YoungSurvivor(0,2) allocated during Major Marking!
            LegalMutatorOp::PollSafepoint { fiber: 0 }, // Parks for MarkTerm -> Idle!
        ];

        use ActorSlot::{Collector as C, CollectorRequestMinor as CM, Mutator};
        let m = Mutator { fiber: 0 };
        let mut actor_slots = vec![
            m, m, m, m, m, m,  // t=1..6 setup dead OldGen -> young in dirty Card 0
            CM, // t=7 RequestSafepoint(MinorScavenge)
            m,  // t=8 PollSafepoint -> Parked(MinorScavenge)
            C,  // t=9 MinorScavenge #1 -> promotes NepotismYoung -> (6,1), nepotism_seqs=[2]!
            C,  // t=10 RequestSafepoint(MarkStart)
            m,  // t=11 PollSafepoint -> Parked(MarkStart)
            C,  // t=12 ScanGlobalsStw([LiveOld(4,1)])
            C,  // t=13 ScanAllStacksStw (unparks M0)
            m,  // t=14 M0 Alloc YoungSurvivor(0,2) (born Black during Marking)
            CM, // t=15 Request MinorScavenge DURING Major Marking -> sets minor_scavenge_deferred = true!
            C,  // t=16 PopMarkGray(LiveOld(4,1))
            C,  // t=17 RequestSafepoint(MarkTerm)
            m,  // t=18 PollSafepoint -> M0 Idle (MarkTermStw)
            C,  // t=19 MarkTermFinishStw -> Sweep { cursor: 0 }
        ];
        for _ in 0..12 {
            actor_slots.push(C); // t=20..31 SweepSlot(0..11) -> sweeps DeadOld(5,1) AND NepotismYoung(6,1), clears nepotism_seqs, transitions into deferred MinorScavenge!
        }
        actor_slots.push(C); // t=32 Deferred MinorScavenge #2 runs at Major Idle -> promotes YoungSurvivor(0,2) -> (5,2)!

        PresetSpec {
            id: PresetId::NurseryDeferCapacityNepotism,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                total_slots: 12,
                active_fibers: 1,
                generational: Some(GenerationalConfig {
                    nursery_slots: 4,
                    card_shift: 2,
                    promotion_age: 1,
                    card_barrier_enabled: true,
                }),
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 4,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 10,
                        fields: [None, None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 5,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 11,
                        fields: [None, None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }

    /// Fixture `F4c` capacity abort check: `4` Nursery (`0..3`) + `4` OldGen (`4..7`) where `3` OldGen
    /// slots (`4..6`) are already occupied (`1` free OldGen slot `7`), and `M0` holds `2` live young
    /// objects (`|LiveYoung| = 2 > free_old_slots = 1`), raising `OldGenPromotionExhausted` with zero partial movement!
    pub fn build_f4c_capacity_abort() -> PresetSpec {
        let mut globals = [None; NUM_GLOBALS];
        globals[0] = Some(r(4, 1));
        globals[1] = Some(r(5, 1));
        globals[2] = Some(r(6, 1));

        let m0 = vec![
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 0,
                label_id: 20,
            },
            LegalMutatorOp::Alloc {
                fiber: 0,
                dst_reg: 1,
                label_id: 21,
            },
            LegalMutatorOp::PollSafepoint { fiber: 0 },
        ];

        use ActorSlot::{Collector as C, CollectorRequestMinor as CM, Mutator};
        let m = Mutator { fiber: 0 };
        let actor_slots = vec![m, m, CM, m, C];

        PresetSpec {
            id: PresetId::NurseryCapacityAbort,
            default_policy: CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            },
            tape: ScheduleTape {
                total_slots: 8,
                active_fibers: 1,
                generational: Some(GenerationalConfig {
                    nursery_slots: 4,
                    card_shift: 2,
                    promotion_age: 1,
                    card_barrier_enabled: true,
                }),
                initial_slots: vec![
                    InitialSlotSpec {
                        slot: 4,
                        epoch: 1,
                        alloc_seq: 0,
                        label_id: 4,
                        fields: [None, None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 5,
                        epoch: 1,
                        alloc_seq: 1,
                        label_id: 5,
                        fields: [None, None, None, None],
                    },
                    InitialSlotSpec {
                        slot: 6,
                        epoch: 1,
                        alloc_seq: 2,
                        label_id: 6,
                        fields: [None, None, None, None],
                    },
                ],
                initial_globals: globals,
                initial_fiber_regs: [[None; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
                fiber_programs: vec![m0],
                actor_slots,
            },
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native_presets::*;
