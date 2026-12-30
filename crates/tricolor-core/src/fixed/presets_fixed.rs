//! Pure `no_std` zero-allocation builders for all 19 canonical presets (`PresetId::ALL`).
//! Writes directly into a target Bank's initial state, program pages, and actor tape,
//! verified bit-for-bit against native `presets::build_preset` in tests.

use crate::arena::{
    AllocMarkColor, GenerationalConfig, InitialSlotSpec, ObjRef, NUM_FIBER_REGS, NUM_GLOBALS,
};
use crate::counterfactual::ActorSlot;
use crate::fixed::bank::{
    encode_actor_2, encode_initial_state_16k, encode_mutator_op_16, InitialTapeHeader,
    BHDR_OFF_ACTOR_LEN, BHDR_OFF_PROG0_LEN, BHDR_OFF_PROG1_LEN, BHDR_OFF_UNLOCKED0,
    BHDR_OFF_UNLOCKED1,
};
use crate::fixed::layout::*;
use crate::policy::{CollectorPolicy, HeapBarrierKind, RootScanMode};
use crate::presets::PresetId;
use crate::vm::LegalMutatorOp;

const fn r(slot: u16, epoch: u32) -> ObjRef {
    ObjRef { slot, epoch }
}

const fn spec(
    slot: u16,
    epoch: u32,
    alloc_seq: u32,
    label_id: u16,
    fields: [Option<ObjRef>; 4],
) -> InitialSlotSpec {
    InitialSlotSpec {
        slot,
        epoch,
        alloc_seq,
        label_id,
        fields,
    }
}

struct BankTapeWriter<'a> {
    bank: &'a mut [u8],
    init: InitialTapeHeader,
    prog_lens: [usize; 2],
    actor_len: usize,
}

impl<'a> BankTapeWriter<'a> {
    fn new(
        bank: &'a mut [u8],
        policy: CollectorPolicy,
        total_slots: u16,
        active_fibers: u8,
    ) -> Self {
        let init = InitialTapeHeader {
            policy,
            total_slots,
            active_fibers,
            ..InitialTapeHeader::default()
        };
        Self {
            bank,
            init,
            prog_lens: [0, 0],
            actor_len: 0,
        }
    }

    fn set_gen(&mut self, cfg: GenerationalConfig) {
        self.init.generational = Some(cfg);
    }

    fn push_slot(&mut self, s: InitialSlotSpec) -> Result<(), FixedError> {
        let idx = usize::from(self.init.initial_slot_count);
        if idx >= MAX_SLOTS {
            return Err(FixedError::bounds("preset initial slots > 64"));
        }
        self.init.initial_slots[idx] = s;
        self.init.initial_slot_count += 1;
        Ok(())
    }

    fn set_global(&mut self, idx: usize, val: ObjRef) {
        if idx < NUM_GLOBALS {
            self.init.initial_globals[idx] = Some(val);
        }
    }

    fn set_reg(&mut self, fiber: usize, reg: usize, val: ObjRef) {
        if fiber < MAX_FIBERS && reg < NUM_FIBER_REGS {
            self.init.initial_fiber_regs[fiber][reg] = Some(val);
        }
    }

    fn push_op(&mut self, fiber: usize, op: LegalMutatorOp) -> Result<(), FixedError> {
        let len = self.prog_lens[fiber];
        if len >= MAX_STEPS {
            return Err(FixedError::bounds("preset program > MAX_STEPS"));
        }
        let base = if fiber == 0 {
            BANK_OFF_PROG0
        } else {
            BANK_OFF_PROG1
        };
        encode_mutator_op_16(self.bank, base + len * PROG_OP_STRIDE, op)?;
        self.prog_lens[fiber] = len + 1;
        Ok(())
    }

    fn push_actor(&mut self, a: ActorSlot) -> Result<(), FixedError> {
        if self.actor_len >= MAX_STEPS {
            return Err(FixedError::bounds("preset actor_slots > MAX_STEPS"));
        }
        encode_actor_2(self.bank, BANK_OFF_ACTORS + self.actor_len * 2, a)?;
        self.actor_len += 1;
        Ok(())
    }

    fn push_actors(&mut self, slice: &[ActorSlot]) -> Result<(), FixedError> {
        for &a in slice {
            self.push_actor(a)?;
        }
        Ok(())
    }

    fn finish(self, preset_id: PresetId, ui_mode: bool) -> Result<CollectorPolicy, FixedError> {
        let mut edit_counts = [0usize; 2];
        for i in 0..self.actor_len {
            if let Ok(ActorSlot::EditMutator { fiber }) =
                crate::fixed::bank::decode_actor_2(self.bank, BANK_OFF_ACTORS + i * 2)
            {
                if usize::from(fiber) < 2 {
                    edit_counts[usize::from(fiber)] += 1;
                }
            }
        }
        let u0 = self.prog_lens[0].saturating_sub(edit_counts[0]) as u16;
        let u1 = self.prog_lens[1].saturating_sub(edit_counts[1]) as u16;
        write_u16(self.bank, BHDR_OFF_PROG0_LEN, self.prog_lens[0] as u16)?;
        write_u16(self.bank, BHDR_OFF_PROG1_LEN, self.prog_lens[1] as u16)?;
        write_u16(self.bank, BHDR_OFF_UNLOCKED0, u0)?;
        write_u16(self.bank, BHDR_OFF_UNLOCKED1, u1)?;
        write_u16(self.bank, BHDR_OFF_ACTOR_LEN, self.actor_len as u16)?;
        encode_initial_state_16k(
            &mut self.bank[BANK_OFF_INITIAL_STATE..BANK_OFF_INITIAL_STATE + CP2_SIDE_INIT_BYTES],
            &self.init,
            self.prog_lens[0] as u32,
            self.prog_lens[1] as u32,
            self.actor_len as u32,
            (self.actor_len + 1) as u32,
            u32::from(preset_id.to_u16()),
            self.actor_len as u32,
            u32::from(ui_mode),
        )?;
        Ok(self.init.policy)
    }
}

/// Populates `bank`'s initial state, fiber programs, and actor tape for `preset_id`, returning its default `CollectorPolicy`.
pub fn write_preset_tape_to_bank(
    bank: &mut [u8],
    preset_id: PresetId,
    ui_mode: bool,
) -> Result<CollectorPolicy, FixedError> {
    use ActorSlot::{Collector as C, CollectorRequestMinor as CM, Mutator};
    const M0: ActorSlot = Mutator { fiber: 0 };
    const M1: ActorSlot = Mutator { fiber: 1 };

    match preset_id {
        PresetId::LostObjectUaf => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 4, 1);
            w.set_global(0, r(0, 1));
            w.set_global(1, r(1, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            w.push_slot(spec(1, 1, 1, 1, [Some(r(2, 1)), None, None, None]))?;
            w.push_slot(spec(2, 1, 2, 2, [None, None, None, None]))?;
            for op in [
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
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[
                C, M0, C, C, C, M0, M0, M0, M0, M0, M0, C, C, M0, C, C, C, C, C, M0, M0,
            ])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::FloatingGarbageSatbVsIu => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::YuasaDelete,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 5, 1);
            w.set_global(0, r(0, 1));
            w.push_slot(spec(0, 1, 0, 0, [Some(r(1, 1)), None, None, None]))?;
            w.push_slot(spec(1, 1, 1, 1, [Some(r(2, 1)), None, None, None]))?;
            w.push_slot(spec(2, 1, 2, 3, [None, None, None, None]))?;
            for op in [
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
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[
                C, M0, C, C, C, M0, M0, M0, M0, M0, M0, M0, M0, C, C, C, C, C, C, C, C, C,
            ])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::StackHideDropYuasa => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::DijkstraInsert,
                root_scan: RootScanMode::IncrementalPerFiberSafepoint,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 3, 1);
            w.set_global(0, r(0, 1));
            w.set_global(1, r(1, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            w.push_slot(spec(1, 1, 1, 1, [Some(r(2, 1)), None, None, None]))?;
            w.push_slot(spec(2, 1, 2, 2, [None, None, None, None]))?;
            for op in [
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
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[C, M0, C, C, M0, C, C, M0, M0, M0, M0, M0, C, C, C, C, C, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::StackHideDropDijkstra | PresetId::StackHideDropDijkstraRescan => {
            let rescan = preset_id == PresetId::StackHideDropDijkstraRescan;
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::YuasaDelete,
                root_scan: RootScanMode::IncrementalPerFiberSafepoint,
                mark_term_rescan_stacks: rescan,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 2, 2);
            w.set_global(0, r(0, 1));
            w.set_reg(0, 0, r(0, 1));
            w.set_reg(1, 0, r(1, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            w.push_slot(spec(1, 1, 1, 2, [None, None, None, None]))?;
            for op in [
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
            ] {
                w.push_op(1, op)?;
            }
            w.push_actors(&[C, M1, C, C, C, M1, M1, M1, M1, C, M1, C, C])?;
            if rescan {
                w.push_actors(&[C, C])?;
            }
            w.push_actors(&[C, C, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::NurseryCardDropSoleRef
        | PresetId::NurseryCardDropSoleRefSound
        | PresetId::NurseryCardUnforwardedAlias
        | PresetId::NurseryCardUnforwardedAliasSound => {
            let clear_reg_sole_ref = matches!(
                preset_id,
                PresetId::NurseryCardDropSoleRef | PresetId::NurseryCardDropSoleRefSound
            );
            let card_barrier_enabled = matches!(
                preset_id,
                PresetId::NurseryCardDropSoleRefSound | PresetId::NurseryCardUnforwardedAliasSound
            );
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 12, 1);
            w.set_gen(GenerationalConfig {
                nursery_slots: 4,
                card_shift: 2,
                promotion_age: 1,
                card_barrier_enabled,
            });
            for g in 0..5u16 {
                w.set_global(usize::from(g), r(4 + g, 1));
                w.push_slot(spec(
                    4 + g,
                    1,
                    u32::from(g),
                    10 + g,
                    [None, None, None, None],
                ))?;
            }
            for op in [
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 0,
                    label_id: 24,
                },
                LegalMutatorOp::LoadGlobal {
                    fiber: 0,
                    dst_reg: 1,
                    global_idx: 0,
                },
                LegalMutatorOp::StoreField {
                    fiber: 0,
                    obj_reg: 1,
                    field_idx: 0,
                    val_reg: Some(0),
                },
                LegalMutatorOp::LoadGlobal {
                    fiber: 0,
                    dst_reg: 2,
                    global_idx: 1,
                },
                LegalMutatorOp::StoreField {
                    fiber: 0,
                    obj_reg: 2,
                    field_idx: 0,
                    val_reg: Some(1),
                },
            ] {
                w.push_op(0, op)?;
            }
            if clear_reg_sole_ref {
                w.push_op(
                    0,
                    LegalMutatorOp::ClearReg {
                        fiber: 0,
                        dst_reg: 0,
                    },
                )?;
            }
            w.push_op(0, LegalMutatorOp::PollSafepoint { fiber: 0 })?;
            w.push_actors(&[M0, M0, M0, M0, M0])?;
            if clear_reg_sole_ref {
                w.push_actor(M0)?;
            }
            w.push_actors(&[CM, M0, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::NurseryDeferCapacityNepotism => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 12, 1);
            w.set_gen(GenerationalConfig {
                nursery_slots: 4,
                card_shift: 2,
                promotion_age: 1,
                card_barrier_enabled: true,
            });
            w.set_global(0, r(4, 1));
            w.set_global(1, r(5, 1));
            w.push_slot(spec(4, 1, 0, 10, [None, None, None, None]))?;
            w.push_slot(spec(5, 1, 1, 11, [None, None, None, None]))?;
            for op in [
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 0,
                    label_id: 25,
                },
                LegalMutatorOp::LoadGlobal {
                    fiber: 0,
                    dst_reg: 1,
                    global_idx: 1,
                },
                LegalMutatorOp::StoreField {
                    fiber: 0,
                    obj_reg: 1,
                    field_idx: 0,
                    val_reg: Some(0),
                },
                LegalMutatorOp::StoreGlobal {
                    fiber: 0,
                    global_idx: 1,
                    src_reg: None,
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
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 2,
                    label_id: 26,
                },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[
                M0, M0, M0, M0, M0, M0, CM, M0, C, C, M0, C, C, M0, CM, C, C, M0, C,
            ])?;
            for _ in 0..12 {
                w.push_actor(C)?;
            }
            w.push_actor(C)?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::NurseryCapacityAbort => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 8, 1);
            w.set_gen(GenerationalConfig {
                nursery_slots: 4,
                card_shift: 2,
                promotion_age: 1,
                card_barrier_enabled: true,
            });
            w.set_global(0, r(4, 1));
            w.set_global(1, r(5, 1));
            w.set_global(2, r(6, 1));
            w.push_slot(spec(4, 1, 0, 4, [None, None, None, None]))?;
            w.push_slot(spec(5, 1, 1, 5, [None, None, None, None]))?;
            w.push_slot(spec(6, 1, 2, 6, [None, None, None, None]))?;
            for op in [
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
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[M0, M0, CM, M0, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::SafepointTtspLoop => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 2, 1);
            w.set_global(0, r(0, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            for _ in 0..20 {
                w.push_op(0, LegalMutatorOp::ComputeStep { fiber: 0 })?;
            }
            w.push_op(0, LegalMutatorOp::PollSafepoint { fiber: 0 })?;
            w.push_op(0, LegalMutatorOp::PollSafepoint { fiber: 0 })?;
            w.push_actor(C)?;
            for _ in 0..21 {
                w.push_actor(M0)?;
            }
            w.push_actors(&[C, C, C, C, M0, C, C, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::SafepointTtspPolled => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 2, 1);
            w.set_global(0, r(0, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            for _ in 0..5 {
                for _ in 0..4 {
                    w.push_op(0, LegalMutatorOp::ComputeStep { fiber: 0 })?;
                }
                w.push_op(0, LegalMutatorOp::PollSafepoint { fiber: 0 })?;
            }
            w.push_actor(C)?;
            for _ in 0..5 {
                w.push_actor(M0)?;
            }
            w.push_actors(&[C, C, C])?;
            for _ in 0..20 {
                w.push_actor(M0)?;
            }
            w.push_actors(&[C, C, C, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::CyclicGarbageEpochAba => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 4, 1);
            w.set_global(0, r(0, 1));
            w.set_global(1, r(1, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            w.push_slot(spec(1, 1, 1, 1, [Some(r(2, 1)), None, None, None]))?;
            w.push_slot(spec(2, 1, 2, 2, [Some(r(3, 1)), None, None, None]))?;
            w.push_slot(spec(3, 1, 3, 3, [Some(r(1, 1)), None, None, None]))?;
            for op in [
                LegalMutatorOp::StoreGlobal {
                    fiber: 0,
                    global_idx: 1,
                    src_reg: None,
                },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 0,
                    label_id: 10,
                },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[M0, C, M0, C, C, C, C, M0, C, C, C, C, C, M0, M0])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::ConcurrentSweepAlloc => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 4, 1);
            w.set_global(0, r(1, 1));
            w.push_slot(spec(1, 1, 0, 1, [None, None, None, None]))?;
            for op in [
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 0,
                    label_id: 7,
                },
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 1,
                    label_id: 8,
                },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[C, M0, C, C, C, C, M0, C, C, C, M0, M0, C, C, M0])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::MidSweepTransientDrop => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::None,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::Black,
            };
            let mut w = BankTapeWriter::new(bank, pol, 3, 1);
            w.set_global(0, r(0, 1));
            w.push_slot(spec(0, 1, 0, 0, [Some(r(1, 1)), None, None, None]))?;
            w.push_slot(spec(1, 1, 1, 2, [None, None, None, None]))?;
            for op in [
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::LoadGlobal {
                    fiber: 0,
                    dst_reg: 0,
                    global_idx: 0,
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
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::ClearReg {
                    fiber: 0,
                    dst_reg: 1,
                },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[C, M0, C, C, M0, M0, M0, C, C, M0, C, C, C, M0, C, M0])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::AllocWhiteIntoBlackHeap => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::Go18HybridConditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::White,
            };
            let mut w = BankTapeWriter::new(bank, pol, 2, 1);
            w.set_global(0, r(0, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            for op in [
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
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[C, M0, C, C, C, M0, M0, M0, M0, M0, M0, C, M0, C, C, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::AllocWhiteStackOnly => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::HybridUnconditional,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::White,
            };
            let mut w = BankTapeWriter::new(bank, pol, 2, 1);
            w.set_global(0, r(0, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            for op in [
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::Alloc {
                    fiber: 0,
                    dst_reg: 0,
                    label_id: 9,
                },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[C, M0, C, C, C, M0, M0, C, M0, C, C, C])?;
            w.finish(preset_id, ui_mode)
        }
        PresetId::MarkTermAbortStw => {
            let pol = CollectorPolicy {
                barrier: HeapBarrierKind::DijkstraInsert,
                root_scan: RootScanMode::AtomicAllStacksStw,
                mark_term_rescan_stacks: false,
                alloc_color_during_mark: AllocMarkColor::White,
            };
            let mut w = BankTapeWriter::new(bank, pol, 2, 1);
            w.set_global(0, r(0, 1));
            w.push_slot(spec(0, 1, 0, 0, [None, None, None, None]))?;
            for op in [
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
                LegalMutatorOp::PollSafepoint { fiber: 0 },
                LegalMutatorOp::ClearReg {
                    fiber: 0,
                    dst_reg: 1,
                },
                LegalMutatorOp::PollSafepoint { fiber: 0 },
            ] {
                w.push_op(0, op)?;
            }
            w.push_actors(&[C, M0, C, C, C, M0, M0, C, M0, M0, C, C, M0, C, M0, C, C, C])?;
            w.finish(preset_id, ui_mode)
        }
    }
}
