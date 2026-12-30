#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeSet;

pub const NUM_GLOBALS: usize = 8;
pub const NUM_FIBER_REGS: usize = 4;
pub const NUM_OBJECT_FIELDS: usize = 4;
pub const MAX_FIBERS_CAPACITY: usize = 2;
pub const MAX_ACTIVE_FIBERS: u8 = 2;
pub const MAX_VISUAL_SLOTS: u16 = 64;
pub const MAX_CLI_SLOTS: u16 = 4096;
pub const MAX_SAFE_INITIAL_SEQ_OR_EPOCH: u32 = u32::MAX - 8_192;

/// Fat slot-and-epoch capability reference to a modeled heap object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjRef {
    pub slot: u16,
    pub epoch: u32,
}

/// Unified source location for any live pointer edge in the modeled pointer machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeSrc {
    Global(u8),
    FiberReg { fiber: u8, reg: u8 },
    HeapField { obj: ObjRef, field: u8 },
}

/// Collector-blind slot representation exposed to `SafetyOracle`.
/// Contains zero collector color, worklist, card, or forwarding state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PureSlotState {
    Free {
        next_epoch: u32,
    },
    Occupied {
        epoch: u32,
        alloc_seq: u32,
        fields: [Option<ObjRef>; NUM_OBJECT_FIELDS],
    },
}

/// Collector-blind view of roots and heap slots passed to `SafetyOracle`.
#[derive(Clone, Copy, Debug)]
pub struct PureHeapView<'a> {
    pub globals: &'a [Option<ObjRef>; NUM_GLOBALS],
    pub fiber_regs: &'a [[Option<ObjRef>; NUM_FIBER_REGS]; MAX_FIBERS_CAPACITY],
    pub active_fibers: u8,
    pub slots: &'a [PureSlotState],
}

/// Tri-color mark state ordered monotonically (`White < Gray < Black`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TriColor {
    White = 0,
    Gray = 1,
    Black = 2,
}

/// Card-table dirty state for an `OldGen` card (`2^card_shift` contiguous slots).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CardState {
    Clean = 0,
    Dirty = 1,
}

/// Bounded generational nursery and card-table configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GenerationalConfig {
    pub nursery_slots: u16,
    pub card_shift: u8,
    pub promotion_age: u8,
    pub card_barrier_enabled: bool,
}

impl GenerationalConfig {
    pub const fn validate_no_alloc(&self, total_slots: u16) -> Result<(), &'static str> {
        if self.card_shift != 2 && self.card_shift != 3 {
            return Err("card_shift must be 2 or 3");
        }
        if self.promotion_age != 1 {
            return Err("promotion_age must equal 1");
        }
        let card_width = self.card_width();
        if self.nursery_slots == 0 || self.nursery_slots >= total_slots {
            return Err("nursery_slots out of range");
        }
        if !self.nursery_slots.is_multiple_of(card_width) {
            return Err("nursery_slots is not aligned to card width");
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn validate(&self, total_slots: u16) -> Result<(), String> {
        if !matches!(self.card_shift, 2 | 3) {
            return Err(format!(
                "card_shift must be 2 or 3, got {}",
                self.card_shift
            ));
        }
        if self.promotion_age != 1 {
            return Err(format!(
                "promotion_age must equal 1, got {}",
                self.promotion_age
            ));
        }
        let card_width = self.card_width();
        if self.nursery_slots == 0 || self.nursery_slots >= total_slots {
            return Err(format!(
                "nursery_slots {} must be in 1..{total_slots}",
                self.nursery_slots
            ));
        }
        if !self.nursery_slots.is_multiple_of(card_width) {
            return Err(format!(
                "nursery_slots {} is not aligned to card width {card_width}",
                self.nursery_slots
            ));
        }
        Ok(())
    }

    pub const fn card_width(&self) -> u16 {
        1u16 << self.card_shift
    }

    pub const fn old_gen_slots(&self, total_slots: u16) -> u16 {
        total_slots.saturating_sub(self.nursery_slots)
    }

    pub const fn num_cards(&self, total_slots: u16) -> u16 {
        self.old_gen_slots(total_slots).div_ceil(self.card_width())
    }
}

/// Configured birth color for allocations occurring during `Marking` or `WaitingForMarkTerm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AllocMarkColor {
    White,
    Black,
}

impl AllocMarkColor {
    pub const fn to_tricolor(self) -> TriColor {
        match self {
            Self::White => TriColor::White,
            Self::Black => TriColor::Black,
        }
    }
}

/// Full collector-aware slot state maintained inside the modeled arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    Free {
        next_epoch: u32,
    },
    Occupied {
        epoch: u32,
        alloc_seq: u32,
        label_id: u16,
        color: TriColor,
        fields: [Option<ObjRef>; NUM_OBJECT_FIELDS],
    },
}

/// Initial occupied slot descriptor used when constructing deterministic presets or fixtures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialSlotSpec {
    pub slot: u16,
    pub epoch: u32,
    pub alloc_seq: u32,
    pub label_id: u16,
    pub fields: [Option<ObjRef>; NUM_OBJECT_FIELDS],
}

/// Explicit bounded slot/epoch heap arena. Never touches host runtime allocators or pointers.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arena {
    total_slots: u16,
    next_alloc_seq: u32,
    slots: Vec<SlotState>,
    pure_slots: Vec<PureSlotState>,
    generational: Option<GenerationalConfig>,
    cards: Vec<CardState>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Arena {
    pub fn new(total_slots: u16) -> Self {
        let len = usize::from(total_slots);
        Self {
            total_slots,
            next_alloc_seq: 0,
            slots: vec![SlotState::Free { next_epoch: 1 }; len],
            pure_slots: vec![PureSlotState::Free { next_epoch: 1 }; len],
            generational: None,
            cards: Vec::new(),
        }
    }

    pub fn enable_generational(&mut self, cfg: GenerationalConfig) -> Result<(), String> {
        cfg.validate(self.total_slots)?;
        let num_cards = usize::from(cfg.num_cards(self.total_slots));
        let mut cards = vec![CardState::Clean; num_cards];
        if cfg.card_barrier_enabled {
            for slot_idx in usize::from(cfg.nursery_slots)..usize::from(self.total_slots) {
                if let SlotState::Occupied { fields, .. } = self.slots[slot_idx] {
                    if fields
                        .iter()
                        .flatten()
                        .any(|t| t.slot < cfg.nursery_slots && self.is_valid_ref(*t))
                    {
                        let c_idx = (slot_idx - usize::from(cfg.nursery_slots))
                            >> usize::from(cfg.card_shift);
                        if let Some(c) = cards.get_mut(c_idx) {
                            *c = CardState::Dirty;
                        }
                    }
                }
            }
        }
        self.generational = Some(cfg);
        self.cards = cards;
        Ok(())
    }

    pub fn from_initial_slots(
        total_slots: u16,
        initial_slots: &[InitialSlotSpec],
    ) -> Result<Self, String> {
        if total_slots == 0 || total_slots > MAX_CLI_SLOTS {
            return Err(format!(
                "total_slots {total_slots} outside valid range 1..={MAX_CLI_SLOTS}"
            ));
        }
        let mut arena = Self::new(total_slots);
        let mut seen_alloc_seqs = BTreeSet::new();
        let mut max_seq: Option<u32> = None;
        for spec in initial_slots {
            if spec.slot >= total_slots {
                return Err(format!(
                    "initial slot {} out of bounds for total_slots {}",
                    spec.slot, total_slots
                ));
            }
            if spec.epoch == 0 || spec.epoch > MAX_SAFE_INITIAL_SEQ_OR_EPOCH {
                return Err(format!(
                    "initial slot {} epoch {} outside valid range 1..={MAX_SAFE_INITIAL_SEQ_OR_EPOCH}",
                    spec.slot, spec.epoch
                ));
            }
            if spec.alloc_seq > MAX_SAFE_INITIAL_SEQ_OR_EPOCH {
                return Err(format!(
                    "initial slot {} alloc_seq {} exceeds max {MAX_SAFE_INITIAL_SEQ_OR_EPOCH}",
                    spec.slot, spec.alloc_seq
                ));
            }
            if !seen_alloc_seqs.insert(spec.alloc_seq) {
                return Err(format!("duplicate initial alloc_seq {}", spec.alloc_seq));
            }
            let idx = usize::from(spec.slot);
            if matches!(arena.slots[idx], SlotState::Occupied { .. }) {
                return Err(format!("duplicate initial slot {}", spec.slot));
            }
            for target in spec.fields.iter().flatten() {
                if target.slot >= total_slots
                    || target.epoch == 0
                    || target.epoch > MAX_SAFE_INITIAL_SEQ_OR_EPOCH
                {
                    return Err(format!(
                        "initial field target ({}, {}) out of bounds",
                        target.slot, target.epoch
                    ));
                }
            }
            arena.slots[idx] = SlotState::Occupied {
                epoch: spec.epoch,
                alloc_seq: spec.alloc_seq,
                label_id: spec.label_id,
                color: TriColor::White,
                fields: spec.fields,
            };
            arena.pure_slots[idx] = PureSlotState::Occupied {
                epoch: spec.epoch,
                alloc_seq: spec.alloc_seq,
                fields: spec.fields,
            };
            max_seq = Some(max_seq.map_or(spec.alloc_seq, |cur| cur.max(spec.alloc_seq)));
        }
        arena.next_alloc_seq = max_seq.map_or(0, |s| s.saturating_add(1));
        Ok(arena)
    }

    pub const fn total_slots(&self) -> u16 {
        self.total_slots
    }

    pub const fn next_alloc_seq(&self) -> u32 {
        self.next_alloc_seq
    }

    pub fn slots(&self) -> &[SlotState] {
        &self.slots
    }

    pub fn pure_slots(&self) -> &[PureSlotState] {
        &self.pure_slots
    }

    pub const fn generational_config(&self) -> Option<GenerationalConfig> {
        self.generational
    }

    pub fn cards(&self) -> &[CardState] {
        &self.cards
    }

    pub fn card_index_for_slot(&self, slot: u16) -> Option<u16> {
        let cfg = self.generational?;
        if slot < cfg.nursery_slots || slot >= self.total_slots {
            return None;
        }
        Some((slot - cfg.nursery_slots) >> cfg.card_shift)
    }

    pub fn card_state(&self, card_idx: u16) -> Option<CardState> {
        self.cards.get(usize::from(card_idx)).copied()
    }

    /// Sets `cards[card_idx] = state`; returns `true` iff transitioned `Clean -> Dirty`.
    pub fn set_card_state(&mut self, card_idx: u16, state: CardState) -> bool {
        let Some(slot) = self.cards.get_mut(usize::from(card_idx)) else {
            return false;
        };
        let transitioned = *slot == CardState::Clean && state == CardState::Dirty;
        *slot = state;
        transitioned
    }

    pub fn has_free_slot_in_range(&self, start_slot: u16, end_slot: u16) -> bool {
        let s = usize::from(start_slot).min(self.slots.len());
        let e = usize::from(end_slot).min(self.slots.len());
        self.slots[s..e]
            .iter()
            .any(|st| matches!(st, SlotState::Free { .. }))
    }

    pub fn count_free_slots_in_range(&self, start_slot: u16, end_slot: u16) -> u16 {
        let s = usize::from(start_slot).min(self.slots.len());
        let e = usize::from(end_slot).min(self.slots.len());
        self.slots[s..e]
            .iter()
            .filter(|st| matches!(st, SlotState::Free { .. }))
            .count() as u16
    }

    pub fn occupied_count(&self) -> u16 {
        self.slots
            .iter()
            .filter(|s| matches!(s, SlotState::Occupied { .. }))
            .count() as u16
    }

    pub fn is_valid_ref(&self, r: ObjRef) -> bool {
        let idx = usize::from(r.slot);
        matches!(
            self.slots.get(idx),
            Some(SlotState::Occupied { epoch, .. }) if *epoch == r.epoch
        )
    }

    pub fn color_of(&self, r: ObjRef) -> Option<TriColor> {
        let idx = usize::from(r.slot);
        match self.slots.get(idx) {
            Some(SlotState::Occupied { epoch, color, .. }) if *epoch == r.epoch => Some(*color),
            _ => None,
        }
    }

    pub fn alloc_seq_of(&self, r: ObjRef) -> Option<u32> {
        let idx = usize::from(r.slot);
        match self.slots.get(idx) {
            Some(SlotState::Occupied {
                epoch, alloc_seq, ..
            }) if *epoch == r.epoch => Some(*alloc_seq),
            _ => None,
        }
    }

    pub fn label_id_of(&self, r: ObjRef) -> Option<u16> {
        let idx = usize::from(r.slot);
        match self.slots.get(idx) {
            Some(SlotState::Occupied {
                epoch, label_id, ..
            }) if *epoch == r.epoch => Some(*label_id),
            _ => None,
        }
    }

    pub fn fields_of(&self, r: ObjRef) -> Option<[Option<ObjRef>; NUM_OBJECT_FIELDS]> {
        let idx = usize::from(r.slot);
        match self.slots.get(idx) {
            Some(SlotState::Occupied { epoch, fields, .. }) if *epoch == r.epoch => Some(*fields),
            _ => None,
        }
    }

    pub fn set_color(&mut self, r: ObjRef, new_color: TriColor) -> bool {
        let idx = usize::from(r.slot);
        if let Some(SlotState::Occupied { epoch, color, .. }) = self.slots.get_mut(idx) {
            if *epoch == r.epoch {
                *color = new_color;
                return true;
            }
        }
        false
    }

    pub fn read_field(&self, obj: ObjRef, field_idx: u8) -> Option<Option<ObjRef>> {
        let idx = usize::from(obj.slot);
        let f_idx = usize::from(field_idx);
        match self.slots.get(idx) {
            Some(SlotState::Occupied { epoch, fields, .. }) if *epoch == obj.epoch => {
                fields.get(f_idx).copied()
            }
            _ => None,
        }
    }

    pub fn write_field(
        &mut self,
        obj: ObjRef,
        field_idx: u8,
        new_val: Option<ObjRef>,
    ) -> Option<Option<ObjRef>> {
        let idx = usize::from(obj.slot);
        let f_idx = usize::from(field_idx);
        if f_idx >= NUM_OBJECT_FIELDS {
            return None;
        }
        let old_val = match self.slots.get_mut(idx) {
            Some(SlotState::Occupied { epoch, fields, .. }) if *epoch == obj.epoch => {
                let prev = fields[f_idx];
                fields[f_idx] = new_val;
                prev
            }
            _ => return None,
        };
        if let Some(PureSlotState::Occupied { fields, .. }) = self.pure_slots.get_mut(idx) {
            fields[f_idx] = new_val;
        }
        Some(old_val)
    }

    /// Allocates the lowest-indexed `Free` slot in `[start_slot..end_slot)` with its monotonic
    /// `next_epoch` and global `alloc_seq`.
    pub fn allocate_in_range(
        &mut self,
        start_slot: u16,
        end_slot: u16,
        label_id: u16,
        birth_color: TriColor,
    ) -> Option<(ObjRef, u32)> {
        let start = usize::from(start_slot).min(self.slots.len());
        let end = usize::from(end_slot).min(self.slots.len());
        for (offset, slot_state) in self.slots[start..end].iter_mut().enumerate() {
            let idx = start + offset;
            if let SlotState::Free { next_epoch } = *slot_state {
                let epoch = next_epoch;
                let alloc_seq = self.next_alloc_seq;
                self.next_alloc_seq = self.next_alloc_seq.checked_add(1)?;
                let fields = [None; NUM_OBJECT_FIELDS];
                *slot_state = SlotState::Occupied {
                    epoch,
                    alloc_seq,
                    label_id,
                    color: birth_color,
                    fields,
                };
                self.pure_slots[idx] = PureSlotState::Occupied {
                    epoch,
                    alloc_seq,
                    fields,
                };
                return Some((
                    ObjRef {
                        slot: idx as u16,
                        epoch,
                    },
                    alloc_seq,
                ));
            }
        }
        None
    }

    /// Allocates the lowest-indexed `Free` slot with its monotonic `next_epoch` and global `alloc_seq`.
    pub fn allocate(&mut self, label_id: u16, birth_color: TriColor) -> Option<(ObjRef, u32)> {
        self.allocate_in_range(0, self.total_slots, label_id, birth_color)
    }

    /// Promotes a surviving `Nursery` object into the lowest `Free` `OldGen` slot, preserving
    /// its logical `alloc_seq` and `label_id` (`color = TriColor::White`).
    pub fn promote_to_lowest_old_slot(
        &mut self,
        alloc_seq: u32,
        label_id: u16,
        fields: [Option<ObjRef>; NUM_OBJECT_FIELDS],
    ) -> Option<ObjRef> {
        let cfg = self.generational?;
        let start = usize::from(cfg.nursery_slots);
        let end = usize::from(self.total_slots);
        for (offset, slot_state) in self.slots[start..end].iter_mut().enumerate() {
            let idx = start + offset;
            if let SlotState::Free { next_epoch } = *slot_state {
                let epoch = next_epoch;
                *slot_state = SlotState::Occupied {
                    epoch,
                    alloc_seq,
                    label_id,
                    color: TriColor::White,
                    fields,
                };
                self.pure_slots[idx] = PureSlotState::Occupied {
                    epoch,
                    alloc_seq,
                    fields,
                };
                return Some(ObjRef {
                    slot: idx as u16,
                    epoch,
                });
            }
        }
        None
    }

    /// Frees `slot` during sweep, incrementing its per-slot monotonic `next_epoch`.
    pub fn free_slot(&mut self, slot: u16) -> Option<(ObjRef, u32)> {
        let idx = usize::from(slot);
        let (epoch, alloc_seq) = match self.slots.get(idx)? {
            SlotState::Occupied {
                epoch, alloc_seq, ..
            } => (*epoch, *alloc_seq),
            SlotState::Free { .. } => return None,
        };
        let next_epoch = epoch.checked_add(1)?;
        self.slots[idx] = SlotState::Free { next_epoch };
        self.pure_slots[idx] = PureSlotState::Free { next_epoch };
        Some((ObjRef { slot, epoch }, alloc_seq))
    }
}
