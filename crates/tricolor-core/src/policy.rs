use crate::arena::AllocMarkColor;

/// Heap and global store write-barrier discipline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HeapBarrierKind {
    None,
    DijkstraInsert,
    YuasaDelete,
    HybridUnconditional,
    Go18HybridConditional,
}

impl HeapBarrierKind {
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::DijkstraInsert,
        Self::YuasaDelete,
        Self::HybridUnconditional,
        Self::Go18HybridConditional,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::DijkstraInsert => "DijkstraInsert",
            Self::YuasaDelete => "YuasaDelete",
            Self::HybridUnconditional => "HybridUnconditional",
            Self::Go18HybridConditional => "Go18HybridConditional",
        }
    }
}

/// Initial stack-root scanning discipline at mark initiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RootScanMode {
    AtomicAllStacksStw,
    IncrementalPerFiberSafepoint,
}

impl RootScanMode {
    pub const ALL: [Self; 2] = [Self::AtomicAllStacksStw, Self::IncrementalPerFiberSafepoint];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AtomicAllStacksStw => "AtomicAllStacksStw",
            Self::IncrementalPerFiberSafepoint => "IncrementalPerFiberSafepoint",
        }
    }
}

/// Canonical legal witness identifier for each of the 24 unsound non-generational policy cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WitnessId {
    F1,
    F3a,
    F3b,
    F3c,
    F10a,
    F10b,
}

impl WitnessId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F1 => "F1",
            Self::F3a => "F3a",
            Self::F3b => "F3b",
            Self::F3c => "F3c",
            Self::F10a => "F10a",
            Self::F10b => "F10b",
        }
    }
}

/// Analytical soundness classification of a non-generational policy cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellSoundness {
    Sound,
    Unsound { witness: WitnessId },
}

/// Non-generational major mark-sweep policy configuration (5 x 2 x 2 x 2 = 40 cells).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CollectorPolicy {
    pub barrier: HeapBarrierKind,
    pub root_scan: RootScanMode,
    pub mark_term_rescan_stacks: bool,
    pub alloc_color_during_mark: AllocMarkColor,
}

impl CollectorPolicy {
    /// Classifies any of the 40 non-generational policy cells into one of 16 sound
    /// cells or 24 unsound cells with its deterministic witness fixture ID.
    pub const fn classify(&self) -> CellSoundness {
        match self.barrier {
            HeapBarrierKind::None => CellSoundness::Unsound {
                witness: WitnessId::F1,
            },
            HeapBarrierKind::DijkstraInsert => {
                if self.mark_term_rescan_stacks {
                    CellSoundness::Sound
                } else {
                    CellSoundness::Unsound {
                        witness: WitnessId::F3a,
                    }
                }
            }
            HeapBarrierKind::YuasaDelete => match self.alloc_color_during_mark {
                AllocMarkColor::White => CellSoundness::Unsound {
                    witness: WitnessId::F10a,
                },
                AllocMarkColor::Black => match self.root_scan {
                    RootScanMode::AtomicAllStacksStw => CellSoundness::Sound,
                    RootScanMode::IncrementalPerFiberSafepoint => {
                        if self.mark_term_rescan_stacks {
                            CellSoundness::Unsound {
                                witness: WitnessId::F3c,
                            }
                        } else {
                            CellSoundness::Unsound {
                                witness: WitnessId::F3b,
                            }
                        }
                    }
                },
            },
            HeapBarrierKind::HybridUnconditional => match self.alloc_color_during_mark {
                AllocMarkColor::Black => CellSoundness::Sound,
                AllocMarkColor::White => {
                    if self.mark_term_rescan_stacks {
                        CellSoundness::Sound
                    } else {
                        CellSoundness::Unsound {
                            witness: WitnessId::F10b,
                        }
                    }
                }
            },
            HeapBarrierKind::Go18HybridConditional => match self.alloc_color_during_mark {
                AllocMarkColor::Black => CellSoundness::Sound,
                AllocMarkColor::White => CellSoundness::Unsound {
                    witness: WitnessId::F10a,
                },
            },
        }
    }

    pub const fn is_sound(&self) -> bool {
        matches!(self.classify(), CellSoundness::Sound)
    }

    pub const fn all_40_cells_array() -> [Self; 40] {
        let mut out = [Self {
            barrier: HeapBarrierKind::None,
            root_scan: RootScanMode::AtomicAllStacksStw,
            mark_term_rescan_stacks: false,
            alloc_color_during_mark: AllocMarkColor::White,
        }; 40];
        let mut idx = 0usize;
        let mut bi = 0usize;
        while bi < HeapBarrierKind::ALL.len() {
            let barrier = HeapBarrierKind::ALL[bi];
            let mut ri = 0usize;
            while ri < RootScanMode::ALL.len() {
                let root_scan = RootScanMode::ALL[ri];
                let mut rescan_i = 0usize;
                while rescan_i < 2 {
                    let rescan = rescan_i == 1;
                    let mut ac_i = 0usize;
                    while ac_i < 2 {
                        let alloc_color = if ac_i == 0 {
                            AllocMarkColor::White
                        } else {
                            AllocMarkColor::Black
                        };
                        out[idx] = Self {
                            barrier,
                            root_scan,
                            mark_term_rescan_stacks: rescan,
                            alloc_color_during_mark: alloc_color,
                        };
                        idx += 1;
                        ac_i += 1;
                    }
                    rescan_i += 1;
                }
                ri += 1;
            }
            bi += 1;
        }
        out
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn all_40_cells() -> Vec<Self> {
        Self::all_40_cells_array().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forty_cell_matrix_partitions_into_16_sound_and_24_unsound() {
        let cells = CollectorPolicy::all_40_cells();
        assert_eq!(cells.len(), 40);
        let sound_count = cells.iter().filter(|c| c.is_sound()).count();
        let unsound_count = cells.len() - sound_count;
        assert_eq!(sound_count, 16);
        assert_eq!(unsound_count, 24);
    }
}
