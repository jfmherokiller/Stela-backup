//! Pure placement of a PCI memory BAR the firmware left unassigned, as
//! Linux's `pci_assign_unassigned_root_bus_resources` places one on a root
//! bus: the lowest naturally aligned free range of a host bridge window,
//! above 4 GiB first for a 64-bit BAR (`pci_bus_alloc_resource` tries the
//! 64-bit window before the rest) and below 4 GiB only for a 32-bit one.
//!
//! What is free is what no occupied range touches. The caller supplies them
//! all: every assigned BAR and bridge window ([`claims`] reads them from a
//! function's configuration), the firmware memory map and every range it
//! reserved otherwise. This module reads no hardware and grants nothing.
use alloc::vec::Vec;
use core::ops::RangeInclusive;

/// The smallest BAR placed: one page, which a mapping needs whole.
pub const PAGE: u64 = 4096;
/// Where a 32-bit BAR's addresses end.
pub const FOUR_GIB: u64 = 1 << 32;
/// Below 1 MiB lie the legacy VGA and BIOS ranges, which a bridge may
/// forward by its VGA enable alone; nothing is placed there.
pub const LEGACY_END: u64 = 1 << 20;

/// Why no address was placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The size is not a power of two of at least [`PAGE`].
    Size,
    /// No naturally aligned free range of that size lies in the windows.
    NoSpace,
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Size => "its size is not a power of two of at least a page",
            Self::NoSpace => {
                "no free naturally aligned range of its size lies in a host bridge window"
            }
        })
    }
}

/// The lowest address of a naturally aligned `size`-byte range inside one
/// of `windows` that touches none of `occupied`. A `wide` (64-bit) BAR is
/// placed above 4 GiB when it fits there, else below; any other stays
/// below 4 GiB. Nothing is placed below [`LEGACY_END`]. Ranges are
/// inclusive, so a window may end at the top of the address space.
pub fn place(
    windows: &[RangeInclusive<u64>],
    occupied: &[RangeInclusive<u64>],
    size: u64,
    wide: bool,
) -> Result<u64, Refusal> {
    if size < PAGE || !size.is_power_of_two() {
        return Err(Refusal::Size);
    }
    let low = LEGACY_END..=FOUR_GIB - 1;
    let high = FOUR_GIB..=u64::MAX;
    let passes: &[RangeInclusive<u64>] = if wide {
        &[high, low]
    } else {
        core::slice::from_ref(&low)
    };
    for pass in passes {
        let lowest = windows
            .iter()
            .filter_map(|window| clip(window, pass))
            .filter_map(|window| lowest_in(&window, occupied, size))
            .min();
        if let Some(address) = lowest {
            return Ok(address);
        }
    }
    Err(Refusal::NoSpace)
}

/// `window` cut to `pass`, if anything is left.
fn clip(window: &RangeInclusive<u64>, pass: &RangeInclusive<u64>) -> Option<RangeInclusive<u64>> {
    let start = (*window.start()).max(*pass.start());
    let end = (*window.end()).min(*pass.end());
    (start <= end).then_some(start..=end)
}

/// `value` rounded up to a multiple of `size`, a power of two.
fn align_up(value: u64, size: u64) -> Option<u64> {
    Some(value.checked_add(size - 1)? & !(size - 1))
}

/// The lowest free aligned range of `size` bytes in `window`. Each step
/// moves past the highest end of what the candidate touches, so the walk
/// ends; an end at the top of the address space ends the window.
fn lowest_in(
    window: &RangeInclusive<u64>,
    occupied: &[RangeInclusive<u64>],
    size: u64,
) -> Option<u64> {
    let mut at = align_up(*window.start(), size)?;
    loop {
        let last = at.checked_add(size - 1)?;
        if last > *window.end() {
            return None;
        }
        let blocking = occupied
            .iter()
            .filter(|range| range.start() <= range.end())
            .filter(|range| *range.start() <= last && at <= *range.end())
            .map(|range| *range.end())
            .max();
        match blocking {
            None => return Some(at),
            Some(end) => at = align_up(end.checked_add(1)?, size)?,
        }
    }
}

/// A memory range a function's configuration says it decodes or forwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// A bridge's memory or prefetchable window, exactly as its base and
    /// limit registers give it.
    Window(RangeInclusive<u64>),
    /// An assigned memory BAR at `base`. Its registers give no size without
    /// writing them, which only the function's owner may do.
    Bar { base: u64 },
    /// An assigned SR-IOV VF BAR at `base`, repeated for up to `vfs` VFs.
    VfBar { base: u64, vfs: u16 },
}

/// Why a function's configuration could not be read for its claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimError<E> {
    Read(E),
    /// The identity reads all ones: the function no longer answers.
    Absent,
    /// A header layout other than an endpoint's or a PCI-to-PCI bridge's,
    /// such as CardBus, whose windows this does not decode.
    Layout(u8),
}

const SRIOV: u32 = 0x0010;
/// Extended capabilities fit 4 KiB in dwords from 0x100 at most this often.
const EXTENDED_STEPS: usize = (4096 - 0x100) / 4;

/// The memory a function claims, from its configuration dwords as
/// `read(offset)` returns them: its assigned memory BARs, a bridge's memory
/// and prefetchable windows, and its SR-IOV VF BARs. A BAR at 0 is
/// unassigned and claims nothing; I/O BARs claim no memory.
pub fn claims<E>(mut read: impl FnMut(u16) -> Result<u32, E>) -> Result<Vec<Claim>, ClaimError<E>> {
    let mut read = |offset| read(offset).map_err(ClaimError::Read);
    if read(0)? == u32::MAX {
        return Err(ClaimError::Absent);
    }
    let layout = ((read(0x0c)? >> 16) & 0x7f) as u8;
    let bars = match layout {
        0 => 6,
        1 => 2,
        other => return Err(ClaimError::Layout(other)),
    };
    let mut claims = Vec::new();
    for base in memory_bars(0x10, bars, &mut read)? {
        claims.push(Claim::Bar { base });
    }
    if layout == 1 {
        let memory = read(0x20)?;
        let prefetchable = read(0x24)?;
        let (upper_base, upper_limit) = if prefetchable & 0xf == 1 {
            (read(0x28)?, read(0x2c)?)
        } else {
            (0, 0)
        };
        claims.extend(
            bridge_windows(memory, prefetchable, upper_base, upper_limit)
                .into_iter()
                .flatten()
                .map(Claim::Window),
        );
    }
    let mut offset = 0x100u16;
    for _ in 0..EXTENDED_STEPS {
        let header = read(offset)?;
        if header == 0 || header == u32::MAX {
            break;
        }
        if header & 0xffff == SRIOV {
            let vfs = (read(offset + 0x0c)? >> 16) as u16;
            for base in memory_bars(offset + 0x24, 6, &mut read)? {
                claims.push(Claim::VfBar { base, vfs });
            }
        }
        let next = ((header >> 20) & 0xffc) as u16;
        if next < 0x100 {
            break;
        }
        offset = next;
    }
    Ok(claims)
}

/// The assigned bases of the `count` BAR registers from `first`: a 64-bit
/// BAR takes the next register as its upper half; a 64-bit BAR whose upper
/// half would lie past the last register is malformed and left out.
fn memory_bars<E>(
    first: u16,
    count: u16,
    read: &mut impl FnMut(u16) -> Result<u32, ClaimError<E>>,
) -> Result<Vec<u64>, ClaimError<E>> {
    let mut bases = Vec::new();
    let mut index = 0;
    while index < count {
        let low = read(first + 4 * index)?;
        if low & 1 != 0 {
            index += 1;
            continue;
        }
        let wide = (low >> 1) & 3 == 2;
        if wide && index + 1 == count {
            break;
        }
        let high = if wide {
            read(first + 4 * (index + 1))?
        } else {
            0
        };
        let base = u64::from(high) << 32 | u64::from(low & !0xf);
        if base != 0 {
            bases.push(base);
        }
        index += if wide { 2 } else { 1 };
    }
    Ok(bases)
}

/// A PCI-to-PCI bridge's memory and prefetchable windows from its base and
/// limit dwords at 0x20 and 0x24 and the prefetchable upper halves at 0x28
/// and 0x2c, as Linux `pci_read_bridge_mmio(_pref)` decodes them. A base
/// above its limit is a closed window.
pub fn bridge_windows(
    memory: u32,
    prefetchable: u32,
    upper_base: u32,
    upper_limit: u32,
) -> [Option<RangeInclusive<u64>>; 2] {
    let window = |dword: u32, upper_base: u32, upper_limit: u32| {
        let base = u64::from(upper_base) << 32 | u64::from(dword & 0xfff0) << 16;
        let limit = u64::from(upper_limit) << 32 | u64::from(dword & 0xfff0_0000) | 0xf_ffff;
        (base <= limit).then_some(base..=limit)
    };
    let wide = prefetchable & 0xf == 1;
    [
        window(memory, 0, 0),
        if wide {
            window(prefetchable, upper_base, upper_limit)
        } else {
            window(prefetchable, 0, 0)
        },
    ]
}

/// The memory `claim` may occupy. A window is exact. A BAR inside one of
/// the `known` ranges, which give sizes the firmware recorded or this boot
/// assigned, is covered by it already. Any other BAR may be as large as its
/// base's alignment allows, as a BAR's base is aligned to its size; a VF
/// BAR repeats that for each VF. The bound may overstate, never understate.
pub fn occupied_by(claim: &Claim, known: &[RangeInclusive<u64>]) -> Option<RangeInclusive<u64>> {
    let (base, copies) = match *claim {
        Claim::Window(ref window) => return Some(window.clone()),
        Claim::Bar { base } if known.iter().any(|range| range.contains(&base)) => return None,
        Claim::Bar { base } => (base, 1),
        Claim::VfBar { base, vfs } => (base, u64::from(vfs.max(1))),
    };
    let size = 1u64
        .checked_shl(base.trailing_zeros())
        .and_then(|size| size.checked_mul(copies));
    let end = size
        .and_then(|size| base.checked_add(size - 1))
        .unwrap_or(u64::MAX);
    Some(base..=end)
}

// The windows and taken ranges are slices of ranges, often of one.
#[allow(clippy::single_range_in_vec_init)]
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const WINDOW_64: RangeInclusive<u64> = 0x40_0000_0000..=0x7f_ffff_ffff;
    const WINDOW_32: RangeInclusive<u64> = 0xa080_0000..=0xbfff_ffff;

    #[test]
    fn a_64_bit_bar_takes_the_start_of_the_free_high_window() {
        assert_eq!(
            place(&[WINDOW_32, WINDOW_64], &[], 0x1000, true),
            Ok(0x40_0000_0000)
        );
    }

    #[test]
    fn occupied_ranges_are_skipped() {
        // The P1 Gen 6's GPU, xHCI and Wi-Fi BARs, and what Linux found
        // below 0x4017000000.
        let occupied = [
            0x64_5100_0000..=0x64_5353_ffff,
            0x40_0000_0000..=0x40_16ff_ffff,
        ];
        assert_eq!(
            place(&[WINDOW_64], &occupied, 0x1000, true),
            Ok(0x40_1700_0000)
        );
        // The next one goes right after the first.
        let occupied = [
            0x40_0000_0000..=0x40_16ff_ffff,
            0x40_1700_0000..=0x40_1700_0fff,
        ];
        assert_eq!(
            place(&[WINDOW_64], &occupied, 0x1000, true),
            Ok(0x40_1700_1000)
        );
    }

    #[test]
    fn the_range_is_naturally_aligned() {
        let occupied = [0x40_0000_0000..=0x40_0000_0fff];
        assert_eq!(
            place(&[WINDOW_64], &occupied, 0x10_0000, true),
            Ok(0x40_0010_0000)
        );
        // A window that starts unaligned rounds up.
        assert_eq!(
            place(&[0x40_0000_1000..=0x40_00ff_ffff], &[], 0x4000, true),
            Ok(0x40_0000_4000)
        );
    }

    #[test]
    fn sizes_that_are_no_page_power_of_two_are_refused() {
        assert_eq!(place(&[WINDOW_64], &[], 0x800, true), Err(Refusal::Size));
        assert_eq!(place(&[WINDOW_64], &[], 0x3000, true), Err(Refusal::Size));
        assert_eq!(place(&[WINDOW_64], &[], 0, true), Err(Refusal::Size));
    }

    #[test]
    fn a_full_window_is_refused() {
        assert_eq!(
            place(&[WINDOW_64], &[WINDOW_64], 0x1000, true),
            Err(Refusal::NoSpace)
        );
        assert_eq!(place(&[], &[], 0x1000, true), Err(Refusal::NoSpace));
        // A gap smaller than the size, or unaligned for it, is no space.
        let window = 0x40_0000_0000..=0x40_0000_ffff;
        let occupied = [
            0x40_0000_0000..=0x40_0000_0fff,
            0x40_0000_9000..=0x40_0000_ffff,
        ];
        assert_eq!(
            place(&[window], &occupied, 0x8000, true),
            Err(Refusal::NoSpace)
        );
    }

    #[test]
    fn a_32_bit_bar_stays_below_4_gib() {
        assert_eq!(
            place(&[WINDOW_64, WINDOW_32], &[], 0x1000, false),
            Ok(0xa080_0000)
        );
        assert_eq!(
            place(&[WINDOW_64], &[], 0x1000, false),
            Err(Refusal::NoSpace)
        );
        // A window that straddles 4 GiB only lends its low part.
        let straddling = 0xffff_e000..=0x1_0000_ffff;
        assert_eq!(
            place(core::slice::from_ref(&straddling), &[], 0x2000, false),
            Ok(0xffff_e000)
        );
        assert_eq!(
            place(&[straddling], &[0xffff_e000..=0xffff_efff], 0x2000, false),
            Err(Refusal::NoSpace)
        );
    }

    #[test]
    fn a_64_bit_bar_falls_back_below_4_gib() {
        assert_eq!(
            place(&[WINDOW_32, WINDOW_64], &[WINDOW_64], 0x1000, true),
            Ok(0xa080_0000)
        );
    }

    #[test]
    fn nothing_is_placed_below_1_mib() {
        assert_eq!(
            place(&[0..=0xbfff_ffff], &[], 0x1000, false),
            Ok(LEGACY_END)
        );
    }

    #[test]
    fn bridge_windows_are_avoided() {
        // A root port forwarding 0x4000000000-0x400fffffff prefetchable and
        // 0xa0800000-0xa08fffff non-prefetchable.
        let windows = bridge_windows(0xa080_a080, 0x0ff1_0001, 0x40, 0x40);
        assert_eq!(
            windows,
            [
                Some(0xa080_0000..=0xa08f_ffff),
                Some(0x40_0000_0000..=0x40_0fff_ffff)
            ]
        );
        let occupied: Vec<_> = windows.into_iter().flatten().collect();
        assert_eq!(
            place(&[WINDOW_64], &occupied, 0x1000, true),
            Ok(0x40_1000_0000)
        );
        assert_eq!(
            place(&[WINDOW_32], &occupied, 0x1000, false),
            Ok(0xa090_0000)
        );
    }

    #[test]
    fn closed_bridge_windows_claim_nothing() {
        // Base above limit, as firmware closes a window.
        assert_eq!(bridge_windows(0x0000_fff0, 0x0001_fff1, 0, 0), [None, None]);
        // A 32-bit prefetchable window ignores the upper registers.
        assert_eq!(
            bridge_windows(0x0000_fff0, 0xe0f0_e000, 0x40, 0x40),
            [None, Some(0xe000_0000..=0xe0ff_ffff)]
        );
    }

    #[test]
    fn the_top_of_the_address_space_does_not_overflow() {
        let top = 0xffff_ffff_ffff_0000..=u64::MAX;
        assert_eq!(
            place(core::slice::from_ref(&top), &[], 0x1_0000, true),
            Ok(0xffff_ffff_ffff_0000)
        );
        assert_eq!(
            place(
                core::slice::from_ref(&top),
                core::slice::from_ref(&top),
                0x1000,
                true
            ),
            Err(Refusal::NoSpace)
        );
        // An occupied range ending at the top ends the walk.
        assert_eq!(
            place(
                &[top],
                &[
                    0xffff_ffff_ffff_f000..=u64::MAX,
                    0xffff_ffff_ffff_0000..=0xffff_ffff_ffff_0fff
                ],
                0x1000,
                true
            ),
            Ok(0xffff_ffff_ffff_1000)
        );
        // A size larger than what is left above the window's start.
        assert_eq!(
            place(&[0xffff_ffff_f000_0000..=u64::MAX], &[], 1 << 63, true),
            Err(Refusal::NoSpace)
        );
        assert_eq!(
            place(&[FOUR_GIB..=u64::MAX], &[], 1 << 63, true),
            Ok(1 << 63)
        );
    }

    #[test]
    fn empty_occupied_ranges_block_nothing() {
        #[allow(clippy::reversed_empty_ranges)]
        let empty = 0x40_0000_1000..=0x40_0000_0000;
        assert_eq!(
            place(&[WINDOW_64], &[empty], 0x1000, true),
            Ok(0x40_0000_0000)
        );
    }

    /// A configuration space of dwords, all ones where unset past the
    /// header, as an absent extended space reads.
    fn space(dwords: &[(u16, u32)]) -> impl FnMut(u16) -> Result<u32, ()> + '_ {
        |offset| {
            Ok(dwords
                .iter()
                .find(|(at, _)| *at == offset)
                .map_or(if offset >= 0x100 { u32::MAX } else { 0 }, |(_, value)| {
                    *value
                }))
        }
    }

    #[test]
    fn an_endpoint_claims_its_assigned_memory_bars() {
        // The P1 Gen 6's GPU: a 64-bit BAR0, a 64-bit prefetchable BAR2,
        // an I/O BAR4, and the LPSS-like unassigned BAR at 0 claims nothing.
        let config = [
            (0x00, 0xa7a0_8086),
            (0x10, 0x5100_0004),
            (0x14, 0x64),
            (0x18, 0x0000_000c),
            (0x1c, 0x40),
            (0x20, 0x0000_4001),
        ];
        assert_eq!(
            claims(space(&config)),
            Ok(vec![
                Claim::Bar {
                    base: 0x64_5100_0000
                },
                Claim::Bar {
                    base: 0x40_0000_0000
                }
            ])
        );
        let unassigned = [(0x00, 0x7a4c_8086), (0x10, 0x4)];
        assert_eq!(claims(space(&unassigned)), Ok(vec![]));
    }

    #[test]
    fn a_bridge_claims_its_bars_and_windows() {
        let config = [
            (0x00, 0x7a38_8086),
            (0x0c, 0x0001_0000),
            (0x10, 0xa0a0_0000),
            (0x20, 0xa080_a080),
            (0x24, 0x0ff1_0001),
            (0x28, 0x40),
            (0x2c, 0x40),
        ];
        assert_eq!(
            claims(space(&config)),
            Ok(vec![
                Claim::Bar { base: 0xa0a0_0000 },
                Claim::Window(0xa080_0000..=0xa08f_ffff),
                Claim::Window(0x40_0000_0000..=0x40_0fff_ffff),
            ])
        );
    }

    #[test]
    fn sriov_vf_bars_are_claimed() {
        let config = [
            (0x00, 0xa7a0_8086),
            (0x100, 0x1400_0001),
            (0x140, 0x0000_0010),
            (0x14c, 0x0007_0000),
            (0x164, 0x0000_000c),
            (0x168, 0x41),
        ];
        assert_eq!(
            claims(space(&config)),
            Ok(vec![Claim::VfBar {
                base: 0x41_0000_0000,
                vfs: 7
            }])
        );
    }

    #[test]
    fn absent_and_cardbus_functions_are_refused() {
        assert_eq!(claims(space(&[(0x00, u32::MAX)])), Err(ClaimError::Absent));
        assert_eq!(
            claims(space(&[(0x00, 0x1234_8086), (0x0c, 0x0082_0000)])),
            Err(ClaimError::Layout(2))
        );
    }

    #[test]
    fn unknown_bar_sizes_are_bounded_by_alignment() {
        assert_eq!(
            occupied_by(
                &Claim::Bar {
                    base: 0x64_5100_0000
                },
                &[]
            ),
            Some(0x64_5100_0000..=0x64_51ff_ffff)
        );
        // The firmware's record of its size covers it instead.
        assert_eq!(
            occupied_by(
                &Claim::Bar {
                    base: 0x64_5100_0000
                },
                &[0x64_5100_0000..=0x64_51ff_ffff]
            ),
            None
        );
        // Seven VFs of up to 4 GiB each.
        assert_eq!(
            occupied_by(
                &Claim::VfBar {
                    base: 0x41_0000_0000,
                    vfs: 7
                },
                &[0x41_0000_0000..=0x41_0000_0fff]
            ),
            Some(0x41_0000_0000..=0x47_ffff_ffff)
        );
        // A bound past the top of the address space ends there.
        assert_eq!(
            occupied_by(&Claim::Bar { base: 1 << 63 }, &[]),
            Some((1 << 63)..=u64::MAX)
        );
        assert_eq!(
            occupied_by(
                &Claim::VfBar {
                    base: 1 << 62,
                    vfs: 9
                },
                &[]
            ),
            Some((1 << 62)..=u64::MAX)
        );
        assert_eq!(occupied_by(&Claim::Window(5..=9), &[]), Some(5..=9));
    }
}
