// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_IRQCHIP_IOAPIC;
use kvm_bindings::{
    KVM_IRQ_ROUTING_IRQCHIP, KVM_IRQ_ROUTING_MSI, KVM_MSI_VALID_DEVID, KvmIrqRouting,
    kvm_irq_routing_entry, kvm_userspace_memory_region,
};
use kvm_ioctls::VmFd;
use log::debug;
use serde::{Deserialize, Serialize};
use vmm_sys_util::errno;
use vmm_sys_util::eventfd::EventFd;

pub use crate::arch::{ArchVm as Vm, ArchVmError, VmState};
use crate::arch::{GSI_MSI_END, host_page_size};
use crate::logger::info;
use crate::pci::{DeviceRelocation, DeviceRelocationError, PciDevice};
use crate::persist::CreateSnapshotError;
use crate::utils::get_page_size;
use crate::vmm_config::snapshot::SnapshotType;
use crate::vstate::bus::Bus;
use crate::vstate::interrupts::{InterruptError, MsixVector, MsixVectorConfig, MsixVectorGroup};
use crate::vstate::memory::{
    DirtyMemoryRange, DirtyMemoryRanges, GuestMemory, GuestMemoryExtension, GuestMemoryMmap,
    GuestMemoryRegion, GuestMemoryState, GuestRegionMmap, GuestRegionMmapExt, MemoryError,
};
use crate::vstate::resources::ResourceAllocator;
use crate::vstate::vcpu::VcpuError;
use crate::{DirtyBitmap, Vcpu, mem_size_mib};

#[derive(Debug, Serialize, Deserialize)]
/// A struct representing an interrupt line used by some device of the microVM
pub struct RoutingEntry {
    entry: kvm_irq_routing_entry,
    masked: bool,
}

/// Architecture independent parts of a VM.
#[derive(Debug)]
pub struct VmCommon {
    /// The KVM file descriptor used to access this Vm.
    pub fd: VmFd,
    max_memslots: u32,
    /// The guest memory of this Vm.
    pub guest_memory: GuestMemoryMmap,
    next_kvm_slot: AtomicU32,
    /// Interrupts used by Vm's devices
    pub interrupts: Mutex<HashMap<u32, RoutingEntry>>,
    /// Allocator for VM resources
    pub resource_allocator: Mutex<ResourceAllocator>,
    /// MMIO bus
    pub mmio_bus: Arc<Bus>,
}

/// Errors associated with the wrappers over KVM ioctls.
/// Needs `rustfmt::skip` to make multiline comments work
#[rustfmt::skip]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VmError {
    /// Cannot set the memory regions: {0}
    SetUserMemoryRegion(kvm_ioctls::Error),
    /// Failed to create VM: {0}
    CreateVm(kvm_ioctls::Error),
    /// Failed to get KVM's dirty log: {0}
    GetDirtyLog(kvm_ioctls::Error),
    /// {0}
    Arch(#[from] ArchVmError),
    /// Error during eventfd operations: {0}
    EventFd(std::io::Error),
    /// Failed to create vcpu: {0}
    CreateVcpu(VcpuError),
    /// The number of configured slots is bigger than the maximum reported by KVM: {0}
    NotEnoughMemorySlots(u32),
    /// Failed to add a memory region: {0}
    InsertRegion(#[from] vm_memory::GuestRegionCollectionError),
    /// Error calling mincore: {0}
    Mincore(vmm_sys_util::errno::Error),
    /// Error reading /proc/self/pagemap: {0}
    Pagemap(std::io::Error),
    /// ResourceAllocator error: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
    /// MemoryError error: {0}
    MemoryError(#[from] MemoryError),
}

/// Contains Vm functions that are usable across CPU architectures
impl Vm {
    /// Create a KVM VM
    pub fn create_common(kvm: &crate::vstate::kvm::Kvm) -> Result<VmCommon, VmError> {
        // It is known that KVM_CREATE_VM occasionally fails with EINTR on heavily loaded machines
        // with many VMs.
        //
        // The behavior itself that KVM_CREATE_VM can return EINTR is intentional. This is because
        // the KVM_CREATE_VM path includes mm_take_all_locks() that is CPU intensive and all CPU
        // intensive syscalls should check for pending signals and return EINTR immediately to allow
        // userland to remain interactive.
        // https://lists.nongnu.org/archive/html/qemu-devel/2014-01/msg01740.html
        //
        // However, it is empirically confirmed that, even though there is no pending signal,
        // KVM_CREATE_VM returns EINTR.
        // https://lore.kernel.org/qemu-devel/8735e0s1zw.wl-maz@kernel.org/
        //
        // To mitigate it, QEMU does an infinite retry on EINTR that greatly improves reliabiliy:
        // - https://github.com/qemu/qemu/commit/94ccff133820552a859c0fb95e33a539e0b90a75
        // - https://github.com/qemu/qemu/commit/bbde13cd14ad4eec18529ce0bf5876058464e124
        //
        // Similarly, we do retries up to 5 times. Although Firecracker clients are also able to
        // retry, they have to start Firecracker from scratch. Doing retries in Firecracker makes
        // recovery faster and improves reliability.
        const MAX_ATTEMPTS: u32 = 5;
        let mut attempt = 1;
        let fd = loop {
            match kvm.fd.create_vm() {
                Ok(fd) => break fd,
                Err(e) if e.errno() == libc::EINTR && attempt < MAX_ATTEMPTS => {
                    info!("Attempt #{attempt} of KVM_CREATE_VM returned EINTR");
                    // Exponential backoff (1us, 2us, 4us, and 8us => 15us in total)
                    std::thread::sleep(std::time::Duration::from_micros(2u64.pow(attempt - 1)));
                }
                Err(e) => return Err(VmError::CreateVm(e)),
            }

            attempt += 1;
        };

        Ok(VmCommon {
            fd,
            max_memslots: kvm.max_nr_memslots(),
            guest_memory: GuestMemoryMmap::default(),
            next_kvm_slot: AtomicU32::new(0),
            interrupts: Mutex::new(HashMap::with_capacity(GSI_MSI_END as usize + 1)),
            resource_allocator: Mutex::new(ResourceAllocator::new()),
            mmio_bus: Arc::new(Bus::new()),
        })
    }

    /// Creates the specified number of [`Vcpu`]s.
    ///
    /// The returned [`EventFd`] is written to whenever any of the vcpus exit.
    pub fn create_vcpus(&mut self, vcpu_count: u8) -> Result<(Vec<Vcpu>, EventFd), VmError> {
        self.arch_pre_create_vcpus(vcpu_count)?;

        let exit_evt = EventFd::new(libc::EFD_NONBLOCK).map_err(VmError::EventFd)?;

        let mut vcpus = Vec::with_capacity(vcpu_count as usize);
        for cpu_idx in 0..vcpu_count {
            let exit_evt = exit_evt.try_clone().map_err(VmError::EventFd)?;
            let vcpu = Vcpu::new(cpu_idx, self, exit_evt).map_err(VmError::CreateVcpu)?;
            vcpus.push(vcpu);
        }

        self.arch_post_create_vcpus(vcpu_count)?;

        Ok((vcpus, exit_evt))
    }

    /// Reserves the next `slot_cnt` contiguous kvm slot ids and returns the first one
    pub fn next_kvm_slot(&self, slot_cnt: u32) -> Option<u32> {
        let next = self
            .common
            .next_kvm_slot
            .fetch_add(slot_cnt, Ordering::Relaxed);
        if self.common.max_memslots <= next {
            None
        } else {
            Some(next)
        }
    }

    pub(crate) fn set_user_memory_region(
        &self,
        region: kvm_userspace_memory_region,
    ) -> Result<(), VmError> {
        // SAFETY: Safe because the fd is a valid KVM file descriptor.
        unsafe {
            self.fd()
                .set_user_memory_region(region)
                .map_err(VmError::SetUserMemoryRegion)
        }
    }

    fn register_memory_region(&mut self, region: Arc<GuestRegionMmapExt>) -> Result<(), VmError> {
        let new_guest_memory = self
            .common
            .guest_memory
            .insert_region(Arc::clone(&region))?;

        region
            .slots()
            .try_for_each(|(ref slot, plugged)| match plugged {
                // if the slot is plugged, add it to kvm user memory regions
                true => self.set_user_memory_region(slot.into()),
                // if the slot is not plugged, protect accesses to it
                false => slot.protect(true).map_err(VmError::MemoryError),
            })?;

        self.common.guest_memory = new_guest_memory;

        Ok(())
    }

    /// Register a list of new memory regions to this [`Vm`].
    pub fn register_dram_memory_regions(
        &mut self,
        regions: Vec<GuestRegionMmap>,
    ) -> Result<(), VmError> {
        for region in regions {
            let next_slot = self
                .next_kvm_slot(1)
                .ok_or(VmError::NotEnoughMemorySlots(self.common.max_memslots))?;

            let arcd_region =
                Arc::new(GuestRegionMmapExt::dram_from_mmap_region(region, next_slot));

            self.register_memory_region(arcd_region)?
        }

        Ok(())
    }

    /// Register a new hotpluggable region to this [`Vm`].
    pub fn register_hotpluggable_memory_region(
        &mut self,
        region: GuestRegionMmap,
        slot_size: usize,
    ) -> Result<(), VmError> {
        // caller should ensure the slot size divides the region length.
        assert!(region.len().is_multiple_of(slot_size as u64));
        let slot_cnt = (region.len() / (slot_size as u64))
            .try_into()
            .map_err(|_| VmError::NotEnoughMemorySlots(self.common.max_memslots))?;
        let slot_from = self
            .next_kvm_slot(slot_cnt)
            .ok_or(VmError::NotEnoughMemorySlots(self.common.max_memslots))?;
        let arcd_region = Arc::new(GuestRegionMmapExt::hotpluggable_from_mmap_region(
            region, slot_from, slot_size,
        ));

        self.register_memory_region(arcd_region)
    }

    /// Register a list of new memory regions to this [`Vm`].
    ///
    /// Note: regions and state.regions need to be in the same order.
    pub fn restore_memory_regions(
        &mut self,
        regions: Vec<GuestRegionMmap>,
        state: &GuestMemoryState,
    ) -> Result<(), VmError> {
        for (region, state) in regions.into_iter().zip(state.regions.iter()) {
            let slot_cnt = state
                .plugged
                .len()
                .try_into()
                .map_err(|_| VmError::NotEnoughMemorySlots(self.common.max_memslots))?;

            let next_slot = self
                .next_kvm_slot(slot_cnt)
                .ok_or(VmError::NotEnoughMemorySlots(self.common.max_memslots))?;

            let arcd_region = Arc::new(GuestRegionMmapExt::from_state(region, state, next_slot)?);

            self.register_memory_region(arcd_region)?
        }

        Ok(())
    }

    /// Gets a reference to the kvm file descriptor owned by this VM.
    pub fn fd(&self) -> &VmFd {
        &self.common.fd
    }

    /// Gets a reference to this [`Vm`]'s [`GuestMemoryMmap`] object
    pub fn guest_memory(&self) -> &GuestMemoryMmap {
        &self.common.guest_memory
    }

    /// Gets a mutable reference to this [`Vm`]'s [`ResourceAllocator`] object
    pub fn resource_allocator(&self) -> MutexGuard<'_, ResourceAllocator> {
        self.common
            .resource_allocator
            .lock()
            .expect("Poisoned lock")
    }

    /// Resets the KVM dirty bitmap for each of the guest's memory regions.
    pub fn reset_dirty_bitmap(&self) {
        self.guest_memory()
            .iter()
            .flat_map(|region| region.plugged_slots())
            .for_each(|mem_slot| {
                let _ = self.fd().get_dirty_log(mem_slot.slot, mem_slot.slice.len());
            });
    }

    /// Retrieves the KVM dirty bitmap for each of the guest's memory regions.
    pub fn get_dirty_bitmap(&self) -> Result<DirtyBitmap, VmError> {
        self.guest_memory()
            .iter()
            .flat_map(|region| region.plugged_slots())
            .map(|mem_slot| {
                let bitmap = match mem_slot.slice.bitmap() {
                    Some(_) => self
                        .fd()
                        .get_dirty_log(mem_slot.slot, mem_slot.slice.len())
                        .map_err(VmError::GetDirtyLog)?,
                    None => mincore_bitmap(
                        mem_slot.slice.ptr_guard_mut().as_ptr(),
                        mem_slot.slice.len(),
                    )?,
                };
                Ok((mem_slot.slot, bitmap))
            })
            .collect()
    }

    /// Returns dirty memory ranges without logically clearing dirty state.
    ///
    /// Reading KVM's dirty log clears KVM's internal bits. Preserve those bits
    /// in Firecracker's internal bitmap before returning the ranges so a later
    /// snapshot still sees the pages if the external consumer fails. On
    /// `MAP_PRIVATE` regions, non-resident and `Private_Clean` file pages are
    /// filtered out via `/proc/self/pagemap` (see [`filter_dirty_ranges_by_pagemap`]).
    pub fn get_dirty_memory_ranges_preserve(&self) -> Result<DirtyMemoryRanges, VmError> {
        let dirty_bitmap = self.get_dirty_bitmap()?;
        let page_size = get_page_size().map_err(MemoryError::PageSize)?;
        self.guest_memory()
            .store_dirty_bitmap(&dirty_bitmap, page_size);
        let ranges = self
            .guest_memory()
            .dirty_memory_ranges(&dirty_bitmap, page_size)
            .map_err(VmError::MemoryError)?;

        if !ranges.ranges.is_empty()
            && self
                .guest_memory()
                .iter()
                .any(|region| PagemapFilter::for_region(region) != PagemapFilter::Skip)
        {
            return filter_dirty_ranges_by_pagemap(self.guest_memory(), ranges);
        }

        Ok(ranges)
    }

    /// Takes a snapshot of the virtual machine running inside the given [`Vmm`] and saves it to
    /// `mem_file_path`.
    ///
    /// If `snapshot_type` is [`SnapshotType::Diff`], and `mem_file_path` exists and is a snapshot
    /// file of matching size, then the diff snapshot will be directly merged into the existing
    /// snapshot. Otherwise, existing files are simply overwritten.
    pub(crate) fn snapshot_memory_to_file(
        &self,
        mem_file_path: &Path,
        snapshot_type: SnapshotType,
    ) -> Result<(), CreateSnapshotError> {
        use self::CreateSnapshotError::*;

        // Need to check this here, as we create the file in the line below
        let file_existed = mem_file_path.exists();

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(mem_file_path)
            .map_err(|err| MemoryBackingFile("open", err))?;

        // Determine what size our total memory area is.
        let mem_size_mib = mem_size_mib(self.guest_memory());
        let expected_size = mem_size_mib * 1024 * 1024;

        if file_existed {
            let file_size = file
                .metadata()
                .map_err(|e| MemoryBackingFile("get_metadata", e))?
                .len();

            // Here we only truncate the file if the size mismatches.
            // - For full snapshots, the entire file's contents will be overwritten anyway. We have
            //   to avoid truncating here to deal with the edge case where it represents the
            //   snapshot file from which this very microVM was loaded (as modifying the memory file
            //   would be reflected in the mmap of the file, meaning a truncate operation would zero
            //   out guest memory, and thus corrupt the VM).
            // - For diff snapshots, we want to merge the diff layer directly into the file.
            if file_size != expected_size {
                file.set_len(0)
                    .map_err(|err| MemoryBackingFile("truncate", err))?;
            }
        }

        // Set the length of the file to the full size of the memory area.
        file.set_len(expected_size)
            .map_err(|e| MemoryBackingFile("set_length", e))?;

        match snapshot_type {
            SnapshotType::Diff => {
                let dirty_bitmap = self.get_dirty_bitmap()?;
                self.guest_memory().dump_dirty(&mut file, &dirty_bitmap)?;
            }
            SnapshotType::Full => {
                self.guest_memory().dump(&mut file)?;
                self.reset_dirty_bitmap();
                self.guest_memory().reset_dirty();
            }
        };

        file.flush()
            .map_err(|err| MemoryBackingFile("flush", err))?;
        file.sync_all()
            .map_err(|err| MemoryBackingFile("sync_all", err))
    }

    /// Register a device IRQ
    pub fn register_irq(&self, fd: &EventFd, gsi: u32) -> Result<(), errno::Error> {
        self.common.fd.register_irqfd(fd, gsi)?;

        let mut entry = kvm_irq_routing_entry {
            gsi,
            type_: KVM_IRQ_ROUTING_IRQCHIP,
            ..Default::default()
        };
        #[cfg(target_arch = "x86_64")]
        {
            entry.u.irqchip.irqchip = KVM_IRQCHIP_IOAPIC;
        }
        #[cfg(target_arch = "aarch64")]
        {
            entry.u.irqchip.irqchip = 0;
        }
        entry.u.irqchip.pin = gsi;

        self.common
            .interrupts
            .lock()
            .expect("Poisoned lock")
            .insert(
                gsi,
                RoutingEntry {
                    entry,
                    masked: false,
                },
            );
        Ok(())
    }

    /// Register an MSI device interrupt
    pub fn register_msi(
        &self,
        route: &MsixVector,
        masked: bool,
        config: MsixVectorConfig,
    ) -> Result<(), errno::Error> {
        let mut entry = kvm_irq_routing_entry {
            gsi: route.gsi,
            type_: KVM_IRQ_ROUTING_MSI,
            ..Default::default()
        };
        entry.u.msi.address_lo = config.low_addr;
        entry.u.msi.address_hi = config.high_addr;
        entry.u.msi.data = config.data;

        if self.common.fd.check_extension(kvm_ioctls::Cap::MsiDevid) {
            // According to KVM documentation:
            // https://docs.kernel.org/virt/kvm/api.html#kvm-set-gsi-routing
            //
            // if the capability is set, we need to set the flag and provide a valid unique device
            // ID. "For PCI, this is usually a BDF identifier in the lower 16 bits".
            //
            // The layout of `config.devid` is:
            //
            // |---- 16 bits ----|-- 8 bits --|-- 5 bits --|-- 3 bits --|
            // |      segment    |     bus    |   device   |  function  |
            //
            // For the time being, we are using a single PCI segment and a single bus per segment
            // so just passing config.devid should be fine.
            entry.flags = KVM_MSI_VALID_DEVID;
            entry.u.msi.__bindgen_anon_1.devid = config.devid;
        }

        self.common
            .interrupts
            .lock()
            .expect("Poisoned lock")
            .insert(route.gsi, RoutingEntry { entry, masked });

        Ok(())
    }

    /// Create a group of MSI-X interrupts
    pub fn create_msix_group(vm: Arc<Vm>, count: u16) -> Result<MsixVectorGroup, InterruptError> {
        debug!("Creating new MSI group with {count} vectors");
        let mut vectors = Vec::with_capacity(count as usize);
        for gsi in vm
            .resource_allocator()
            .allocate_gsi_msi(count as u32)?
            .iter()
        {
            vectors.push(MsixVector::new(*gsi, false)?);
        }

        Ok(MsixVectorGroup { vm, vectors })
    }

    /// Set GSI routes to KVM
    pub fn set_gsi_routes(&self) -> Result<(), InterruptError> {
        let entries = self.common.interrupts.lock().expect("Poisoned lock");
        let mut routes = KvmIrqRouting::new(0)?;

        for entry in entries.values() {
            if entry.masked {
                continue;
            }
            routes.push(entry.entry)?;
        }

        self.common.fd.set_gsi_routing(&routes)?;
        Ok(())
    }
}

/// Use `mincore(2)` to overapproximate the dirty bitmap for the given memslot. To be used
/// if a diff snapshot is requested, but dirty page tracking wasn't enabled.
fn mincore_bitmap(addr: *mut u8, len: usize) -> Result<Vec<u64>, VmError> {
    // TODO: Once Host 5.10 goes out of support, we can make this more robust and work on
    // swap-enabled systems, by doing mlock2(MLOCK_ONFAULT)/munlock() in this function (to
    // force swapped-out pages to get paged in, so that mincore will consider them incore).
    // However, on AMD (m6a/m7a) 5.10, doing so introduces a 100%/30ms regression to snapshot
    // creation, even if swap is disabled, so currently it cannot be done.

    // Mincore always works at PAGE_SIZE granularity, even if the VMA we are dealing with
    // is a hugetlbfs VMA (e.g. to report a single hugepage as "present", mincore will
    // give us 512 4k markers with the lowest bit set).
    let page_size = host_page_size();
    let mut mincore_bitmap = vec![0u8; len / page_size];
    let mut bitmap = vec![0u64; (len / page_size).div_ceil(64)];

    // SAFETY: The safety invariants of GuestRegionMmap ensure that region.as_ptr() is a valid
    // userspace mapping of size region.len() bytes. The bitmap has exactly one byte for each
    // page in this userspace mapping. Note that mincore does not operate on bitmaps like
    // KVM_MEM_LOG_DIRTY_PAGES, but rather it uses 8 bits per page (e.g. 1 byte), setting the
    // least significant bit to 1 if the page corresponding to a byte is in core (available in
    // the page cache and resolvable via just a minor page fault).
    let r = unsafe { libc::mincore(addr.cast(), len, mincore_bitmap.as_mut_ptr()) };

    if r != 0 {
        return Err(VmError::Mincore(vmm_sys_util::errno::Error::last()));
    }

    for (page_idx, b) in mincore_bitmap.iter().enumerate() {
        bitmap[page_idx / 64] |= (*b as u64 & 0x1) << (page_idx as u64 % 64);
    }

    Ok(bitmap)
}

// Linux `/proc/self/pagemap` entry bits (see Documentation/admin-guide/mm/pagemap.rst).
const PAGEMAP_PRESENT: u64 = 1 << 63;
const PAGEMAP_SWAPPED: u64 = 1 << 62;
const PAGEMAP_FILE: u64 = 1 << 61;

/// How `/proc/self/pagemap` filters dirty pages of a guest memory region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PagemapFilter {
    /// `MAP_SHARED` mappings (e.g. memfd): do not filter. Swapped-out shmem pages have their
    /// PTEs cleared and are indistinguishable from never-allocated pages in pagemap, and
    /// modified pages also have `PAGEMAP_FILE` set.
    Skip,
    /// `MAP_PRIVATE` anonymous mappings: keep resident (`PRESENT`) and swapped-out (`SWAPPED`)
    /// pages, dropping pages that were never faulted or discarded via `MADV_DONTNEED`.
    Anonymous,
    /// `MAP_PRIVATE` file-backed mappings (snapshot restore): additionally drop present file
    /// pages (`PRESENT | FILE`), whose contents match the backing file.
    PrivateFile,
}

impl PagemapFilter {
    fn for_region(region: &GuestRegionMmapExt) -> Self {
        if (region.flags() & libc::MAP_TYPE) != libc::MAP_PRIVATE {
            return Self::Skip;
        }
        if region.file_offset().is_some() {
            Self::PrivateFile
        } else {
            Self::Anonymous
        }
    }

    fn keep_page(self, entry: u64) -> bool {
        match self {
            Self::Skip => true,
            Self::Anonymous => (entry & (PAGEMAP_PRESENT | PAGEMAP_SWAPPED)) != 0,
            Self::PrivateFile => {
                (entry & PAGEMAP_SWAPPED) != 0
                    || (entry & (PAGEMAP_PRESENT | PAGEMAP_FILE)) == PAGEMAP_PRESENT
            }
        }
    }
}

/// Filters out discarded and unmodified pages from `MAP_PRIVATE` guest memory regions via
/// `/proc/self/pagemap` without triggering page faults (unlike `mincore(2)`, which still reports
/// host page-cache hits after `madvise(MADV_DONTNEED)`):
/// - `MAP_PRIVATE` regions omit pages that are neither `PRESENT` nor `SWAPPED` (never faulted or
///   discarded by virtio-balloon free page reporting).
/// - `MAP_PRIVATE` file-backed regions additionally omit `PRESENT | FILE` (`Private_Clean`) pages
///   matching the snapshot backing file, including `write -> MADV_DONTNEED -> read` sequences.
///   Because balloon-discarded pages have unspecified guest contents, retaining the last committed
///   baseline version (including across `PUT /vm/dirty-memory-ranges/clear`) remains valid until
///   the guest writes to the page again.
/// - `MAP_SHARED` regions and hosts without `/proc/self/pagemap` are returned unfiltered.
///   Firecracker's sticky `AtomicBitmap` is left untouched to avoid racing with `mark_dirty`.
fn filter_dirty_ranges_by_pagemap(
    guest_memory: &GuestMemoryMmap,
    dirty_ranges: DirtyMemoryRanges,
) -> Result<DirtyMemoryRanges, VmError> {
    if dirty_ranges.ranges.is_empty() {
        return Ok(dirty_ranges);
    }

    let mut pagemap = match File::open("/proc/self/pagemap") {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            debug!("/proc/self/pagemap not found, skipping pagemap dirty range filtering");
            return Ok(dirty_ranges);
        }
        Err(err) => return Err(VmError::Pagemap(err)),
    };

    let page_size = dirty_ranges.page_size as u64;
    let entry_size = size_of::<u64>();
    let ranges = &dirty_ranges.ranges;
    let mut buf: Vec<u8> = Vec::new();
    let mut filtered = Vec::with_capacity(ranges.len());

    // `dirty_memory_ranges()` emits ranges in `guest_memory.iter()` order with monotonically
    // increasing `image_offset`, each contained within a single region's mmap (mmap HVAs
    // themselves are not necessarily in GPA order).
    let mut range_idx = 0;
    let mut region_image_offset = 0u64;
    for region in guest_memory.iter() {
        let region_start = region.as_ptr() as u64;
        let region_image_end = region_image_offset + region.len();

        let start_idx = range_idx;
        while range_idx < ranges.len() && ranges[range_idx].image_offset < region_image_end {
            let range = &ranges[range_idx];
            debug_assert!(range.image_offset >= region_image_offset);
            debug_assert!(range.image_offset + range.length <= region_image_end);
            debug_assert!(range.base_host_virt_addr >= region_start);
            debug_assert!(range.base_host_virt_addr + range.length <= region_start + region.len());
            range_idx += 1;
        }
        region_image_offset = region_image_end;
        let region_ranges = &ranges[start_idx..range_idx];
        if region_ranges.is_empty() {
            continue;
        }
        let filter = PagemapFilter::for_region(region);
        if filter == PagemapFilter::Skip {
            filtered.extend_from_slice(region_ranges);
            continue;
        }

        // Pagemap uses 8 bytes per page (e.g. 8 MiB for a 4 GiB region). Within the region,
        // only read the span covering its dirty ranges.
        let start_hva = region_ranges
            .iter()
            .map(|range| range.base_host_virt_addr)
            .min()
            .expect("region_ranges is non-empty");
        let end_hva = region_ranges
            .iter()
            .map(|range| range.base_host_virt_addr + range.length)
            .max()
            .expect("region_ranges is non-empty");

        let pagemap_offset = (start_hva / page_size) * (entry_size as u64);
        let buf_len = usize::try_from(((end_hva - start_hva) / page_size) * (entry_size as u64))
            .expect("pagemap buffer size fits in usize");
        buf.resize(buf_len, 0);
        pagemap
            .seek(SeekFrom::Start(pagemap_offset))
            .map_err(VmError::Pagemap)?;
        pagemap.read_exact(&mut buf).map_err(VmError::Pagemap)?;

        for range in region_ranges {
            debug_assert_eq!(range.base_host_virt_addr % page_size, 0);
            debug_assert_eq!(range.length % page_size, 0);

            let total_pages = range.length / page_size;
            let first_page = (range.base_host_virt_addr - start_hva) / page_size;
            let start_byte = usize::try_from(first_page * (entry_size as u64))
                .expect("pagemap buffer offset fits in usize");
            let byte_len = usize::try_from(total_pages * (entry_size as u64))
                .expect("pagemap slice length fits in usize");
            let entries = &buf[start_byte..start_byte + byte_len];

            let mut run_start: Option<u64> = None;
            for (idx, raw) in entries.chunks_exact(entry_size).enumerate() {
                let entry = u64::from_ne_bytes(raw.try_into().expect("8-byte pagemap entry"));
                let page_idx = idx as u64;

                if filter.keep_page(entry) {
                    run_start.get_or_insert(page_idx);
                } else if let Some(start) = run_start.take() {
                    filtered.push(DirtyMemoryRange {
                        base_host_virt_addr: range.base_host_virt_addr + start * page_size,
                        image_offset: range.image_offset + start * page_size,
                        length: (page_idx - start) * page_size,
                    });
                }
            }

            if let Some(start) = run_start {
                filtered.push(DirtyMemoryRange {
                    base_host_virt_addr: range.base_host_virt_addr + start * page_size,
                    image_offset: range.image_offset + start * page_size,
                    length: (total_pages - start) * page_size,
                });
            }
        }
    }
    debug_assert_eq!(range_idx, ranges.len(), "dirty ranges outside guest memory");

    Ok(DirtyMemoryRanges {
        page_size: dirty_ranges.page_size,
        memory_size: dirty_ranges.memory_size,
        ranges: filtered,
    })
}

impl DeviceRelocation for Vm {
    fn move_bar(
        &self,
        _old_base: u64,
        _new_base: u64,
        _len: u64,
        _pci_dev: &mut dyn PciDevice,
    ) -> Result<(), DeviceRelocationError> {
        Err(DeviceRelocationError::NotSupported)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::Ordering;

    use vm_memory::GuestAddress;
    use vm_memory::mmap::MmapRegionBuilder;

    use super::*;
    use crate::snapshot::Persist;
    use crate::test_utils::single_region_mem_raw;
    use crate::utils::mib_to_bytes;
    use crate::vstate::kvm::Kvm;
    use crate::vstate::memory::GuestRegionMmap;

    // Auxiliary function being used throughout the tests.
    pub(crate) fn setup_vm() -> (Kvm, Vm) {
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        let vm = Vm::new(&kvm).expect("Cannot create new vm");
        (kvm, vm)
    }

    // Auxiliary function being used throughout the tests.
    pub(crate) fn setup_vm_with_memory(mem_size: usize) -> (Kvm, Vm) {
        let (kvm, mut vm) = setup_vm();
        let gm = single_region_mem_raw(mem_size);
        vm.register_dram_memory_regions(gm).unwrap();
        (kvm, vm)
    }

    #[test]
    fn test_new() {
        // Testing with a valid /dev/kvm descriptor.
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        Vm::new(&kvm).unwrap();
    }

    #[test]
    fn test_register_memory_regions() {
        let (_, mut vm) = setup_vm();

        // Trying to set a memory region with a size that is not a multiple of GUEST_PAGE_SIZE
        // will result in error.
        let gm = single_region_mem_raw(0x10);
        let res = vm.register_dram_memory_regions(gm);
        assert_eq!(
            res.unwrap_err().to_string(),
            "Cannot set the memory regions: Invalid argument (os error 22)"
        );

        let gm = single_region_mem_raw(0x1000);
        let res = vm.register_dram_memory_regions(gm);
        res.unwrap();
    }

    #[test]
    fn test_too_many_regions() {
        let (kvm, mut vm) = setup_vm();
        let max_nr_regions = kvm.max_nr_memslots();

        // SAFETY: valid mmap parameters
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                0x1000,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };

        assert_ne!(ptr, libc::MAP_FAILED);

        for i in 0..=max_nr_regions {
            // SAFETY: we assert above that the ptr is valid, and the size matches what we passed to
            // mmap
            let region = unsafe {
                MmapRegionBuilder::new(0x1000)
                    .with_raw_mmap_pointer(ptr.cast())
                    .build()
                    .unwrap()
            };

            let region = GuestRegionMmap::new(region, GuestAddress(i as u64 * 0x1000)).unwrap();

            let res = vm.register_dram_memory_regions(vec![region]);

            if max_nr_regions <= i {
                assert!(
                    matches!(res, Err(VmError::NotEnoughMemorySlots(v)) if v == max_nr_regions),
                    "{:?} at iteration {}",
                    res,
                    i
                );
            } else {
                res.unwrap_or_else(|_| {
                    panic!(
                        "to be able to insert more regions in iteration {i} - max_nr_memslots: \
                         {max_nr_regions} - num_regions: {}",
                        vm.guest_memory().num_regions()
                    )
                });
            }
        }
    }

    #[test]
    fn test_create_vcpus() {
        let vcpu_count = 2;
        let (_, mut vm) = setup_vm_with_memory(mib_to_bytes(128));

        let (vcpu_vec, _) = vm.create_vcpus(vcpu_count).unwrap();

        assert_eq!(vcpu_vec.len(), vcpu_count as usize);
    }

    fn enable_irqchip(vm: &mut Vm) {
        #[cfg(target_arch = "x86_64")]
        vm.setup_irqchip().unwrap();
        #[cfg(target_arch = "aarch64")]
        vm.setup_irqchip(1).unwrap();
    }

    fn create_msix_group(vm: &Arc<Vm>) -> MsixVectorGroup {
        Vm::create_msix_group(vm.clone(), 4).unwrap()
    }

    #[test]
    fn test_msi_vector_group_new() {
        let (_, vm) = setup_vm_with_memory(mib_to_bytes(128));
        let vm = Arc::new(vm);
        let msix_group = create_msix_group(&vm);
        assert_eq!(msix_group.num_vectors(), 4);
    }

    #[test]
    fn test_msi_vector_group_enable_disable() {
        let (_, mut vm) = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&mut vm);
        let vm = Arc::new(vm);
        let msix_group = create_msix_group(&vm);

        // Initially all vectors are disabled
        for route in &msix_group.vectors {
            assert!(!route.enabled.load(Ordering::Acquire))
        }

        // Enable works
        msix_group.enable().unwrap();
        for route in &msix_group.vectors {
            assert!(route.enabled.load(Ordering::Acquire));
        }
        // Enabling an enabled group doesn't error out
        msix_group.enable().unwrap();

        // Disable works
        msix_group.disable().unwrap();
        for route in &msix_group.vectors {
            assert!(!route.enabled.load(Ordering::Acquire))
        }
        // Disabling a disabled group doesn't error out
    }

    #[test]
    fn test_msi_vector_group_trigger() {
        let (_, mut vm) = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&mut vm);

        let vm = Arc::new(vm);
        let msix_group = create_msix_group(&vm);

        // We can now trigger all vectors
        for i in 0..4 {
            msix_group.trigger(i).unwrap()
        }

        // We can't trigger an invalid vector
        msix_group.trigger(4).unwrap_err();
    }

    #[test]
    fn test_msi_vector_group_notifier() {
        let (_, vm) = setup_vm_with_memory(mib_to_bytes(128));
        let vm = Arc::new(vm);
        let msix_group = create_msix_group(&vm);

        for i in 0..4 {
            assert!(msix_group.notifier(i).is_some());
        }

        assert!(msix_group.notifier(4).is_none());
    }

    #[test]
    fn test_msi_vector_group_update_invalid_vector() {
        let (_, mut vm) = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&mut vm);
        let vm = Arc::new(vm);
        let msix_group = create_msix_group(&vm);
        let config = MsixVectorConfig {
            high_addr: 0x42,
            low_addr: 0x12,
            data: 0x12,
            devid: 0xafa,
        };
        msix_group.update(0, config, true, true).unwrap();
        msix_group.update(4, config, true, true).unwrap_err();
    }

    #[test]
    fn test_msi_vector_group_update() {
        let (_, mut vm) = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&mut vm);
        let vm = Arc::new(vm);
        assert!(vm.common.interrupts.lock().unwrap().is_empty());
        let msix_group = create_msix_group(&vm);

        // Set some configuration for the vectors. Initially all are masked
        let mut config = MsixVectorConfig {
            high_addr: 0x42,
            low_addr: 0x13,
            data: 0x12,
            devid: 0xafa,
        };
        for i in 0..4 {
            config.data = 0x12 * i;
            msix_group.update(i as usize, config, true, false).unwrap();
        }

        // All vectors should be disabled
        for vector in &msix_group.vectors {
            assert!(!vector.enabled.load(Ordering::Acquire));
        }

        for i in 0..4 {
            let gsi = crate::arch::GSI_MSI_START + i;
            let interrupts = vm.common.interrupts.lock().unwrap();
            let kvm_route = interrupts.get(&gsi).unwrap();
            assert!(kvm_route.masked);
            assert_eq!(kvm_route.entry.gsi, gsi);
            assert_eq!(kvm_route.entry.type_, KVM_IRQ_ROUTING_MSI);
            // SAFETY: because we know we setup MSI routes.
            unsafe {
                assert_eq!(kvm_route.entry.u.msi.address_hi, 0x42);
                assert_eq!(kvm_route.entry.u.msi.address_lo, 0x13);
                assert_eq!(kvm_route.entry.u.msi.data, 0x12 * i);
            }
        }

        // Simply enabling the vectors should not update the registered IRQ routes
        msix_group.enable().unwrap();
        for i in 0..4 {
            let gsi = crate::arch::GSI_MSI_START + i;
            let interrupts = vm.common.interrupts.lock().unwrap();
            let kvm_route = interrupts.get(&gsi).unwrap();
            assert!(kvm_route.masked);
            assert_eq!(kvm_route.entry.gsi, gsi);
            assert_eq!(kvm_route.entry.type_, KVM_IRQ_ROUTING_MSI);
            // SAFETY: because we know we setup MSI routes.
            unsafe {
                assert_eq!(kvm_route.entry.u.msi.address_hi, 0x42);
                assert_eq!(kvm_route.entry.u.msi.address_lo, 0x13);
                assert_eq!(kvm_route.entry.u.msi.data, 0x12 * i);
            }
        }

        // Updating the config of a vector should enable its route (and only its route)
        config.data = 0;
        msix_group.update(0, config, false, true).unwrap();
        for i in 0..4 {
            let gsi = crate::arch::GSI_MSI_START + i;
            let interrupts = vm.common.interrupts.lock().unwrap();
            let kvm_route = interrupts.get(&gsi).unwrap();
            assert_eq!(kvm_route.masked, i != 0);
            assert_eq!(kvm_route.entry.gsi, gsi);
            assert_eq!(kvm_route.entry.type_, KVM_IRQ_ROUTING_MSI);
            // SAFETY: because we know we setup MSI routes.
            unsafe {
                assert_eq!(kvm_route.entry.u.msi.address_hi, 0x42);
                assert_eq!(kvm_route.entry.u.msi.address_lo, 0x13);
                assert_eq!(kvm_route.entry.u.msi.data, 0x12 * i);
            }
        }
    }

    #[test]
    fn test_msi_vector_group_persistence() {
        let (_, mut vm) = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&mut vm);
        let vm = Arc::new(vm);
        let msix_group = create_msix_group(&vm);

        msix_group.enable().unwrap();
        let state = msix_group.save();
        let restored_group = MsixVectorGroup::restore(vm, &state).unwrap();

        assert_eq!(msix_group.num_vectors(), restored_group.num_vectors());
        // Even if an MSI group is enabled, we don't save it as such. During restoration, the PCI
        // transport will make sure the correct config is set for the vectors and enable them
        // accordingly.
        for (id, vector) in msix_group.vectors.iter().enumerate() {
            let new_vector = &restored_group.vectors[id];
            assert_eq!(vector.gsi, new_vector.gsi);
            assert!(!new_vector.enabled.load(Ordering::Acquire));
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_restore_state_resource_allocator() {
        use vm_allocator::AllocPolicy;

        let (_, mut vm) = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        // Allocate a GSI and some memory and make sure they are still allocated after restore
        let (gsi, range) = {
            let mut resource_allocator = vm.resource_allocator();

            let gsi = resource_allocator.allocate_gsi_msi(1).unwrap()[0];
            let range = resource_allocator
                .allocate_32bit_mmio_memory(1024, 1024, AllocPolicy::FirstMatch)
                .unwrap();
            (gsi, range)
        };

        let state = vm.save_state().unwrap();
        let serialized_data = bitcode::serialize(&state).unwrap();

        let restored_state: VmState = bitcode::deserialize(&serialized_data).unwrap();
        vm.restore_state(&restored_state, false).unwrap();

        let mut resource_allocator = vm.resource_allocator();
        let gsi_new = resource_allocator.allocate_gsi_msi(1).unwrap()[0];
        assert_eq!(gsi + 1, gsi_new);

        resource_allocator
            .allocate_32bit_mmio_memory(1024, 1024, AllocPolicy::ExactMatch(range))
            .unwrap_err();
        let range_new = resource_allocator
            .allocate_32bit_mmio_memory(1024, 1024, AllocPolicy::FirstMatch)
            .unwrap();
        assert_eq!(range + 1024, range_new);
    }

    #[test]
    fn test_get_dirty_memory_ranges_preserve_pagemap_filtering() {
        use vm_memory::Bytes;
        use vmm_sys_util::tempfile::TempFile;

        use crate::vmm_config::machine_config::HugePageConfig;
        use crate::vstate::memory;

        let page_size = get_page_size().unwrap();
        let gpa = |page: usize| GuestAddress((page * page_size) as u64);

        // Build two non-contiguous MAP_PRIVATE file-backed regions, one MAP_PRIVATE anonymous
        // region, and one MAP_SHARED memfd region in a single Vm to cover GPA/HVA gaps and all
        // PagemapFilter modes through the public entry point.
        let mut snap_file = TempFile::new().unwrap().into_file();
        snap_file.write_all(&vec![0x5au8; 6 * page_size]).unwrap();
        snap_file.sync_all().unwrap();
        let snap_regions = memory::snapshot_file(
            snap_file,
            [(gpa(0), 4 * page_size), (gpa(16), 2 * page_size)].into_iter(),
            true,
        )
        .unwrap();
        let anon_regions = memory::anonymous(
            [(gpa(32), 3 * page_size)].into_iter(),
            true,
            HugePageConfig::None,
        )
        .unwrap();
        let memfd_regions =
            memory::memfd_backed(&[(gpa(48), 2 * page_size)], true, HugePageConfig::None).unwrap();

        let (_, mut vm) = setup_vm();
        vm.register_dram_memory_regions(
            snap_regions
                .into_iter()
                .chain(anon_regions)
                .chain(memfd_regions)
                .collect(),
        )
        .unwrap();
        vm.reset_dirty_bitmap();
        let hvas: Vec<u64> = vm
            .guest_memory()
            .iter()
            .map(|region| region.as_ptr() as u64)
            .collect();

        // Snapshot region 0 (pages 0..4): page 0 CoW write; page 1 write -> discard;
        // page 2 write -> discard -> read (Private_Clean); page 3 untouched.
        for p in [0, 1, 2] {
            vm.guest_memory().write(&[0xa5], gpa(p)).unwrap();
        }
        vm.guest_memory()
            .discard_range(gpa(1), 2 * page_size)
            .unwrap();
        let mut byte = [0u8];
        vm.guest_memory().read(&mut byte, gpa(2)).unwrap();
        assert_eq!(byte[0], 0x5a);

        // Snapshot region 1 (GPA pages 16..18, image pages 4..6): page 16 discarded, page 17 CoW.
        vm.guest_memory().discard_range(gpa(16), page_size).unwrap();
        vm.guest_memory().write(&[0xa5], gpa(17)).unwrap();

        // Anonymous region (GPA pages 32..35, image pages 6..9): page 32 written, page 33 written
        // then discarded, page 34 read-faulted (shared zero page, PRESENT).
        vm.guest_memory().write(&[0xa5], gpa(32)).unwrap();
        vm.guest_memory().write(&[0xa5], gpa(33)).unwrap();
        vm.guest_memory().discard_range(gpa(33), page_size).unwrap();
        vm.guest_memory().read(&mut byte, gpa(34)).unwrap();
        assert_eq!(byte[0], 0);

        // MAP_SHARED memfd region (GPA pages 48..50, image pages 9..11): kept unfiltered.
        vm.guest_memory().write(&[0xa5], gpa(48)).unwrap();
        vm.guest_memory().discard_range(gpa(49), page_size).unwrap();

        for (start, pages) in [(0, 4), (16, 2), (32, 3), (48, 2)] {
            vm.guest_memory().mark_dirty(gpa(start), pages * page_size);
        }

        let ps = page_size as u64;
        let ranges = vm.get_dirty_memory_ranges_preserve().unwrap();
        assert_eq!(
            ranges.ranges,
            vec![
                DirtyMemoryRange {
                    base_host_virt_addr: hvas[0],
                    image_offset: 0,
                    length: ps,
                },
                DirtyMemoryRange {
                    base_host_virt_addr: hvas[1] + ps,
                    image_offset: 5 * ps,
                    length: ps,
                },
                DirtyMemoryRange {
                    base_host_virt_addr: hvas[2],
                    image_offset: 6 * ps,
                    length: ps,
                },
                DirtyMemoryRange {
                    base_host_virt_addr: hvas[2] + 2 * ps,
                    image_offset: 8 * ps,
                    length: ps,
                },
                DirtyMemoryRange {
                    base_host_virt_addr: hvas[3],
                    image_offset: 9 * ps,
                    length: 2 * ps,
                },
            ]
        );

        // Filtering itself must not fault discarded pages back into RSS (check region 1 page 0,
        // where no read fault-around occurred).
        let mut pagemap = File::open("/proc/self/pagemap").unwrap();
        let mut raw = [0u8; size_of::<u64>()];
        pagemap
            .seek(SeekFrom::Start((hvas[1] / ps) * (size_of::<u64>() as u64)))
            .unwrap();
        pagemap.read_exact(&mut raw).unwrap();
        assert_eq!(
            u64::from_ne_bytes(raw) & (PAGEMAP_PRESENT | PAGEMAP_SWAPPED),
            0
        );
    }
}
