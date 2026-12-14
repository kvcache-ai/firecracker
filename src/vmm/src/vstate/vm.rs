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
use std::sync::{Arc, Barrier, Mutex, MutexGuard};

#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_IRQCHIP_IOAPIC;
use kvm_bindings::{
    KVM_IRQ_ROUTING_IRQCHIP, KVM_IRQ_ROUTING_MSI, KVM_MSI_VALID_DEVID, KvmIrqRouting,
    kvm_irq_routing_entry, kvm_userspace_memory_region,
};
use kvm_ioctls::VmFd;
use serde::{Deserialize, Serialize};
use userfaultfd::Uffd;
use vm_memory::{GuestMemoryBackend, WriteVolatile};
use vmm_sys_util::errno;
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::terminal::Terminal;

use crate::arch::{GSI_MSI_END, host_page_size};
pub use crate::arch::{KvmVm, KvmVmError, VmState};
use crate::logger::{debug, info};
use crate::nitro_enclave::enclave_vm::EnclaveVm;
use crate::pci::PciSBDF;
use crate::pci::msix::MsixTableEntry;
use crate::persist::CreateSnapshotError;
use crate::vmm_config::snapshot::SnapshotType;
use crate::vstate::bus::Bus;
use crate::vstate::interrupts::{InterruptError, MsixVector, MsixVectorGroup};
use crate::vstate::kvm::Kvm;
use crate::vstate::memory::{DirtyMemoryRange, DirtyMemoryRanges};
use crate::vstate::memory::{
    GuestMemoryExtension, GuestMemoryMmap, GuestMemoryRegion, GuestMemoryState, GuestRegionMmap,
    GuestRegionMmapExt, MemoryError,
};
use crate::vstate::resources::ResourceAllocator;
use crate::vstate::vcpu::{StartThreadedError, VcpuError, VcpuHandle};
use crate::{DirtyBitmap, Vcpu, mem_size_mib};

/// Maximum number of vCPUs supported by a KVM microVM.
///
/// The value is far below what KVM allows (1024 on x86_64, 512 on aarch64). Raising it hits, on
/// x86_64: Intel's CPUID leaf 0x4 EAX[31:26] encodes the core ID in 6 bits, so 64 cores, which
/// without SMT is 64 vCPUs; CPUID leaf 0x1 EBX[23:16] rejects counts above 128; and the MP table
/// and ACPI MADT both identify a CPU by an 8-bit APIC ID. On aarch64 none of these exist, and the
/// bound is the kernel VGIC, at 512 vCPUs.
pub const MAX_SUPPORTED_KVM_VCPUS: u16 = 64;

/// The KVM vCPU plumbing narrows the count to a `u8`, so the limit must fit in
/// one for that narrowing to be infallible.
const _: () = assert!(MAX_SUPPORTED_KVM_VCPUS <= u8::MAX as u16);

/// Error type for [`KvmVm::start_vcpus`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum StartVcpusError {
    /// Failed to set terminal mode: {0}
    SetTerminalMode(#[from] vmm_sys_util::errno::Error),
    /// Vcpu handle error: {0}
    VcpuHandle(#[from] StartThreadedError),
}

#[derive(Debug, Serialize, Deserialize)]
/// A struct representing an interrupt line used by some device of the microVM
pub struct RoutingEntry {
    entry: kvm_irq_routing_entry,
    masked: bool,
}

/// Architecture independent parts of a VM.
#[derive(Debug)]
pub struct VmCommon {
    /// The KVM file descriptor used to access this KvmVm.
    pub fd: VmFd,
    max_memslots: u32,
    /// The guest memory of this KvmVm.
    pub guest_memory: GuestMemoryMmap,
    next_kvm_slot: AtomicU32,
    /// Interrupts used by KvmVm's devices
    pub interrupts: Mutex<HashMap<u32, RoutingEntry>>,
    /// Allocator for VM resources
    pub resource_allocator: Mutex<ResourceAllocator>,
    /// MMIO bus
    pub mmio_bus: Arc<Bus>,
    /// The global KVM state (fd + capabilities).
    pub kvm: Kvm,
    /// Userfaultfd kept open for snapshot restore.
    pub uffd: Option<Uffd>,
    /// Handles to vCPU threads.
    pub vcpus_handles: Mutex<Vec<VcpuHandle>>,
    /// Event fd written to by vCPUs on exit.
    pub vcpus_exit_evt: EventFd,
    /// Test-only countdown that forces the Nth-next `set_user_memory_region` call to fail, used
    /// to exercise partial-failure handling. 0 means never fail.
    #[cfg(test)]
    fail_set_user_memory_region_in: AtomicU32,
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
    Arch(#[from] KvmVmError),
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

/// VM abstraction: either a KVM-based VM or a Nitro Enclave.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Vm {
    /// KVM-backed virtual machine.
    Kvm(Arc<KvmVm>),
    /// Nitro Enclave-backed virtual machine.
    Enclave(EnclaveVm),
}

impl Vm {
    /// Returns the name of the VM type.
    pub fn type_name(&self) -> &'static str {
        match self {
            Vm::Kvm(_) => "Kvm",
            Vm::Enclave(_) => "Enclave",
        }
    }

    /// Returns a reference to the inner KVM VM, or `None` if this is not a KVM VM.
    pub fn as_kvm(&self) -> Option<&Arc<KvmVm>> {
        match self {
            Vm::Kvm(v) => Some(v),
            Vm::Enclave(_) => None,
        }
    }

    /// Returns a reference to the inner EnclaveVm, or `None` if this is not an Enclave VM.
    pub fn as_enclave(&self) -> Option<&EnclaveVm> {
        match self {
            Vm::Kvm(_) => None,
            Vm::Enclave(e) => Some(e),
        }
    }
}

/// Contains KvmVm functions that are usable across CPU architectures
impl KvmVm {
    /// Create a KVM VM
    pub fn create_common(kvm: Kvm) -> Result<VmCommon, VmError> {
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

        let vcpus_exit_evt = EventFd::new(libc::EFD_NONBLOCK).map_err(VmError::EventFd)?;

        Ok(VmCommon {
            fd,
            max_memslots: kvm.max_nr_memslots(),
            guest_memory: GuestMemoryMmap::default(),
            next_kvm_slot: AtomicU32::new(0),
            interrupts: Mutex::new(HashMap::with_capacity(GSI_MSI_END as usize + 1)),
            resource_allocator: Mutex::new(ResourceAllocator::new()),
            mmio_bus: Arc::new(Bus::new()),
            kvm,
            uffd: None,
            vcpus_handles: Mutex::new(Vec::new()),
            vcpus_exit_evt,
            #[cfg(test)]
            fail_set_user_memory_region_in: AtomicU32::new(0),
        })
    }

    /// Creates the specified number of [`Vcpu`]s.
    ///
    /// Each vCPU gets a clone of the `vcpus_exit_evt` EventFd stored on this KvmVm.
    ///
    /// This also creates the irqchip, which KVM registers on its io bus. Since Linux 6.18 (commit
    /// 7d9a0273c459, "KVM: Avoid synchronize_srcu() in kvm_io_bus_register_dev()") that
    /// registration starts an SRCU grace period, and a memslot update issued right after it waits
    /// for the grace period to end (tens of ms), so register every memslot before calling this.
    /// Intel hosts still wait once: KVM adds its own APIC access page memslot while creating the
    /// first vCPU.
    pub fn create_vcpus(&self, vcpu_count: u8) -> Result<Vec<Vcpu>, VmError> {
        self.arch_pre_create_vcpus(vcpu_count)?;

        let mut vcpus = Vec::with_capacity(vcpu_count as usize);
        for cpu_idx in 0..vcpu_count {
            let exit_evt = self
                .vcpus_exit_evt()
                .try_clone()
                .map_err(VmError::EventFd)?;
            let vcpu = Vcpu::new(cpu_idx, self, exit_evt).map_err(VmError::CreateVcpu)?;
            vcpus.push(vcpu);
        }

        self.arch_post_create_vcpus(vcpu_count)?;

        Ok(vcpus)
    }

    /// Returns a reference to the [`Kvm`] instance.
    pub fn kvm(&self) -> &Kvm {
        &self.common.kvm
    }

    /// Returns a reference to the vCPU exit [`EventFd`].
    pub fn vcpus_exit_evt(&self) -> &EventFd {
        &self.common.vcpus_exit_evt
    }

    /// Returns a locked reference to the vCPU handles.
    pub fn vcpus_handles(&self) -> MutexGuard<'_, Vec<VcpuHandle>> {
        self.common.vcpus_handles.lock().expect("Poisoned lock")
    }

    /// Sets the userfaultfd (used during snapshot restore).
    pub fn set_uffd(&mut self, uffd: Option<Uffd>) {
        self.common.uffd = uffd;
    }

    /// Starts the microVM vCPUs.
    ///
    /// Sets the terminal to raw/non-blocking mode, then spawns a thread per vCPU
    /// and stores the resulting handles. The barrier is used to synchronize TLS
    /// initialization across all vCPU threads before returning.
    pub fn start_vcpus(
        self: &Arc<Self>,
        mut vcpus: Vec<Vcpu>,
        vcpu_seccomp_filter: Arc<crate::seccomp::BpfProgram>,
    ) -> Result<(), StartVcpusError> {
        let vcpu_count = vcpus.len();
        let barrier = Arc::new(Barrier::new(vcpu_count + 1));

        let stdin = std::io::stdin().lock();
        stdin.set_raw_mode().inspect_err(|&err| {
            crate::logger::warn!("Cannot set raw mode for the terminal. {:?}", err);
        })?;
        stdin.set_non_block(true).inspect_err(|&err| {
            crate::logger::warn!("Cannot set non block for the terminal. {:?}", err);
        })?;

        let mut handles = self.vcpus_handles();
        handles.reserve(vcpu_count);
        for mut vcpu in vcpus.drain(..) {
            vcpu.set_mmio_bus(self.common.mmio_bus.clone());
            #[cfg(target_arch = "x86_64")]
            vcpu.kvm_vcpu.set_pio_bus(self.pio_bus.clone());

            handles.push(vcpu.start_threaded(
                self,
                vcpu_seccomp_filter.clone(),
                barrier.clone(),
            )?);
        }
        drop(handles);
        barrier.wait();

        Ok(())
    }

    /// Sends a pause event to all vCPUs and waits for acknowledgement.
    pub fn pause_vcpus(&self) -> Result<(), crate::VmmError> {
        let mut handles = self.vcpus_handles();
        handles
            .iter_mut()
            .try_for_each(|handle| handle.send_event(crate::VcpuEvent::Pause))
            .map_err(|_| crate::VmmError::VcpuMessage)?;

        if handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .any(|response| !matches!(response, Ok(crate::VcpuResponse::Paused)))
        {
            return Err(crate::VmmError::VcpuMessage);
        }
        Ok(())
    }

    /// Sends a resume event to all vCPUs and waits for acknowledgement.
    pub fn resume_vcpus(&self) -> Result<(), crate::VmmError> {
        let mut handles = self.vcpus_handles();
        handles
            .iter_mut()
            .try_for_each(|handle| handle.send_event(crate::VcpuEvent::Resume))
            .map_err(|_| crate::VmmError::VcpuMessage)?;

        if handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .any(|response| !matches!(response, Ok(crate::VcpuResponse::Resumed)))
        {
            return Err(crate::VmmError::VcpuMessage);
        }
        Ok(())
    }

    /// Saves vCPU states by requesting each vCPU thread to serialize its state.
    pub fn save_vcpu_states(
        &self,
    ) -> Result<Vec<crate::vstate::vcpu::VcpuState>, crate::persist::MicrovmStateError> {
        use crate::persist::MicrovmStateError;

        let mut handles = self.vcpus_handles();
        for handle in handles.iter_mut() {
            handle
                .send_event(crate::VcpuEvent::SaveState)
                .map_err(MicrovmStateError::SignalVcpu)?;
        }

        let vcpu_responses = handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .collect::<Result<Vec<crate::VcpuResponse>, _>>()
            .map_err(|_| MicrovmStateError::UnexpectedVcpuResponse)?;

        vcpu_responses
            .into_iter()
            .map(|response| match response {
                crate::VcpuResponse::SavedState(state) => Ok(*state),
                crate::VcpuResponse::Error(err) => Err(MicrovmStateError::SaveVcpuState(err)),
                crate::VcpuResponse::NotAllowed(reason) => {
                    Err(MicrovmStateError::NotAllowed(reason))
                }
                _ => Err(MicrovmStateError::UnexpectedVcpuResponse),
            })
            .collect()
    }

    /// Dumps CPU configuration from all vCPU threads.
    pub fn dump_cpu_config_states(
        &self,
    ) -> Result<Vec<crate::cpu_config::templates::CpuConfiguration>, crate::DumpCpuConfigError>
    {
        use crate::DumpCpuConfigError;

        let mut handles = self.vcpus_handles();
        for handle in handles.iter_mut() {
            handle
                .send_event(crate::VcpuEvent::DumpCpuConfig)
                .map_err(DumpCpuConfigError::SendEvent)?;
        }

        let vcpu_responses = handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .collect::<Result<Vec<crate::VcpuResponse>, _>>()
            .map_err(|_| DumpCpuConfigError::UnexpectedResponse)?;

        vcpu_responses
            .into_iter()
            .map(|response| match response {
                crate::VcpuResponse::DumpedCpuConfig(cpu_config) => Ok(*cpu_config),
                crate::VcpuResponse::Error(err) => Err(DumpCpuConfigError::DumpCpuConfig(err)),
                crate::VcpuResponse::NotAllowed(reason) => {
                    Err(DumpCpuConfigError::NotAllowed(reason))
                }
                _ => Err(DumpCpuConfigError::UnexpectedResponse),
            })
            .collect()
    }

    /// Sends finish events to all vCPU threads and joins them.
    pub fn shutdown_vcpus(&self) {
        let mut handles = self.vcpus_handles();
        for (idx, handle) in handles.iter_mut().enumerate() {
            if let Err(err) = handle.send_event(crate::VcpuEvent::Finish) {
                crate::logger::error!("Failed to send VcpuEvent::Finish to vCPU {}: {}", idx, err);
            }
        }
        // Join the vCPU threads by running VcpuHandle::drop().
        handles.clear();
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
        #[cfg(test)]
        if self.common.fail_set_user_memory_region_in.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |n| (n > 0).then(|| n - 1),
        ) == Ok(1)
        {
            return Err(VmError::SetUserMemoryRegion(kvm_ioctls::Error::new(
                libc::ENOMEM,
            )));
        }
        // SAFETY: Safe because the fd is a valid KVM file descriptor.
        unsafe {
            self.fd()
                .set_user_memory_region(region)
                .map_err(VmError::SetUserMemoryRegion)
        }
    }

    /// Test-only: arm the fault injector so the `n`th subsequent call to
    /// [`Self::set_user_memory_region`] fails (n == 1 fails the very next call).
    #[cfg(test)]
    pub(crate) fn fail_next_set_user_memory_region(&self, n: u32) {
        self.common
            .fail_set_user_memory_region_in
            .store(n, Ordering::Relaxed);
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

    /// Register a list of new memory regions to this [`KvmVm`].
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

    /// Register a new hotpluggable region to this [`KvmVm`].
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

    /// Register a list of new memory regions to this [`KvmVm`].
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

    /// Gets a reference to this [`KvmVm`]'s [`GuestMemoryMmap`] object
    pub fn guest_memory(&self) -> &GuestMemoryMmap {
        &self.common.guest_memory
    }

    /// Whether a vhost-user backend can map this VM's guest memory.
    ///
    /// Guest memory is a shared memfd mapping when a vhost-user device or a
    /// memory backend is configured before boot, or when it is restored with
    /// `SharedMemfd`. Anonymous memory and a private mapping of a read-only
    /// snapshot file cannot be mapped by a backend at all. Memory served by a
    /// page fault handler is rejected too: a vhost-user backend maps the memfd
    /// without the userfaultfd, so it would read holes where pages have not
    /// been populated yet.
    pub fn vhost_user_memory_shareable(&self) -> bool {
        // Never empty after boot, so `all` cannot pass vacuously.
        self.common.uffd.is_none()
            && self
                .guest_memory()
                .iter()
                .all(|r| r.is_shared() && r.file_offset().is_some())
    }

    /// Gets a mutable reference to this [`KvmVm`]'s [`ResourceAllocator`] object
    pub fn resource_allocator(&self) -> MutexGuard<'_, ResourceAllocator> {
        self.common
            .resource_allocator
            .lock()
            .expect("Poisoned lock")
    }

    /// Takes the pages dirtied since the last take, one bitmap per region, clearing Firecracker's
    /// bitmap and KVM's log. Guest memory must track dirty pages.
    ///
    /// If reading KVM's log fails, the pages taken so far are marked dirty again.
    pub fn take_dirty_bitmap(&self) -> Result<DirtyBitmap, VmError> {
        let guest_memory = self.guest_memory();
        let mut dirty_bitmap = guest_memory.take_dirty();
        let merged = guest_memory.merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |mem_slot| {
            self.fd()
                .get_dirty_log(mem_slot.slot, mem_slot.slice.len())
                .map_err(VmError::GetDirtyLog)
        });
        if let Err(err) = merged {
            guest_memory.store_dirty_bitmap(&dirty_bitmap);
            return Err(err);
        }
        Ok(dirty_bitmap)
    }

    /// Whether guest memory tracks dirty pages. Either every region does, or none does.
    fn tracks_dirty_pages(&self) -> bool {
        let guest_memory = self.guest_memory();
        let tracked = guest_memory
            .iter()
            .filter(|region| (**region).bitmap().is_some())
            .count();
        assert!(tracked == 0 || tracked == guest_memory.num_regions());
        tracked != 0
    }

    /// The pages resident in memory, one bitmap per region.
    fn resident_pages(&self) -> Result<DirtyBitmap, VmError> {
        let page_size = host_page_size();
        self.guest_memory()
            .iter()
            .map(|region| {
                let mut bitmap = vec![0; (region.size() / page_size).div_ceil(64)];
                for (i, (mem_slot, plugged)) in region.slots().enumerate() {
                    if plugged {
                        bitmap[region.slot_words(i)].copy_from_slice(&mincore_bitmap(
                            mem_slot.slice.ptr_guard_mut().as_ptr(),
                            mem_slot.slice.len(),
                        )?);
                    }
                }
                Ok(bitmap)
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
        let dirty_bitmap = if self.tracks_dirty_pages() {
            self.take_dirty_bitmap()?
        } else {
            return Ok(DirtyMemoryRanges {
                page_size: host_page_size(),
                memory_size: self.guest_memory().iter().map(|r| r.len()).sum(),
                ranges: Vec::new(),
            });
        };
        let page_size = host_page_size();
        self.guest_memory().store_dirty_bitmap(&dirty_bitmap);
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
    pub(crate) fn snapshot_memory_to_path(
        &self,
        mem_file_path: &Path,
        snapshot_type: SnapshotType,
        sync_snapshot_files: bool,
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

        self.snapshot_memory_to_file(&mut file, snapshot_type, sync_snapshot_files)
    }

    /// Writes guest memory to `file` as a snapshot of `snapshot_type`, taking the dirty pages it
    /// covers, then flushes it and, if asked, syncs it. If any of that fails, the pages taken are
    /// marked dirty again.
    fn snapshot_memory_to_file<F: MemoryFile>(
        &self,
        file: &mut F,
        snapshot_type: SnapshotType,
        sync_snapshot_files: bool,
    ) -> Result<(), CreateSnapshotError> {
        use self::CreateSnapshotError::{Memory, MemoryBackingFile};

        let guest_memory = self.guest_memory();
        let dirty_bitmap = match (snapshot_type, self.tracks_dirty_pages()) {
            (_, true) => self.take_dirty_bitmap()?,
            (SnapshotType::Diff, false) => self.resident_pages()?,
            (SnapshotType::Full, false) => DirtyBitmap::new(),
        };
        let put_back = |_: &CreateSnapshotError| guest_memory.store_dirty_bitmap(&dirty_bitmap);

        match snapshot_type {
            SnapshotType::Diff => guest_memory.dump_dirty(file, &dirty_bitmap),
            SnapshotType::Full => guest_memory.dump(file),
        }
        .map_err(Memory)
        .inspect_err(put_back)?;
        file.flush()
            .map_err(|err| MemoryBackingFile("flush", err))
            .inspect_err(put_back)?;
        if sync_snapshot_files {
            file.sync_all()
                .map_err(|err| MemoryBackingFile("sync_all", err))
                .inspect_err(put_back)?;
        }
        Ok(())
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
        table_entry: &MsixTableEntry,
        pci_sbdf: PciSBDF,
    ) -> Result<(), errno::Error> {
        let mut entry = kvm_irq_routing_entry {
            gsi: route.gsi,
            type_: KVM_IRQ_ROUTING_MSI,
            ..Default::default()
        };
        entry.u.msi.address_lo = table_entry.msg_addr_lo;
        entry.u.msi.address_hi = table_entry.msg_addr_hi;
        entry.u.msi.data = table_entry.msg_data;

        if self.common.fd.check_extension(kvm_ioctls::Cap::MsiDevid) {
            entry.flags = KVM_MSI_VALID_DEVID;
            entry.u.msi.__bindgen_anon_1.devid = pci_sbdf.into();
        }

        self.common
            .interrupts
            .lock()
            .expect("Poisoned lock")
            .insert(
                route.gsi,
                RoutingEntry {
                    entry,
                    masked: table_entry.masked(),
                },
            );

        Ok(())
    }

    /// Create a group of MSI-X interrupts
    pub fn create_msix_group(
        vm: Arc<KvmVm>,
        count: u16,
    ) -> Result<MsixVectorGroup, InterruptError> {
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
        let unmasked = entries.values().filter(|e| !e.masked).count();
        let mut routes = KvmIrqRouting::new(unmasked)?;
        for (slot, entry) in entries.values().filter(|e| !e.masked).enumerate() {
            routes.as_mut_slice()[slot] = entry.entry;
        }

        self.common.fd.set_gsi_routing(&routes)?;
        Ok(())
    }
}

/// A file a memory snapshot is written to. Separate from `File` so tests can inject I/O failures
/// and guest memory writes during the copy.
trait MemoryFile: WriteVolatile + Seek + Write {
    fn sync_all(&self) -> std::io::Result<()>;
}

impl MemoryFile for File {
    fn sync_all(&self) -> std::io::Result<()> {
        File::sync_all(self)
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

#[cfg(test)]
pub(crate) mod tests {
    use std::assert_matches;
    use std::sync::atomic::Ordering;

    use vm_memory::GuestAddress;

    use super::*;
    use crate::arch;
    use crate::pci::PciSBDF;
    use crate::pci::msix::MsixTableEntry;
    use crate::snapshot::Persist;
    use crate::test_utils::single_region_mem_raw;
    use crate::utils::mib_to_bytes;
    use crate::vmm_config::machine_config::HugePageConfig;
    use crate::vstate::kvm::Kvm;
    use crate::vstate::memory::anonymous;

    // Auxiliary function being used throughout the tests.
    pub(crate) fn setup_vm() -> KvmVm {
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        KvmVm::new(kvm).expect("Cannot create new vm")
    }

    /// What a `TestMemoryFile` does besides writing to its file.
    enum TestMemoryFileState<'a> {
        /// Fails the named step: "write", "flush" or "sync".
        Fails(&'static str),
        /// After each write of guest memory to the file, writes `value` to guest memory at `addr`.
        Races {
            memory: &'a GuestMemoryMmap,
            addr: GuestAddress,
            value: u8,
        },
    }

    /// A memory file that fails a step, or races guest memory writes with the copy.
    struct TestMemoryFile<'a> {
        file: File,
        state: TestMemoryFileState<'a>,
    }

    impl TestMemoryFile<'_> {
        fn check(&self, step: &str) -> std::io::Result<()> {
            match self.state {
                TestMemoryFileState::Fails(fails) if fails == step => {
                    Err(std::io::Error::other(format!("{step} failed")))
                }
                _ => Ok(()),
            }
        }
    }

    impl WriteVolatile for TestMemoryFile<'_> {
        fn write_volatile<B: vm_memory::bitmap::BitmapSlice>(
            &mut self,
            buf: &vm_memory::VolatileSlice<B>,
        ) -> Result<usize, vm_memory::VolatileMemoryError> {
            use crate::vstate::memory::Bytes;

            self.check("write")
                .map_err(vm_memory::VolatileMemoryError::IOError)?;
            let written = self.file.write_volatile(buf)?;
            if let TestMemoryFileState::Races {
                memory,
                addr,
                value,
            } = self.state
            {
                memory.write_obj(value, addr).unwrap();
            }
            Ok(written)
        }
    }

    impl Seek for TestMemoryFile<'_> {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.file.seek(pos)
        }
    }

    impl Write for TestMemoryFile<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.file.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.check("flush")?;
            self.file.flush()
        }
    }

    impl MemoryFile for TestMemoryFile<'_> {
        fn sync_all(&self) -> std::io::Result<()> {
            self.check("sync")?;
            self.file.sync_all()
        }
    }

    #[test]
    fn test_failed_memory_snapshot_keeps_dirty_pages() {
        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::{Bitmap, Bytes};

        let page_size = host_page_size();
        let mut vm = setup_vm();
        let regions = anonymous(
            &[(GuestAddress(0), 4 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_dram_memory_regions(regions.unwrap()).unwrap();
        let is_dirty = || {
            vm.guest_memory()
                .iter()
                .any(|region| region.bitmap().dirty_at(page_size))
        };

        for snapshot_type in [SnapshotType::Diff, SnapshotType::Full] {
            vm.guest_memory()
                .write(&[1], GuestAddress(page_size as u64))
                .unwrap();
            for fails in ["write", "flush", "sync"] {
                let mut file = TestMemoryFile {
                    file: TempFile::new().unwrap().into_file(),
                    state: TestMemoryFileState::Fails(fails),
                };
                vm.snapshot_memory_to_file(&mut file, snapshot_type, true)
                    .unwrap_err();
                assert!(is_dirty(), "{snapshot_type:?}: {fails} failed");
            }

            let mut file = TempFile::new().unwrap().into_file();
            vm.snapshot_memory_to_file(&mut file, snapshot_type, true)
                .unwrap();
            assert!(!is_dirty(), "{snapshot_type:?} succeeded");
        }
    }

    #[test]
    fn test_write_during_memory_snapshot_stays_dirty() {
        use std::os::unix::fs::FileExt;

        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::{Bitmap, Bytes};

        let page_size = host_page_size();
        let mut vm = setup_vm();
        let regions = anonymous(
            &[(GuestAddress(0), 4 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_dram_memory_regions(regions.unwrap()).unwrap();
        let addr = GuestAddress(page_size as u64);
        let mut file = TempFile::new().unwrap().into_file();

        for snapshot_type in [SnapshotType::Diff, SnapshotType::Full] {
            vm.guest_memory().write_obj(1u8, addr).unwrap();
            let mut racing_file = TestMemoryFile {
                file,
                state: TestMemoryFileState::Races {
                    memory: vm.guest_memory(),
                    addr,
                    value: 2,
                },
            };
            vm.snapshot_memory_to_file(&mut racing_file, snapshot_type, false)
                .unwrap();
            file = racing_file.file;
            let is_dirty = vm
                .guest_memory()
                .iter()
                .any(|region| region.bitmap().dirty_at(page_size));
            assert!(is_dirty, "{snapshot_type:?}");

            file.rewind().unwrap();
            vm.snapshot_memory_to_file(&mut file, SnapshotType::Diff, false)
                .unwrap();
            let mut byte = [0];
            file.read_exact_at(&mut byte, page_size as u64).unwrap();
            assert_eq!(byte, [2], "{snapshot_type:?}");
            file.rewind().unwrap();
        }
    }

    #[test]
    fn test_failed_dirty_log_read_keeps_firecracker_marks() {
        use crate::vstate::memory::{Bitmap, Bytes};

        let page_size = host_page_size();
        let mut vm = setup_vm();
        let dram = anonymous(
            &[(GuestAddress(0), 4 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_dram_memory_regions(dram.unwrap()).unwrap();
        let hotplug = anonymous(
            &[(GuestAddress(mib_to_bytes(1) as u64), 64 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_hotpluggable_memory_region(
            hotplug.unwrap().into_iter().next().unwrap(),
            64 * page_size,
        )
        .unwrap();
        vm.guest_memory()
            .write(&[1], GuestAddress(page_size as u64))
            .unwrap();

        // Marking the hotplug slot plugged without adding it to KVM makes reading its dirty log
        // fail, after the DRAM slot's log was read.
        let hotplug = vm.guest_memory().iter().nth(1).unwrap();
        hotplug.plugged.lock().unwrap().set(0, true);
        vm.take_dirty_bitmap().unwrap_err();

        let dram = vm.guest_memory().iter().next().unwrap();
        assert!(dram.bitmap().dirty_at(page_size));
    }

    // Auxiliary function being used throughout the tests.
    pub(crate) fn setup_vm_with_memory(mem_size: usize) -> KvmVm {
        let mut vm = setup_vm();
        let gm = single_region_mem_raw(mem_size);
        vm.register_dram_memory_regions(gm).unwrap();
        vm
    }

    #[test]
    fn test_vhost_user_memory_shareable() {
        // Anonymous: what a VM booted without a vhost-user device gets.
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        assert!(!vm.vhost_user_memory_shareable());

        // memfd-backed: what a VM configured with a vhost-user block before boot
        // gets.
        let mut vm = setup_vm();
        let regions = arch::arch_memory_regions(mib_to_bytes(128)).unwrap();
        let total: u64 = regions.iter().map(|&(_, size)| size as u64).sum();
        let gm = crate::vstate::memory::MemfdBacking::new(total, HugePageConfig::None)
            .unwrap()
            .allocate(&regions, false, HugePageConfig::None)
            .unwrap();
        vm.register_dram_memory_regions(gm).unwrap();
        assert!(vm.vhost_user_memory_shareable());

        // The same memory restored with `SharedMemfd`: a page fault handler serves
        // it, so a vhost-user backend would read unpopulated pages as holes.
        let uffd = userfaultfd::UffdBuilder::new()
            .user_mode_only(false)
            .create()
            .unwrap();
        vm.set_uffd(Some(uffd));
        assert!(!vm.vhost_user_memory_shareable());
        vm.set_uffd(None);
        assert!(vm.vhost_user_memory_shareable());

        // A snapshot file is mapped private: it has a descriptor and must still be
        // rejected.
        let mut vm = setup_vm();
        let file = vmm_sys_util::tempfile::TempFile::new().unwrap().into_file();
        let regions = arch::arch_memory_regions(mib_to_bytes(128)).unwrap();
        let total: u64 = regions.iter().map(|&(_, size)| size as u64).sum();
        file.set_len(total).unwrap();
        let gm = crate::vstate::memory::snapshot_file(file, &regions, false, HugePageConfig::None)
            .unwrap();
        vm.register_dram_memory_regions(gm).unwrap();
        assert!(!vm.vhost_user_memory_shareable());
    }

    #[test]
    fn test_new() {
        // Testing with a valid /dev/kvm descriptor.
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        KvmVm::new(kvm).unwrap();
    }

    #[test]
    fn test_register_memory_regions() {
        let mut vm = setup_vm();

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
        let mut vm = setup_vm();
        let max_nr_regions = vm.kvm().max_nr_memslots();

        for i in 0..=max_nr_regions {
            let regions = anonymous(
                &[(GuestAddress(i as u64 * 0x1000), 0x1000)],
                false,
                HugePageConfig::None,
            )
            .unwrap();
            assert_eq!(regions.len(), 1);

            let res = vm.register_dram_memory_regions(regions);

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
        let vm = setup_vm_with_memory(mib_to_bytes(128));

        let vcpu_vec = vm.create_vcpus(vcpu_count).unwrap();

        assert_eq!(vcpu_vec.len(), vcpu_count as usize);
    }

    fn enable_irqchip(vm: &KvmVm) {
        #[cfg(target_arch = "x86_64")]
        vm.setup_irqchip().unwrap();
        #[cfg(target_arch = "aarch64")]
        vm.setup_irqchip(1).unwrap();
    }

    #[test]
    fn test_msi_vector_group_new() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
        assert_eq!(msix_group.num_vectors(), 4);
    }

    /// Enable all vectors MSI-X vector group
    pub fn enable_all_vectors(vector_group: &MsixVectorGroup) {
        for route in &vector_group.vectors {
            route.enable(&vector_group.vm.common.fd).unwrap();
        }
    }

    #[test]
    fn test_msi_vector_group_disable() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        // Initially all vectors are disabled
        for route in &msix_group.vectors {
            assert!(!route.enabled.load(Ordering::Acquire))
        }
        // Enabling vectors
        enable_all_vectors(&msix_group);

        // Disable works
        msix_group.disable().unwrap();
        for route in &msix_group.vectors {
            assert!(!route.enabled.load(Ordering::Acquire))
        }
        // Disabling a disabled group doesn't error out
    }

    #[test]
    fn test_msi_vector_group_trigger() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);

        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        // We can now trigger all vectors
        for i in 0..4 {
            msix_group.trigger(i).unwrap()
        }

        // We can't trigger an invalid vector
        msix_group.trigger(4).unwrap_err();
    }

    #[test]
    fn test_msi_vector_group_notifier() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        for i in 0..4 {
            assert!(msix_group.notifier(i).is_some());
        }

        assert!(msix_group.notifier(4).is_none());
    }

    #[test]
    fn test_msi_vector_group_update_invalid_vector() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
        let sbdf = PciSBDF::from(0xafa);
        let config = MsixTableEntry {
            msg_addr_hi: 0x42,
            msg_addr_lo: 0x12,
            msg_data: 0x12,
            // Masked
            vector_ctl: 0x1,
        };
        msix_group.update(0, &config, sbdf).unwrap();
        assert_matches!(
            msix_group.update(4, &config, sbdf),
            Err(InterruptError::InvalidVectorIndex(4)),
        );
    }

    #[test]
    fn test_msi_vector_group_update() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        assert!(vm.common.interrupts.lock().unwrap().is_empty());
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
        let pci_sbdf = PciSBDF::from(0xafa);

        // Set some configuration for the vectors. Initially all are masked
        let configs: [_; 4] = std::array::from_fn(|idx| MsixTableEntry {
            msg_addr_hi: 0x42,
            msg_addr_lo: 0x13,
            msg_data: 0x12 * u32::try_from(idx).unwrap(),
            vector_ctl: 0x1, // Masked
        });
        msix_group.update_batched(&configs, pci_sbdf).unwrap();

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
        enable_all_vectors(&msix_group);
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
            assert!(
                msix_group.vectors[i as usize]
                    .enabled
                    .load(Ordering::Acquire)
            );
        }
        msix_group.disable().unwrap();

        let unmasked0 = MsixTableEntry {
            vector_ctl: 0x0, // un-masked
            ..configs[0].clone()
        };
        let unmasked1 = MsixTableEntry {
            vector_ctl: 0x0, // un-masked
            ..configs[1].clone()
        };
        // `update` and `register` will update the in-memory GSI config of its route (and only its route)
        msix_group.update(0, &unmasked0, pci_sbdf).unwrap();
        msix_group.register(1, &unmasked1, pci_sbdf).unwrap();
        for i in 0..4 {
            let gsi = crate::arch::GSI_MSI_START + i;
            let interrupts = vm.common.interrupts.lock().unwrap();
            let kvm_route = interrupts.get(&gsi).unwrap();
            assert_eq!(kvm_route.masked, i >= 2);
            assert_eq!(kvm_route.entry.gsi, gsi);
            assert_eq!(kvm_route.entry.type_, KVM_IRQ_ROUTING_MSI);
            // SAFETY: because we know we setup MSI routes.
            unsafe {
                assert_eq!(kvm_route.entry.u.msi.address_hi, 0x42);
                assert_eq!(kvm_route.entry.u.msi.address_lo, 0x13);
                assert_eq!(kvm_route.entry.u.msi.data, 0x12 * i);
            }
            // However, only `update` (first vector) will actually enable be enabled
            assert_eq!(
                msix_group.vectors[i as usize]
                    .enabled
                    .load(Ordering::Acquire),
                i == 0,
            );
        }
    }

    #[test]
    fn test_msi_vector_group_persistence() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        enable_all_vectors(&msix_group);
        let state = msix_group.save();

        // On the real restore path the allocator state omits MSI GSIs before devices replay
        // their allocations. Mimic that here so `restore` can re-claim the saved GSIs.
        let allocator_state = vm.resource_allocator().save();
        *vm.resource_allocator() = ResourceAllocator::restore((), &allocator_state).unwrap();
        let restored_group = MsixVectorGroup::restore(vm.clone(), &state).unwrap();

        assert_eq!(msix_group.num_vectors(), restored_group.num_vectors());
        // Even if an MSI group is enabled, we don't save it as such. During restoration, the PCI
        // transport will make sure the correct config is set for the vectors and enable them
        // accordingly.
        for (id, vector) in msix_group.vectors.iter().enumerate() {
            let new_vector = &restored_group.vectors[id];
            assert_eq!(vector.gsi, new_vector.gsi);
            assert!(!new_vector.enabled.load(Ordering::Acquire));
        }

        // Both groups own the same GSIs in this test so dropping both will result in panic. Resolve
        // this by simply forgetting about the restored version.
        std::mem::forget(restored_group);
    }

    #[test]
    fn test_msi_vector_group_restore_rejects_out_of_range_gsi() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);

        // A snapshot with a GSI outside the managed MSI range must be rejected rather than panic
        // when the GSI is later freed on drop.
        let tampered_state = vec![arch::GSI_MSI_END + 1];
        MsixVectorGroup::restore(vm.clone(), &tampered_state).unwrap_err();
    }

    #[test]
    fn test_msi_vector_group_drop_frees_gsis() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);

        let gsis_before = vm.resource_allocator().allocate_gsi_msi(1).unwrap();
        for id in gsis_before.iter() {
            vm.resource_allocator()
                .gsi_msi_allocator
                .free_id(*id)
                .unwrap();
        }

        // Allocating, configuring and dropping a group must leave the allocator and the routing
        // table in the same state as before.
        {
            let group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
            let table_entry = MsixTableEntry {
                msg_addr_hi: 0x42,
                msg_addr_lo: 0x13,
                msg_data: 0x12,
                // Unmasked
                vector_ctl: 0x0,
            };
            let table_entries = vec![table_entry.clone(); 4];
            group
                .update_batched(&table_entries, PciSBDF::from(0xafa))
                .unwrap();
            assert_eq!(vm.common.interrupts.lock().unwrap().len(), 4);
        }

        assert!(vm.common.interrupts.lock().unwrap().is_empty());
        let gsis_after = vm.resource_allocator().allocate_gsi_msi(1).unwrap();
        assert_eq!(gsis_before, gsis_after);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_restore_state_resource_allocator() {
        use vm_allocator::AllocPolicy;

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        // Allocate a GSI and some memory.
        let (gsi, range) = {
            let mut resource_allocator = vm.resource_allocator();

            let gsi = resource_allocator.allocate_gsi_msi(1).unwrap()[0];
            let range = resource_allocator
                .mmio32_memory
                .allocate(1024, 1024, AllocPolicy::FirstMatch)
                .unwrap();
            (gsi, range.start())
        };

        let state = vm.save_state().unwrap();
        let serialized_data = bitcode::serialize(&state).unwrap();

        let restored_state: VmState = bitcode::deserialize(&serialized_data).unwrap();
        vm.restore_state(&restored_state, false).unwrap();

        let mut resource_allocator = vm.resource_allocator();

        // The MSI GSI allocator is reset on restore (its allocations are replayed by the devices),
        // so the previously allocated GSI is free again and is the first one handed out.
        let gsi_new = resource_allocator.allocate_gsi_msi(1).unwrap()[0];
        assert_eq!(gsi, gsi_new);

        // Memory allocations, on the other hand, are restored from the serialized state, so the
        // range allocated before the snapshot is still reserved.
        resource_allocator
            .mmio32_memory
            .allocate(1024, 1024, AllocPolicy::ExactMatch(range))
            .unwrap_err();
        let range_new = resource_allocator
            .mmio32_memory
            .allocate(1024, 1024, AllocPolicy::FirstMatch)
            .unwrap();
        assert_eq!(range + 1024, range_new.start());
    }

    #[test]
    fn test_get_dirty_memory_ranges_preserve_pagemap_filtering() {
        use vm_memory::Bytes;
        use vmm_sys_util::tempfile::TempFile;

        use crate::vmm_config::machine_config::HugePageConfig;
        use crate::vstate::memory;

        let page_size = host_page_size();
        let gpa = |page: usize| GuestAddress((page * page_size) as u64);

        // Build two non-contiguous MAP_PRIVATE file-backed regions, one MAP_PRIVATE anonymous
        // region, and one MAP_SHARED memfd region in a single Vm to cover GPA/HVA gaps and all
        // PagemapFilter modes through the public entry point.
        let mut snap_file = TempFile::new().unwrap().into_file();
        snap_file.write_all(&vec![0x5au8; 6 * page_size]).unwrap();
        snap_file.sync_all().unwrap();
        let snap_regions = memory::snapshot_file(
            snap_file,
            &[(gpa(0), 4 * page_size), (gpa(16), 2 * page_size)],
            true,
            HugePageConfig::None,
        )
        .unwrap();
        let anon_regions =
            memory::anonymous(&[(gpa(32), 3 * page_size)], true, HugePageConfig::None).unwrap();
        let memfd_regions = memory::MemfdBacking::new((2 * page_size) as u64, HugePageConfig::None)
            .unwrap()
            .allocate(&[(gpa(48), 2 * page_size)], true, HugePageConfig::None)
            .unwrap();

        let mut vm = setup_vm();
        vm.register_dram_memory_regions(
            snap_regions
                .into_iter()
                .chain(anon_regions)
                .chain(memfd_regions)
                .collect(),
        )
        .unwrap();
        vm.guest_memory().reset_dirty();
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
