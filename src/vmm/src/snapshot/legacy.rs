// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The fork's v9 and v1000 layouts share everything except nested x86 CPU state.
//! Keep the field order in sync with the old writer, including discarded GSI allocators.

use super::SnapshotError;
use crate::arch::{VcpuState, VmState};
use crate::cpu_config::templates::StaticCpuTemplate;
use crate::device_manager::{
    DevicesState, VirtioDevicesState,
    persist::{
        ACPIDeviceManagerState, DeviceStates, MMIODeviceState, MmdsState, VirtioDeviceState,
    },
};
use crate::devices::virtio::{
    balloon::persist::BalloonState,
    block::{persist::BlockState, virtio::persist::VirtioBlockState},
    mem::persist::VirtioMemState,
    net::persist::LegacyNetState,
    persist::VirtioDeviceState as VirtioState,
    pmem::{device::ConfigSpace, persist::PmemState},
    rng::persist::EntropyState,
    vsock::persist::{VsockBackendState, VsockFrontendState, VsockState},
};
use crate::persist::{MicrovmState, VmInfo};
use crate::rate_limiter::persist::RateLimiterState;
use crate::vmm_config::{
    boot_source::BootSourceConfig, machine_config::HugePageConfig, pmem::PmemConfig,
};
use crate::vstate::{kvm::KvmState, memory::GuestMemoryState, resources::ResourceAllocatorState};
#[cfg(target_arch = "x86_64")]
use kvm_bindings::{
    CpuId, Msrs, Xsave, kvm_clock_data, kvm_debugregs, kvm_irqchip, kvm_lapic_state, kvm_mp_state,
    kvm_pit_state2, kvm_regs, kvm_sregs, kvm_vcpu_events, kvm_xcrs, nested::KvmNestedStateBuffer,
};
use serde::{Deserialize, Serialize};
use vm_allocator::IdAllocator;

#[cfg(target_arch = "x86_64")]
#[derive(Serialize, Deserialize)]
pub(super) struct VcpuStateV9 {
    pub cpuid: CpuId,
    pub saved_msrs: Vec<Msrs>,
    pub debug_regs: kvm_debugregs,
    pub lapic: kvm_lapic_state,
    pub mp_state: kvm_mp_state,
    pub regs: kvm_regs,
    pub sregs: kvm_sregs,
    pub vcpu_events: kvm_vcpu_events,
    pub xcrs: kvm_xcrs,
    pub xsave: Xsave,
    pub tsc_khz: Option<u32>,
}

#[cfg(target_arch = "x86_64")]
#[derive(Serialize, Deserialize)]
pub(super) struct VcpuStateV1000(VcpuStateV9, Option<KvmNestedStateBuffer>);

#[cfg(target_arch = "x86_64")]
impl From<VcpuStateV9> for VcpuState {
    fn from(old: VcpuStateV9) -> Self {
        Self {
            cpuid: old.cpuid,
            saved_msrs: old.saved_msrs,
            debug_regs: old.debug_regs,
            lapic: old.lapic,
            mp_state: old.mp_state,
            regs: old.regs,
            sregs: old.sregs,
            vcpu_events: old.vcpu_events,
            xcrs: old.xcrs,
            xsave: old.xsave,
            tsc_khz: old.tsc_khz,
            guest_ssp: None,
            nested_state: None,
        }
    }
}
#[cfg(target_arch = "x86_64")]
impl From<VcpuStateV1000> for VcpuState {
    fn from(old: VcpuStateV1000) -> Self {
        Self {
            nested_state: old.1,
            ..old.0.into()
        }
    }
}

#[cfg(target_arch = "aarch64")]
type VcpuStateV9 = VcpuState;
#[cfg(target_arch = "aarch64")]
type VcpuStateV1000 = VcpuState;

#[derive(Serialize, Deserialize, Default)]
pub(super) struct LegacyInfo {
    mem_size_mib: u64,
    smt: bool,
    cpu_template: StaticCpuTemplate,
    boot_source: BootSourceConfig,
    huge_pages: HugePageConfig,
}

#[derive(Serialize, Deserialize)]
pub(super) struct LegacyVm {
    memory: GuestMemoryState,
    #[cfg(target_arch = "aarch64")]
    gic: crate::arch::aarch64::gic::GicState,
    // v1.19 rebuilds the GSI allocators from the restored devices.
    legacy_gsis: IdAllocator,
    msi_gsis: IdAllocator,
    resource_allocator: ResourceAllocatorState,
    #[cfg(target_arch = "x86_64")]
    pitstate: kvm_pit_state2,
    #[cfg(target_arch = "x86_64")]
    clock: kvm_clock_data,
    #[cfg(target_arch = "x86_64")]
    pic_master: kvm_irqchip,
    #[cfg(target_arch = "x86_64")]
    pic_slave: kvm_irqchip,
    #[cfg(target_arch = "x86_64")]
    ioapic: kvm_irqchip,
}

#[cfg(test)]
impl Default for LegacyVm {
    fn default() -> Self {
        let vm = VmState::default();
        Self {
            memory: vm.memory,
            resource_allocator: vm.resource_allocator,
            legacy_gsis: IdAllocator::new(0, 24).unwrap(),
            msi_gsis: IdAllocator::new(25, 255).unwrap(),
            #[cfg(target_arch = "aarch64")]
            gic: vm.gic,
            #[cfg(target_arch = "x86_64")]
            pitstate: vm.pitstate,
            #[cfg(target_arch = "x86_64")]
            clock: vm.clock,
            #[cfg(target_arch = "x86_64")]
            pic_master: vm.pic_master,
            #[cfg(target_arch = "x86_64")]
            pic_slave: vm.pic_slave,
            #[cfg(target_arch = "x86_64")]
            ioapic: vm.ioapic,
        }
    }
}

impl From<LegacyVm> for VmState {
    fn from(old: LegacyVm) -> Self {
        Self {
            memory: old.memory,
            resource_allocator: old.resource_allocator,
            #[cfg(target_arch = "aarch64")]
            gic: old.gic,
            #[cfg(target_arch = "x86_64")]
            pitstate: old.pitstate,
            #[cfg(target_arch = "x86_64")]
            clock: old.clock,
            #[cfg(target_arch = "x86_64")]
            pic_master: old.pic_master,
            #[cfg(target_arch = "x86_64")]
            pic_slave: old.pic_slave,
            #[cfg(target_arch = "x86_64")]
            ioapic: old.ioapic,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum LegacyBlock {
    Virtio(crate::devices::virtio::block::virtio::persist::LegacyBlockState),
    VhostUser(crate::devices::virtio::block::vhost_user::persist::VhostUserBlockState),
}
impl From<LegacyBlock> for BlockState {
    fn from(old: LegacyBlock) -> Self {
        match old {
            LegacyBlock::Virtio(b) => Self::Virtio(VirtioBlockState::from(b)),
            LegacyBlock::VhostUser(b) => Self::VhostUser(b),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LegacyVsock {
    backend: VsockBackendState,
    cid: u64,
    virtio_state: VirtioState,
}
impl From<LegacyVsock> for VsockState {
    fn from(old: LegacyVsock) -> Self {
        Self {
            backend: old.backend,
            frontend: VsockFrontendState {
                cid: old.cid,
                virtio_state: old.virtio_state,
                pending_event_ack: false,
            },
        }
    }
}

#[derive(Serialize, Deserialize)]
struct LegacyPmem {
    virtio_state: VirtioState,
    config_space: ConfigSpace,
    id: String,
    path_on_host: String,
    root_device: bool,
    read_only: bool,
}
impl From<LegacyPmem> for PmemState {
    fn from(old: LegacyPmem) -> Self {
        Self {
            virtio_state: old.virtio_state,
            config_space: old.config_space,
            config: PmemConfig {
                id: old.id,
                path_on_host: old.path_on_host,
                root_device: old.root_device,
                read_only: old.read_only,
                rate_limiter: None,
            },
            rate_limiter_state: RateLimiterState::default(),
        }
    }
}

type Mmio<T> = VirtioDeviceState<T, MMIODeviceState>;
fn upgrade<T, U: From<T>>(old: Mmio<T>) -> Mmio<U> {
    VirtioDeviceState {
        device_id: old.device_id,
        device_state: old.device_state.into(),
        transport_state: old.transport_state,
    }
}
#[derive(Serialize, Deserialize)]
struct LegacyMmds {
    version: crate::mmds::data_store::MmdsVersion,
    imds_compat: bool,
}

// The old MMIO record ended with transport_state and device_info, now grouped in
// MMIODeviceState. Bitcode encodes struct fields in order without field names.
#[derive(Serialize, Deserialize, Default)]
pub(super) struct LegacyDevices {
    #[cfg(target_arch = "aarch64")]
    platform: Vec<(
        crate::arch::DeviceType,
        crate::device_manager::mmio::MMIODeviceInfo,
    )>,
    block_devices: Vec<Mmio<LegacyBlock>>,
    net_devices: Vec<Mmio<LegacyNetState>>,
    vsock_device: Option<Mmio<LegacyVsock>>,
    balloon_device: Option<Mmio<BalloonState>>,
    mmds: Option<LegacyMmds>,
    entropy_device: Option<Mmio<EntropyState>>,
    pmem_devices: Vec<Mmio<LegacyPmem>>,
    memory_device: Option<Mmio<VirtioMemState>>,
    acpi_state: ACPIDeviceManagerState,
    pci_enabled: bool,
    // Only the empty PCI inventory is valid on the legacy MMIO path.
    pci_blocks: Vec<()>,
    pci_nets: Vec<()>,
    pci_vsock: Option<()>,
    pci_balloon: Option<()>,
    pci_mmds: Option<LegacyMmds>,
    pci_entropy: Option<()>,
    pci_pmem: Vec<()>,
    pci_memory: Option<()>,
}

impl TryFrom<LegacyDevices> for DevicesState {
    type Error = SnapshotError;
    fn try_from(old: LegacyDevices) -> Result<Self, SnapshotError> {
        if old.pci_enabled
            || !old.pci_blocks.is_empty()
            || !old.pci_nets.is_empty()
            || old.pci_vsock.is_some()
            || old.pci_balloon.is_some()
            || old.pci_mmds.is_some()
            || old.pci_entropy.is_some()
            || !old.pci_pmem.is_empty()
            || old.pci_memory.is_some()
        {
            return Err(SnapshotError::LegacyTransport);
        }
        let mmio = DeviceStates {
            block_devices: old.block_devices.into_iter().map(upgrade).collect(),
            net_devices: old.net_devices.into_iter().map(upgrade).collect(),
            vsock_device: old.vsock_device.map(upgrade),
            balloon_device: old.balloon_device,
            mmds: old.mmds.map(|m| MmdsState {
                version: m.version,
                imds_compat: m.imds_compat,
                disable_host_get: false,
            }),
            entropy_device: old.entropy_device,
            pmem_devices: old.pmem_devices.into_iter().map(upgrade).collect(),
            memory_device: old.memory_device,
        };
        let state = Self {
            virtio_state: VirtioDevicesState::Mmio(mmio),
            acpi_state: old.acpi_state,
            ..Default::default()
        };
        #[cfg(target_arch = "aarch64")]
        let mut state = state;
        #[cfg(target_arch = "aarch64")]
        for (kind, info) in old.platform {
            match kind {
                crate::arch::DeviceType::Serial => state.mmio_platform_state.serial = Some(info),
                crate::arch::DeviceType::Rtc => state.mmio_platform_state.rtc = Some(info),
                _ => return Err(SnapshotError::LegacyTransport),
            }
        }
        Ok(state)
    }
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(Default))]
pub(super) struct LegacyState<C> {
    pub vm_info: LegacyInfo,
    pub kvm_state: KvmState,
    pub vm_state: LegacyVm,
    pub vcpu_states: Vec<C>,
    pub device_states: LegacyDevices,
}
pub(super) type MicrovmStateV9 = LegacyState<VcpuStateV9>;
pub(super) type MicrovmStateV1000 = LegacyState<VcpuStateV1000>;
impl<C: Into<VcpuState>> TryFrom<LegacyState<C>> for MicrovmState {
    type Error = SnapshotError;
    fn try_from(old: LegacyState<C>) -> Result<Self, SnapshotError> {
        let info = old.vm_info;
        Ok(Self {
            vm_info: VmInfo {
                mem_size_mib: info.mem_size_mib,
                smt: info.smt,
                cpu_template: info.cpu_template,
                boot_source: info.boot_source,
                huge_pages: info.huge_pages,
                pcie_hotplug_ports: 0,
            },
            kvm_state: old.kvm_state,
            vm_state: old.vm_state.into(),
            vcpu_states: old.vcpu_states.into_iter().map(Into::into).collect(),
            device_states: old.device_states.try_into()?,
        })
    }
}
