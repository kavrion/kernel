//! PCI hierarchy lookup helpers shared by the device drivers.
//!
//! Every driver must scan the whole firmware-assigned topology, including
//! functions behind PCI-to-PCI bridges and PCIe root ports (for example a
//! libvirt q35 domain places virtio-blk and virtio-gpu behind root ports on
//! secondary buses). [`PciEnumerator`] walks bridges recursively with bounded
//! depth, so callers never scan only root bus 0.

use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};
use kernel_drivers::pci::{PciConfig, PciDevice, PciEnumerator, PciScanConfig};

/// Locate every function matching `predicate` in the full PCI hierarchy.
pub(crate) fn find_all(predicate: impl Fn(&PciDevice) -> bool) -> KernelResult<Vec<PciDevice>> {
    crate::acpi::with_pci_config(|config| {
        let inventory = scan_with(config)?;
        let matches: Vec<PciDevice> = inventory
            .iter()
            .copied()
            .filter(|device| predicate(device))
            .collect();
        if matches.is_empty() {
            Err(KernelError::NotFound)
        } else {
            Ok(matches)
        }
    })
}

/// Locate the first function matching `predicate` in the full PCI hierarchy.
pub(crate) fn find_first(predicate: impl Fn(&PciDevice) -> bool) -> KernelResult<PciDevice> {
    crate::acpi::with_pci_config(|config| {
        let inventory = scan_with(config)?;
        inventory
            .iter()
            .copied()
            .find(|device| predicate(device))
            .ok_or(KernelError::NotFound)
    })
}

/// Enumerate the hierarchy for one configuration-space transport.
///
/// Kept crate-visible so host tests can exercise the bridge walk without the
/// architecture port-I/O transport.
pub(crate) fn scan_with<C: PciConfig>(
    config: &mut C,
) -> KernelResult<kernel_drivers::pci::PciInventory> {
    let mut enumerator = PciEnumerator::new(PciScanConfig::full());
    enumerator.scan(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use kernel_drivers::pci::{CONFIG_SPACE_SIZE, PciAddress};

    /// Minimal configuration space fake keyed by BDF.
    struct FakeConfig {
        functions: BTreeMap<(u8, u8, u8), [u8; CONFIG_SPACE_SIZE as usize]>,
    }

    impl FakeConfig {
        fn new() -> Self {
            Self {
                functions: BTreeMap::new(),
            }
        }

        fn space(&mut self, address: PciAddress) -> &mut [u8; CONFIG_SPACE_SIZE as usize] {
            self.functions
                .entry((address.bus(), address.device(), address.function()))
                .or_insert([0u8; CONFIG_SPACE_SIZE as usize])
        }

        fn add_function(&mut self, bus: u8, device: u8, function: u8, vendor: u16, id: u16) {
            let address = PciAddress::new(bus, device, function).unwrap();
            let space = self.space(address);
            space[0..2].copy_from_slice(&vendor.to_le_bytes());
            space[2..4].copy_from_slice(&id.to_le_bytes());
        }

        fn add_bridge(&mut self, bus: u8, device: u8, secondary: u8, subordinate: u8) {
            self.add_function(bus, device, 0, 0x8086, 0x342e);
            let address = PciAddress::new(bus, device, 0).unwrap();
            let space = self.space(address);
            space[0x08..0x0c].copy_from_slice(&0x0604_0000u32.to_le_bytes());
            space[0x0e] = 1;
            space[0x18] = bus;
            space[0x19] = secondary;
            space[0x1a] = subordinate;
        }
    }

    fn check(offset: u16, width: u16) -> KernelResult<()> {
        if offset + width > CONFIG_SPACE_SIZE || !offset.is_multiple_of(width) {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    impl PciConfig for FakeConfig {
        fn read8(&self, address: PciAddress, offset: u16) -> KernelResult<u8> {
            check(offset, 1)?;
            let key = (address.bus(), address.device(), address.function());
            Ok(self
                .functions
                .get(&key)
                .map_or(0xff, |space| space[offset as usize]))
        }

        fn read16(&self, address: PciAddress, offset: u16) -> KernelResult<u16> {
            check(offset, 2)?;
            let key = (address.bus(), address.device(), address.function());
            Ok(self.functions.get(&key).map_or(0xffff, |space| {
                u16::from_le_bytes([space[offset as usize], space[offset as usize + 1]])
            }))
        }

        fn read32(&self, address: PciAddress, offset: u16) -> KernelResult<u32> {
            check(offset, 4)?;
            let key = (address.bus(), address.device(), address.function());
            Ok(self.functions.get(&key).map_or(0xffff_ffff, |space| {
                u32::from_le_bytes([
                    space[offset as usize],
                    space[offset as usize + 1],
                    space[offset as usize + 2],
                    space[offset as usize + 3],
                ])
            }))
        }

        fn write8(&mut self, address: PciAddress, offset: u16, value: u8) -> KernelResult<()> {
            check(offset, 1)?;
            let key = (address.bus(), address.device(), address.function());
            if let Some(space) = self.functions.get_mut(&key) {
                space[offset as usize] = value;
            }
            Ok(())
        }

        fn write16(&mut self, address: PciAddress, offset: u16, value: u16) -> KernelResult<()> {
            check(offset, 2)?;
            let key = (address.bus(), address.device(), address.function());
            if let Some(space) = self.functions.get_mut(&key) {
                space[offset as usize..offset as usize + 2].copy_from_slice(&value.to_le_bytes());
            }
            Ok(())
        }

        fn write32(&mut self, address: PciAddress, offset: u16, value: u32) -> KernelResult<()> {
            check(offset, 4)?;
            let key = (address.bus(), address.device(), address.function());
            if let Some(space) = self.functions.get_mut(&key) {
                space[offset as usize..offset as usize + 4].copy_from_slice(&value.to_le_bytes());
            }
            Ok(())
        }
    }

    #[test]
    fn finds_virtio_block_behind_pcie_root_port() {
        let mut config = FakeConfig::new();
        // q35 root port 0 opens secondary bus 4; virtio-blk sits at 04:00.0.
        config.add_bridge(0, 2, 4, 4);
        config.add_function(4, 0, 0, 0x1af4, 0x1001);
        let inventory = scan_with(&mut config).unwrap();
        let found = inventory
            .iter()
            .find(|device| device.vendor == 0x1af4 && device.device == 0x1001)
            .expect("virtio-blk behind root port");
        assert_eq!(found.address, PciAddress::new(4, 0, 0).unwrap());
    }

    #[test]
    fn enumerates_multiple_secondary_buses() {
        let mut config = FakeConfig::new();
        config.add_bridge(0, 2, 2, 2);
        config.add_bridge(0, 3, 4, 4);
        config.add_function(2, 0, 0, 0x1af4, 0x1050);
        config.add_function(4, 0, 0, 0x1af4, 0x1001);
        let inventory = scan_with(&mut config).unwrap();
        let addresses: Vec<(u8, u16)> = inventory
            .iter()
            .filter(|device| device.vendor == 0x1af4)
            .map(|device| (device.address.bus(), device.device))
            .collect();
        assert_eq!(addresses, alloc::vec![(2, 0x1050), (4, 0x1001)]);
    }
}
