use super::*;

const PCI: &str = "\
# comment
8086  Intel Corporation
\t15bc  Ethernet Connection (7) I219-V
\t\t17aa 3e2b  ThinkPad Ethernet
# a comment inside a vendor block does not end it
\ta0c8  Tiger Lake-LP Smart Sound Technology Audio Controller
10ec  Realtek Semiconductor Co., Ltd.\r
\r
\t8168  RTL8111/8168 PCI Express Gigabit Ethernet controller\r
bad line
\t1234  not a device of anything
C 02  Network controller
\t00  Ethernet controller
\t\t00  prog-if, ignored
C 04  Multimedia controller
\t03  Audio device
";

#[test]
fn pci_names_by_vendor_device_subsystem_and_class() {
    let f = IdsFile::parse(PCI.to_string());
    assert_eq!(f.vendor(0x8086), Some("Intel Corporation"));
    assert_eq!(
        f.device(0x8086, 0x15bc),
        Some("Ethernet Connection (7) I219-V")
    );
    assert_eq!(
        f.device(0x8086, 0xa0c8),
        Some("Tiger Lake-LP Smart Sound Technology Audio Controller")
    );
    assert_eq!(
        f.subsystem(0x8086, 0x15bc, 0x17aa, 0x3e2b),
        Some("ThinkPad Ethernet")
    );
    // CRLF line ends are stripped from names, and a blank CRLF line does not end the block.
    assert_eq!(
        f.device(0x10ec, 0x8168),
        Some("RTL8111/8168 PCI Express Gigabit Ethernet controller")
    );
    // A device line after an unknown top-level line belongs to nothing.
    assert_eq!(f.device(0x10ec, 0x1234), None);
    assert_eq!(
        f.class(0x02, 0x00),
        (Some("Network controller"), Some("Ethernet controller"))
    );
    assert_eq!(f.class(0x04, 0x01), (Some("Multimedia controller"), None));
    assert_eq!(f.vendor(0x1234), None);
}

#[test]
fn usb_sections_other_than_vendors_are_ignored() {
    let f = IdsFile::parse(
        "046d  Logitech, Inc.\n\tc52b  Unifying Receiver\nAT 0000  Unknown\n\t0001  x\nHID 00  None\n"
            .to_string(),
    );
    assert_eq!(f.vendor(0x046d), Some("Logitech, Inc."));
    assert_eq!(f.device(0x046d, 0xc52b), Some("Unifying Receiver"));
    // The `AT` section ends the vendor block: its entries are not Logitech devices.
    assert_eq!(f.device(0x046d, 0x0001), None);
}
