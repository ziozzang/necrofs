//! Ask the I/O Registry what storage media exist and how they are attached.
//!
//! Every disk on macOS is `diskN`, whether it is USB, SATA, NVMe, an SD card, a disk
//! image or a container that APFS synthesizes, so the name says nothing. The registry
//! does: each `IOMedia` object carries its BSD name and numbers, its size, whether it
//! is a whole disk, and inherits "Protocol Characteristics" and "Device
//! Characteristics" from the device it sits on. Nothing here reads disk contents.
//!
//! Source: Apple's IOKit documentation for `IOMedia` properties (`BSD Name`,
//! `BSD Unit`, `BSD Major`, `BSD Minor`, `Whole`, `Size`, `Preferred Block Size`,
//! `Removable`, `Base`) and the storage family keys `Physical Interconnect`,
//! `Physical Interconnect Location`, `Product Name`, `Vendor Name`, `Serial Number`.
use core_foundation::{
    base::{CFType, TCFType, kCFAllocatorDefault},
    boolean::CFBoolean,
    dictionary::CFDictionary,
    number::CFNumber,
    string::CFString,
};
use io_kit_sys::{
    IOIteratorNext, IOObjectConformsTo, IOObjectRelease, IORegistryEntryCreateCFProperty,
    IORegistryEntryGetParentEntry, IORegistryEntrySearchCFProperty, IOServiceGetMatchingServices,
    IOServiceMatching, kIORegistryIterateParents, kIORegistryIterateRecursively,
    keys::kIOServicePlane, types::io_object_t,
};
use std::ffi::c_void;

pub(super) use super::rules::Media;

/// Mach port 0 selects the default main port.
const DEFAULT_PORT: u32 = 0;

fn own(value: *const c_void) -> Option<CFType> {
    // SAFETY: a non-null result of an IOKit "Create" call is an owned CF object.
    (!value.is_null()).then(|| unsafe { CFType::wrap_under_create_rule(value) })
}

fn property(entry: io_object_t, key: &str) -> Option<CFType> {
    let key = CFString::new(key);
    // SAFETY: `entry` is a live registry entry and `key` a valid CFString for the call.
    own(unsafe {
        IORegistryEntryCreateCFProperty(entry, key.as_concrete_TypeRef(), kCFAllocatorDefault, 0)
    })
}

/// A property of the entry or of the nearest parent device that has it.
fn inherited(entry: io_object_t, key: &str) -> Option<CFType> {
    let key = CFString::new(key);
    // SAFETY: as above. The plane name is a NUL-terminated constant.
    own(unsafe {
        IORegistryEntrySearchCFProperty(
            entry,
            kIOServicePlane,
            key.as_concrete_TypeRef(),
            kCFAllocatorDefault,
            kIORegistryIterateRecursively | kIORegistryIterateParents,
        )
    })
}

fn text(value: Option<CFType>) -> Option<String> {
    let text = value?.downcast::<CFString>()?.to_string();
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn number(value: Option<CFType>) -> Option<i64> {
    value?.downcast::<CFNumber>()?.to_i64()
}

fn flag(value: Option<CFType>) -> Option<bool> {
    value?.downcast::<CFBoolean>().map(bool::from)
}

/// A string stored under `key` inside a dictionary property.
fn nested(dictionary: Option<&CFType>, key: &str) -> Option<String> {
    let dictionary = dictionary?.downcast::<CFDictionary>()?;
    let key = CFString::new(key);
    let item = dictionary.find(key.as_CFTypeRef())?;
    // SAFETY: values of a registry property dictionary are CF objects owned by it.
    text(Some(unsafe { CFType::wrap_under_get_rule(*item) }))
}

/// For a medium that APFS builds (the synthesized disk and its volumes): whether it is
/// one, and the BSD name of the partition that physically holds the container, when the
/// registry says.
///
/// The registry stacks them as: partition (`IOMedia`) > `AppleAPFSContainerScheme` >
/// synthesized disk (`IOMedia`) > `AppleAPFSContainer` > volume (`IOMedia`). The
/// physical partition is therefore the first storage medium above the container scheme.
fn apfs_container(entry: io_object_t) -> (bool, Option<String>) {
    let mut current = entry;
    let mut found = false;
    let mut above_scheme = false;
    let mut store = None;
    for depth in 0..16 {
        let mut parent: io_object_t = 0;
        // SAFETY: `current` is live. On success `parent` is a new reference we release.
        let status =
            unsafe { IORegistryEntryGetParentEntry(current, kIOServicePlane, &mut parent) };
        if depth > 0 {
            // SAFETY: `current` is a parent reference obtained in the previous round.
            unsafe { IOObjectRelease(current) };
        }
        if status != 0 || parent == 0 {
            return (found, store);
        }
        current = parent;
        // SAFETY: `parent` is live and the class name is NUL-terminated.
        let is =
            |class: &std::ffi::CStr| unsafe { IOObjectConformsTo(parent, class.as_ptr()) } != 0;
        if is(c"AppleAPFSContainerScheme") {
            found = true;
            above_scheme = true;
        } else if is(c"AppleAPFSContainer") {
            found = true;
        } else if above_scheme && is(c"IOMedia") {
            store = text(property(parent, "BSD Name"));
            break;
        }
    }
    if current != entry {
        // SAFETY: the last parent reference is still owned here.
        unsafe { IOObjectRelease(current) };
    }
    (found, store)
}

/// List every storage medium the registry knows. An entry that lacks its BSD name or
/// numbers is skipped. Returns an empty list when the registry cannot be asked.
pub(super) fn media() -> Vec<Media> {
    let mut all = Vec::new();
    // SAFETY: the class name is NUL-terminated. The returned dictionary is consumed
    // by IOServiceGetMatchingServices below.
    let matching = unsafe { IOServiceMatching(c"IOMedia".as_ptr()) };
    if matching.is_null() {
        return all;
    }
    let mut iterator: io_object_t = 0;
    // SAFETY: `matching` is valid and consumed. `iterator` receives an owned reference.
    if unsafe { IOServiceGetMatchingServices(DEFAULT_PORT, matching, &mut iterator) } != 0 {
        return all;
    }
    loop {
        // SAFETY: `iterator` is the live iterator created above.
        let entry = unsafe { IOIteratorNext(iterator) };
        if entry == 0 {
            break;
        }
        let described = (|| {
            let device = inherited(entry, "Device Characteristics");
            let protocol = inherited(entry, "Protocol Characteristics");
            let model = match (
                nested(device.as_ref(), "Vendor Name"),
                nested(device.as_ref(), "Product Name"),
            ) {
                (Some(vendor), Some(product)) => Some(format!("{vendor} {product}")),
                (None, product) => product,
                (vendor, None) => vendor,
            };
            Some(Media {
                name: text(property(entry, "BSD Name"))?,
                unit: number(property(entry, "BSD Unit"))?,
                major: number(property(entry, "BSD Major"))?,
                minor: number(property(entry, "BSD Minor"))?,
                whole: flag(property(entry, "Whole"))?,
                size: u64::try_from(number(property(entry, "Size"))?).ok()?,
                block: number(property(entry, "Preferred Block Size"))
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(512),
                base: number(property(entry, "Base")).and_then(|n| u64::try_from(n).ok()),
                removable: flag(property(entry, "Removable")),
                interconnect: nested(protocol.as_ref(), "Physical Interconnect"),
                location: nested(protocol.as_ref(), "Physical Interconnect Location"),
                model,
                serial: nested(device.as_ref(), "Serial Number")
                    .or_else(|| text(inherited(entry, "USB Serial Number"))),
                synthesized: false,
                store: None,
            })
        })();
        all.extend(described.map(|mut media: Media| {
            (media.synthesized, media.store) = apfs_container(entry);
            media
        }));
        // SAFETY: `entry` is the owned reference returned by IOIteratorNext.
        unsafe { IOObjectRelease(entry) };
    }
    // SAFETY: the iterator reference is owned here and no longer used.
    unsafe { IOObjectRelease(iterator) };
    all
}
