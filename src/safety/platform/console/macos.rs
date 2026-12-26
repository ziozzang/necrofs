//! The language setting of macOS, which the locale variables of a terminal do not always carry.
use core_foundation_sys::{
    array::{CFArrayGetCount, CFArrayGetValueAtIndex},
    base::{CFRelease, CFTypeRef},
    locale::CFLocaleCopyPreferredLanguages,
    string::{CFStringGetCString, CFStringRef, kCFStringEncodingUTF8},
};
use std::ffi::CStr;

/// Language tags in the order of System Settings, such as ko-KR. Empty when they cannot be read.
pub(crate) fn preferred_languages() -> Vec<String> {
    let mut out = Vec::new();
    // SAFETY: the array is owned by this function and released once. Its elements are strings
    // that live as long as the array. The buffer length is passed, and a string that does not
    // fit makes the call fail instead of writing past the end.
    unsafe {
        let list = CFLocaleCopyPreferredLanguages();
        if list.is_null() {
            return out;
        }
        for i in 0..CFArrayGetCount(list) {
            let tag = CFArrayGetValueAtIndex(list, i) as CFStringRef;
            let mut buffer = [0u8; 128];
            let length = buffer.len() as isize;
            if !tag.is_null()
                && CFStringGetCString(
                    tag,
                    buffer.as_mut_ptr().cast(),
                    length,
                    kCFStringEncodingUTF8,
                ) != 0
                && let Ok(tag) = CStr::from_bytes_until_nul(&buffer)
            {
                out.push(tag.to_string_lossy().into_owned());
            }
        }
        CFRelease(list as CFTypeRef);
    }
    out
}
