use std::ops::Range;

use super::super::semantic::{Guid, read_unsigned};

pub(super) struct UriIssue {
    pub code: &'static str,
    pub message: String,
    pub rejected: bool,
    pub span: Option<Range<usize>>,
}

impl UriIssue {
    fn rejected(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            rejected: true,
            span: None,
        }
    }

    fn coercion(message: String) -> Self {
        Self {
            code: "uri_coercion",
            message,
            rejected: false,
            span: None,
        }
    }
}

pub(super) fn guid(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| text.parse::<Guid>().is_ok())
}

fn ipv4(bytes: &[u8]) -> bool {
    let mut count = 0;
    for octet in bytes.split(|&byte| byte == b'.') {
        let (value, whole) = read_unsigned(octet, 10);
        if !whole || value > 255 {
            return false;
        }
        count += 1;
    }
    count == 4
}

/// Interpret URI syntax as uri_resolve and the resource dispatchers do. Volume,
/// transport, and file lookups require boot-time information.
pub(super) fn inspect(bytes: &[u8]) -> Option<UriIssue> {
    let invalid = |message| UriIssue::rejected("invalid_uri", message);
    let Some(open) = bytes.iter().position(|&byte| byte == b'(') else {
        return Some(invalid("expected a URI of the form resource(root):/path"));
    };
    let rest = &bytes[open + 1..];
    let Some(close) = rest.windows(3).position(|prefix| prefix == b"):/") else {
        return Some(invalid("expected ): followed by an absolute URI path"));
    };
    let path = &rest[close + 3..];
    let suffix = path.iter().rposition(|&byte| byte == b'#');
    if path.is_empty() || suffix == Some(0) {
        return Some(invalid("URI path is empty"));
    }
    if let Some(hash) = suffix {
        let digest = &path[hash + 1..];
        if digest.len() != 128 || !digest.iter().all(u8::is_ascii_hexdigit) {
            let start = open + 1 + close + 3 + hash;
            return Some(UriIssue {
                span: Some(start..bytes.len()),
                ..UriIssue::rejected(
                    "invalid_digest",
                    "BLAKE2b-512 suffix must contain 128 hexadecimal digits",
                )
            });
        }
    }

    let resource = &bytes[..open];
    let root = &rest[..close];
    match resource.strip_prefix(b"$").unwrap_or(resource) {
        b"hdd" | b"odd" => {
            let Some(colon) = root.iter().position(|&byte| byte == b':') else {
                return Some(invalid(
                    "disk URI requires a drive and partition separated by :",
                ));
            };
            let (drive, whole_drive) = read_unsigned(&root[..colon], 10);
            let part = &root[colon + 1..];
            let (partition, whole_partition) = read_unsigned(part, 10);
            if !(1..=256).contains(&drive) || partition > 256 {
                Some(invalid(
                    "disk URI drive must be in 1–256 and partition in 0–256",
                ))
            } else if !whole_drive || (!whole_partition && !part.is_empty()) {
                Some(UriIssue::coercion(format!(
                    "Limine reads the URI as drive {drive}, partition {partition}"
                )))
            } else {
                None
            }
        }
        b"boot" if root.is_empty() || ipv4(root) => None,
        b"boot" => {
            let (partition, whole) = read_unsigned(root, 10);
            if partition > 256 {
                Some(invalid(
                    "boot URI root must be a partition in 0–256 or a PXE IPv4 address",
                ))
            } else if !whole {
                Some(UriIssue::coercion(format!(
                    "Limine reads the boot URI as partition {partition} on disk boots and rejects it on PXE boots"
                )))
            } else {
                None
            }
        }
        b"tftp" if root.is_empty() || ipv4(root) => None,
        b"tftp" => Some(invalid(
            "TFTP URI root must be empty or a dotted IPv4 address",
        )),
        b"guid" | b"uuid" if guid(root) => None,
        b"guid" | b"uuid" => Some(invalid(
            "GUID URI root must use 8-4-4-4-12 hexadecimal GUID syntax",
        )),
        b"fslabel" => None,
        _ => Some(UriIssue::rejected(
            "invalid_uri",
            format!(
                "unknown URI resource {:?}",
                String::from_utf8_lossy(resource)
            ),
        )),
    }
}
