use std::fmt;
use std::net::Ipv4Addr;
use std::ops::Range;
use std::str::FromStr;

use thiserror::Error;

/// A 64-byte BLAKE2b digest represented by 128 hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Blake2bDigest([u8; 64]);

impl Blake2bDigest {
    /// Wrap an already computed digest.
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl FromStr for Blake2bDigest {
    type Err = UriError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 64];
        if text.len() != 128 || hex::decode_to_slice(text, &mut bytes).is_err() {
            return Err(UriError::Digest);
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for Blake2bDigest {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(out, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The absolute file component of a Limine URI. This is not a host path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BootFilePath(String);

impl BootFilePath {
    /// Returns the field's spelling without allocating.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for BootFilePath {
    type Err = UriError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        validate_path(text)?;
        Ok(Self(text.into()))
    }
}

impl fmt::Display for BootFilePath {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

fn validate_path(path: &str) -> Result<(), UriError> {
    if !path.starts_with('/') || path.len() < 2 || path.contains(['\n', '\r', '\0']) {
        return Err(UriError::Path);
    }
    Ok(())
}

/// Argument between the parentheses of a `boot()` resource.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BootArgument(String);

impl BootArgument {
    /// Returns the field's spelling without allocating.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Interpret the argument as a disk partition if present.
    pub fn disk_partition(&self) -> Result<Option<u16>, UriError> {
        disk_partition(&self.0)
    }

    /// Interpret the argument as a PXE server address if present.
    pub fn pxe_server(&self) -> Result<Option<Ipv4Addr>, UriError> {
        pxe_server(&self.0)
    }
}

impl FromStr for BootArgument {
    type Err = UriError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        validate_argument(text)?;
        Ok(Self(text.into()))
    }
}

impl fmt::Display for BootArgument {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

pub(super) fn disk_partition(text: &str) -> Result<Option<u16>, UriError> {
    if text.is_empty() {
        Ok(None)
    } else {
        number(text, 0).map(Some)
    }
}

fn pxe_server(text: &str) -> Result<Option<Ipv4Addr>, UriError> {
    if text.is_empty() {
        Ok(None)
    } else {
        text.parse().map(Some).map_err(|_| UriError::Argument)
    }
}

fn validate_argument(text: &str) -> Result<(), UriError> {
    if text.contains(['\n', '\r', '\0']) || text.contains("):/") {
        return Err(UriError::Argument);
    }
    Ok(())
}

/// Limine drive and partition coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DrivePartition {
    drive: u16,
    partition: u16,
}

impl DrivePartition {
    /// Validate a drive in 1..=256 and a partition in 0..=256.
    pub fn new(drive: u16, partition: u16) -> Result<Self, UriError> {
        if !(1..=256).contains(&drive) || partition > 256 {
            return Err(UriError::Argument);
        }
        Ok(Self { drive, partition })
    }

    /// One-based drive number.
    pub fn drive(self) -> u16 {
        self.drive
    }
    /// Partition number, with zero denoting the whole drive.
    pub fn partition(self) -> u16 {
        self.partition
    }
}

impl FromStr for DrivePartition {
    type Err = UriError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (drive, partition) = text.split_once(':').ok_or(UriError::Argument)?;
        Self::new(number(drive, 1)?, disk_partition(partition)?.unwrap_or(0))
    }
}

impl fmt::Display for DrivePartition {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}:", self.drive)?;
        if self.partition == 0 {
            Ok(())
        } else {
            write!(out, "{}", self.partition)
        }
    }
}

fn number(text: &str, min: u16) -> Result<u16, UriError> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(UriError::Argument);
    }
    text.parse()
        .ok()
        .filter(|n| (min..=256).contains(n))
        .ok_or(UriError::Argument)
}

/// Identifier used by a GUID resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guid([u8; 16]);

impl FromStr for Guid {
    type Err = UriError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 36 {
            return Err(UriError::Argument);
        }
        let mut digits = [0; 32];
        let mut next = 0;
        for (index, byte) in text.bytes().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return Err(UriError::Argument);
                }
            } else {
                digits[next] = byte;
                next += 1;
            }
        }
        let mut bytes = [0; 16];
        hex::decode_to_slice(digits, &mut bytes).map_err(|_| UriError::Argument)?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                out.write_str("-")?;
            }
            write!(out, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// How the loader should decode the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Compression {
    /// Read uncompressed bytes.
    None,
    /// Decode gzip data.
    Gzip,
}

/// Owned device or server designation in a file URI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Resource {
    /// Resolve relative to the boot device.
    Boot(BootArgument),
    /// Hard disk by drive and partition.
    Hdd(DrivePartition),
    /// Optical disk by drive and partition.
    Odd(DrivePartition),
    /// Identifier used by a GUID resource.
    Guid(Guid),
    /// File system by label.
    FsLabel(String),
    /// Network file with an optional server address.
    Tftp(Option<Ipv4Addr>),
}

/// Borrowed source of a Limine file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceRef<'a> {
    /// Resolve relative to the boot device.
    Boot(&'a str),
    /// Hard disk by drive and partition.
    Hdd(DrivePartition),
    /// Optical disk by drive and partition.
    Odd(DrivePartition),
    /// Identifier used by a GUID resource.
    Guid(Guid),
    /// File system by label.
    FsLabel(&'a str),
    /// Network file with an optional server address.
    Tftp(Option<Ipv4Addr>),
}

impl ResourceRef<'_> {
    /// Copy borrowed components into an independent value.
    pub fn to_owned(self) -> Resource {
        match self {
            Self::Boot(arg) => Resource::Boot(BootArgument(arg.into())),
            Self::Hdd(value) => Resource::Hdd(value),
            Self::Odd(value) => Resource::Odd(value),
            Self::Guid(value) => Resource::Guid(value),
            Self::FsLabel(value) => Resource::FsLabel(value.into()),
            Self::Tftp(value) => Resource::Tftp(value),
        }
    }

    /// Interpret the partition of a boot resource when available.
    pub fn boot_partition(self) -> Result<Option<u16>, UriError> {
        match self {
            Self::Boot(argument) => disk_partition(argument),
            _ => Err(UriError::Resource),
        }
    }
}

impl Resource {
    /// Borrow the components without allocating.
    pub fn as_ref(&self) -> ResourceRef<'_> {
        match self {
            Self::Boot(arg) => ResourceRef::Boot(arg.as_str()),
            Self::Hdd(value) => ResourceRef::Hdd(*value),
            Self::Odd(value) => ResourceRef::Odd(*value),
            Self::Guid(value) => ResourceRef::Guid(*value),
            Self::FsLabel(value) => ResourceRef::FsLabel(value),
            Self::Tftp(value) => ResourceRef::Tftp(*value),
        }
    }
}

impl fmt::Display for ResourceRef<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Boot(root) => write!(out, "boot({root})"),
            Self::Hdd(root) => write!(out, "hdd({root})"),
            Self::Odd(root) => write!(out, "odd({root})"),
            Self::Guid(root) => write!(out, "guid({root})"),
            Self::FsLabel(root) => write!(out, "fslabel({root})"),
            Self::Tftp(None) => out.write_str("tftp()"),
            Self::Tftp(Some(root)) => write!(out, "tftp({root})"),
        }
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_ref().fmt(out)
    }
}

impl FromStr for Resource {
    type Err = UriError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (name, root) = text
            .strip_suffix(')')
            .and_then(|value| value.split_once('('))
            .ok_or(UriError::Resource)?;
        validate_argument(root)?;
        Ok(parse_resource(name, root)?.to_owned())
    }
}

/// Owned Limine locator with optional compression and checksum.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileUri {
    resource: Resource,
    path: BootFilePath,
    compression: Compression,
    digest: Option<Blake2bDigest>,
}

impl FileUri {
    /// Assemble a locator and validate the encoded URI.
    pub fn new(
        resource: Resource,
        path: BootFilePath,
        compression: Compression,
        digest: Option<Blake2bDigest>,
    ) -> Result<Self, UriError> {
        if let Resource::FsLabel(label) = &resource {
            validate_argument(label)?;
        }
        if digest.is_none() && path.as_str().contains('#') {
            return Err(UriError::AmbiguousSuffix);
        }
        let value = Self {
            resource,
            path,
            compression,
            digest,
        };
        if value.to_string().len() > super::MAX_OPTION_BYTES {
            return Err(UriError::TooLong);
        }
        Ok(value)
    }

    /// Device or server supplying the file.
    pub fn resource(&self) -> &Resource {
        &self.resource
    }
    /// File path component.
    pub fn path(&self) -> &BootFilePath {
        &self.path
    }
    /// Requested decoding for this file.
    pub fn compression(&self) -> Compression {
        self.compression
    }
    /// Expected checksum when a suffix is present.
    pub fn digest(&self) -> Option<Blake2bDigest> {
        self.digest
    }
    /// Replace or remove the suffix and revalidate the locator.
    pub fn with_digest(self, digest: Option<Blake2bDigest>) -> Result<Self, UriError> {
        Self::new(self.resource, self.path, self.compression, digest)
    }

    /// Borrow the components without allocating.
    pub fn as_ref(&self) -> FileUriRef<'_> {
        FileUriRef {
            locator: ChecksumTarget {
                resource: self.resource.as_ref(),
                path: self.path.as_str(),
                compression: self.compression,
            },
            digest: self.digest,
        }
    }
}

impl FromStr for FileUri {
    type Err = UriError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() > super::MAX_OPTION_BYTES {
            return Err(UriError::TooLong);
        }
        ParsedUri::parse(text)?.strict(text)?.to_owned()
    }
}

impl fmt::Display for FileUri {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_ref().fmt(out)
    }
}

/// Locator used to obtain bytes independently of a checksum suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChecksumTarget<'a> {
    resource: ResourceRef<'a>,
    path: &'a str,
    compression: Compression,
}

impl<'a> ChecksumTarget<'a> {
    /// Device or server supplying the file.
    pub fn resource(self) -> ResourceRef<'a> {
        self.resource
    }
    /// File path component.
    pub fn path(self) -> &'a str {
        self.path
    }
    /// Requested decoding for this file.
    pub fn compression(self) -> Compression {
        self.compression
    }
}

/// Borrowed validated Limine locator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileUriRef<'a> {
    locator: ChecksumTarget<'a>,
    digest: Option<Blake2bDigest>,
}

impl<'a> FileUriRef<'a> {
    /// Resource, path and compression without the digest suffix.
    pub fn checksum_target(self) -> ChecksumTarget<'a> {
        self.locator
    }
    /// Device or server supplying the file.
    pub fn resource(self) -> ResourceRef<'a> {
        self.locator.resource()
    }
    /// File path component.
    pub fn path(self) -> &'a str {
        self.locator.path()
    }
    /// Requested decoding for this file.
    pub fn compression(self) -> Compression {
        self.locator.compression()
    }
    /// Expected checksum when a suffix is present.
    pub fn digest(self) -> Option<Blake2bDigest> {
        self.digest
    }

    /// Copy borrowed components into an independent value.
    pub fn to_owned(self) -> Result<FileUri, UriError> {
        FileUri::new(
            self.resource().to_owned(),
            BootFilePath(self.path().into()),
            self.compression(),
            self.digest,
        )
    }
}

impl fmt::Display for ChecksumTarget<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.compression() == Compression::Gzip {
            out.write_str("$")?;
        }
        write!(out, "{}:{}", self.resource(), self.path())
    }
}

impl fmt::Display for FileUriRef<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.locator.fmt(out)?;
        if let Some(digest) = self.digest {
            write!(out, "#{digest}")?;
        }
        Ok(())
    }
}

/// A Limine URI component failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum UriError {
    /// Expected resource(argument):/file.
    #[error("expected resource(argument):/file")]
    Syntax,
    /// Unsupported resource selector.
    #[error("unsupported resource selector")]
    Resource,
    /// Invalid resource argument.
    #[error("invalid resource argument")]
    Argument,
    /// Expected a nonempty absolute file path.
    #[error("expected a nonempty absolute file path")]
    Path,
    /// Expected a 128-character hexadecimal BLAKE2b digest.
    #[error("expected a 128-character hexadecimal BLAKE2b digest")]
    Digest,
    /// The final '#' would change the interpreted file or digest.
    #[error("the final '#' would change the interpreted file or digest")]
    AmbiguousSuffix,
    /// The URI exceeds Limine's option byte limit.
    #[error("the URI exceeds Limine's option byte limit")]
    TooLong,
}

#[derive(Debug, Clone, Copy)]
enum ParsedResource {
    Boot,
    Hdd(DrivePartition),
    Odd(DrivePartition),
    Guid(Guid),
    FsLabel,
    Tftp(Option<Ipv4Addr>),
}

#[derive(Debug, Clone)]
pub(super) struct ParsedUri {
    resource: ParsedResource,
    root: Range<usize>,
    path: Range<usize>,
    pub suffix: Option<(Range<usize>, Result<Blake2bDigest, UriError>)>,
    compression: Compression,
}

impl ParsedUri {
    pub fn parse(text: &str) -> Result<Self, UriError> {
        let gzip = text.starts_with('$');
        let start = usize::from(gzip);
        let open = start + text[start..].find('(').ok_or(UriError::Syntax)?;
        let root_start = open + 1;
        let close = root_start + text[root_start..].find("):/").ok_or(UriError::Syntax)?;
        let path_start = close + 2;
        let tail = &text[path_start..];
        let (path, suffix) = match tail.rsplit_once('#') {
            Some((path, digest)) => (
                path,
                Some((path_start + path.len()..text.len(), digest.parse())),
            ),
            None => (tail, None),
        };
        validate_path(path)?;
        let root = &text[root_start..close];
        validate_argument(root)?;
        let resource = match parse_resource(&text[start..open], root)? {
            ResourceRef::Boot(_) => ParsedResource::Boot,
            ResourceRef::Hdd(value) => ParsedResource::Hdd(value),
            ResourceRef::Odd(value) => ParsedResource::Odd(value),
            ResourceRef::Guid(value) => ParsedResource::Guid(value),
            ResourceRef::FsLabel(_) => ParsedResource::FsLabel,
            ResourceRef::Tftp(value) => ParsedResource::Tftp(value),
        };
        Ok(Self {
            resource,
            root: root_start..close,
            path: path_start..path_start + path.len(),
            suffix,
            compression: if gzip {
                Compression::Gzip
            } else {
                Compression::None
            },
        })
    }

    pub fn locator<'a>(&self, text: &'a str) -> ChecksumTarget<'a> {
        let resource = match self.resource {
            ParsedResource::Boot => ResourceRef::Boot(&text[self.root.clone()]),
            ParsedResource::Hdd(value) => ResourceRef::Hdd(value),
            ParsedResource::Odd(value) => ResourceRef::Odd(value),
            ParsedResource::Guid(value) => ResourceRef::Guid(value),
            ParsedResource::FsLabel => ResourceRef::FsLabel(&text[self.root.clone()]),
            ParsedResource::Tftp(value) => ResourceRef::Tftp(value),
        };
        ChecksumTarget {
            resource,
            path: &text[self.path.clone()],
            compression: self.compression,
        }
    }

    pub fn strict<'a>(&self, text: &'a str) -> Result<FileUriRef<'a>, UriError> {
        let digest = self
            .suffix
            .as_ref()
            .map(|(_, digest)| *digest)
            .transpose()?;
        Ok(FileUriRef {
            locator: self.locator(text),
            digest,
        })
    }
}

fn parse_resource<'a>(name: &str, root: &'a str) -> Result<ResourceRef<'a>, UriError> {
    Ok(match name {
        "boot" => ResourceRef::Boot(root),
        "hdd" => ResourceRef::Hdd(root.parse()?),
        "odd" => ResourceRef::Odd(root.parse()?),
        "guid" | "uuid" => ResourceRef::Guid(root.parse()?),
        "fslabel" => ResourceRef::FsLabel(root),
        "tftp" => ResourceRef::Tftp(pxe_server(root)?),
        _ => return Err(UriError::Resource),
    })
}
