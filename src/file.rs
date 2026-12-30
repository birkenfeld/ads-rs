//! File access over ADS.

use std::io;

use crate::errors::ErrorKind;
use crate::index;
use crate::{Device, Error, Result};
use byteorder::{ByteOrder, LE};

/// A file opened within the PLC.  Files implement `Read` and `Write`, so they
/// can be used like normal files in Rust APIs.
///
/// The file is closed automatically on drop.
pub struct File<'c> {
    device: Device<'c>,
    handle: u32,
}

impl<'c> File<'c> {
    /// Open a file.  `flags` must be combined from the constants in this module.
    pub fn open(device: Device<'c>, filename: impl AsRef<[u8]>, flags: u32) -> Result<Self> {
        let mut hdl = [0; 4];
        device.write_read_exact(index::FILE_OPEN, flags, filename.as_ref(), &mut hdl)?;
        Ok(File { device, handle: u32::from_le_bytes(hdl) })
    }

    /// Delete a file.  `flags` must be combined from the constants in this module.
    pub fn delete(device: Device, filename: impl AsRef<[u8]>, flags: u32) -> Result<()> {
        device
            .write_read(index::FILE_DELETE, flags, filename.as_ref(), &mut [])
            .map(drop)
    }
}

/// Return a list of files in the named directory.
///
/// Returned tuples are (name, attributes, size).  Returned filenames are not String
/// since they are likely encoded in Windows-1252.
pub fn listdir(device: Device, dirname: impl AsRef<[u8]>) -> Result<Vec<(Vec<u8>, u32, u64)>> {
    let mut files = Vec::new();
    let mut buf = [0; 324];
    // Initial offset.  Offset 4 would start at the TwinCAT Boot directory instead.
    let mut offset = 1;
    // Initial argument, should be empty in later calls.
    let mut argument = dirname.as_ref().to_vec();
    argument.extend(b"\\*.*");

    loop {
        match device.write_read_exact(index::FILE_BROWSE, offset, &argument, &mut buf) {
            // "Not found" marks the end of the list.
            Err(err) if matches!(err.kind(), ErrorKind::Ads(0x70c)) => return Ok(files),
            Err(err) => return Err(err),

            Ok(()) => {
                let attrs = LE::read_u32(&buf[4..8]);
                let sizeh = LE::read_u32(&buf[32..36]);
                let sizel = LE::read_u32(&buf[36..40]);
                let size = (sizeh as u64) << 32 | sizel as u64;
                let name = buf[48..].iter().copied().take_while(|&b| b != 0).collect();
                files.push((name, attrs, size));
            }
        }

        offset = LE::read_u32(&buf[..4]);
        argument.clear();
    }
}

impl io::Write for File<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.device
            .write_read(index::FILE_WRITE, self.handle, data, &mut [])
            // need to convert errors back to io::Error
            .map_err(map_error)
            // no info about written length is returned
            .map(|_| data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl std::io::Read for File<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.device
            .write_read(index::FILE_READ, self.handle, &[], data)
            .map_err(map_error)
    }
}

impl Drop for File<'_> {
    fn drop(&mut self) {
        let _ = self.device.write_read(index::FILE_CLOSE, self.handle, &[], &mut []);
    }
}

// Map an ads::Error to an io::Error, trying to keep semantics where possible
fn map_error(e: Error) -> io::Error {
    let kind = match e.kind() {
        ErrorKind::Ads(0x704) => io::ErrorKind::InvalidInput,
        ErrorKind::Ads(0x70c) => io::ErrorKind::NotFound,

        ErrorKind::Io(source) => {
            if let Some(code) = source.as_ref().raw_os_error() {
                return io::Error::from_raw_os_error(code);
            }

            source.as_ref().kind()
        }

        _ => io::ErrorKind::Other,
    };

    io::Error::new(kind, e)
}

/// File read mode.
pub const READ: u32 = 1 << 0;
/// File write mode.
pub const WRITE: u32 = 1 << 1;
/// File append mode.
pub const APPEND: u32 = 1 << 2;
/// Unknown.
pub const PLUS: u32 = 1 << 3;
/// Binary file mode.
pub const BINARY: u32 = 1 << 4;
/// Text file mode.
pub const TEXT: u32 = 1 << 5;
/// Unknown.
pub const ENSURE_DIR: u32 = 1 << 6;
/// Unknown.
pub const ENABLE_DIR: u32 = 1 << 7;
/// Unknown.
pub const OVERWRITE: u32 = 1 << 8;
/// Unknown.
pub const OVERWRITE_RENAME: u32 = 1 << 9;

/// File attribute bit for directories.
pub const DIRECTORY: u32 = 0x10;
