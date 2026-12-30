//! Wrappers for symbol operations and symbol handles.

use std::collections::HashMap;
use std::convert::{TryFrom, TryInto};
use std::io;

use byteorder::{ByteOrder, ReadBytesExt, LE};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::index;
use crate::{Device, Error, InvokeId, Result};

/// A handle to a variable within the ADS device.
///
/// The handle is released automatically on drop.
#[derive(Debug)]
pub struct Handle<'c> {
    device: Device<'c>,
    handle: u32,
}

impl<'c> Handle<'c> {
    /// Create a new handle to a single symbol.
    pub fn new(device: Device<'c>, symbol: &str) -> Result<Self> {
        let mut handle_bytes = [0; 4];
        device.write_read_exact(index::GET_SYMHANDLE_BYNAME, 0, symbol.as_bytes(), &mut handle_bytes)?;
        Ok(Self { device, handle: u32::from_le_bytes(handle_bytes) })
    }

    /// Return the raw handle.
    pub fn raw(&self) -> u32 {
        self.handle
    }

    /// Read data from the variable (returned data must match size of buffer).
    pub fn read(&self, buf: &mut [u8]) -> Result<()> {
        self.device.read_exact(index::RW_SYMVAL_BYHANDLE, self.handle, buf)
    }

    /// Write data to the variable.
    pub fn write(&self, buf: &[u8]) -> Result<()> {
        self.device.write(index::RW_SYMVAL_BYHANDLE, self.handle, buf)
    }

    /// Read data of given type.
    ///
    /// Any type that supports `zerocopy::FromBytes` can be read.  You can also
    /// derive that trait on your own structures and read structured data
    /// directly from the symbol.
    ///
    /// Note: to be independent of the host's byte order, use the integer types
    /// defined in `zerocopy::byteorder`.
    pub fn read_value<T: Default + IntoBytes + FromBytes>(&self) -> Result<T> {
        self.device.read_value(index::RW_SYMVAL_BYHANDLE, self.handle)
    }

    /// Write data of given type.
    ///
    /// See `read_value` for details.
    pub fn write_value<T: IntoBytes + Immutable>(&self, value: &T) -> Result<()> {
        self.device.write_value(index::RW_SYMVAL_BYHANDLE, self.handle, value)
    }
}

impl Drop for Handle<'_> {
    fn drop(&mut self) {
        let _ = self.device.write(index::RELEASE_SYMHANDLE, 0, &self.handle.to_le_bytes());
    }
}

/// Get symbol size by name.
pub fn get_size(device: Device<'_>, symbol: &str) -> Result<usize> {
    let mut buf = [0; 12];
    device.write_read_exact(index::GET_SYMINFO_BYNAME, 0, symbol.as_bytes(), &mut buf)?;
    Ok(u32::from_le_bytes(buf[8..].try_into().expect("size")) as usize)
}

/// Get symbol location (index group and index offset) by name.
pub fn get_location(device: Device<'_>, symbol: &str) -> Result<(u32, u32)> {
    let mut buf = [0; 12];
    device.write_read_exact(index::GET_SYMINFO_BYNAME, 0, symbol.as_bytes(), &mut buf)?;
    Ok((
        u32::from_le_bytes(buf[0..4].try_into().expect("size")),
        u32::from_le_bytes(buf[4..8].try_into().expect("size")),
    ))
}

/// Represents a symbol in the PLC memory.
pub struct Symbol {
    /// Hierarchical name of the symbol.
    pub name: String,
    /// Index group of the symbol location.
    pub ix_group: u32,
    /// Index offset of the symbol location.
    pub ix_offset: u32,
    /// Type name of the symbol.
    pub typ: String,
    /// Total size of the symbol, in bytes.
    pub size: usize,
    /// Base type:
    /// - 0 - void
    /// - 2 - INT (i16)
    /// - 3 - DINT (i32)
    /// - 4 - REAL (f32)
    /// - 5 - LREAL (f64)
    /// - 16 - SINT (i8)
    /// - 17 - USINT/BYTE (u8)
    /// - 18 - UINT/WORD (u16)
    /// - 19 - UDINT/DWORD (u32)
    /// - 20 - LINT (i64)
    /// - 21 - ULINT/LWORD (u64)
    /// - 30 - STRING
    /// - 31 - WSTRING
    /// - 32 - REAL80 (f80)
    /// - 33 - BOOL (u1)
    /// - 65 - Other/Compound type
    pub base_type: u32,
    /// Symbol flags:
    /// - 0x01 - Persistent
    /// - 0x02 - Bit value
    /// - 0x04 - Reference to
    /// - 0x08 - Type GUID present
    /// - 0x10 - TComInterfacePtr
    /// - 0x20 - Read only
    /// - 0x40 - ITF method access
    /// - 0x80 - Method deref
    /// - 0x0F00 - Context mask
    /// - 0x1000 - Attributes present
    /// - 0x2000 - Static
    /// - 0x4000 - Init on reset
    /// - 0x8000 - Extended flags present
    pub flags: u32,
}

/// Represents a type in the PLC's type inventory.
pub struct Type {
    /// Name of the type.
    pub name: String,
    /// Total size of the type, in bytes.
    pub size: usize,
    /// If the type is an array, (lower, upper) index bounds for all dimensions.
    pub array: Vec<(i32, i32)>,
    /// If the type is a struct, all fields it contains.
    pub fields: Vec<Field>,
    /// Base type (see [`Symbol::base_type`]).
    pub base_type: u32,
    /// Type flags:
    /// - 0x01 - Data type
    /// - 0x02 - Data item
    /// - 0x04 - Reference to
    /// - 0x08 - Method deref
    /// - 0x10 - Oversample
    /// - 0x20 - Bit values
    /// - 0x40 - Prop item
    /// - 0x80 - Type GUID present
    /// - 0x0100 - Persistent
    /// - 0x0200 - Copy mask
    /// - 0x0400 - TComInterfacePtr
    /// - 0x0800 - Method infos present
    /// - 0x1000 - Attributes present
    /// - 0x2000 - Enum infos present
    /// - 0x010000 - Aligned
    /// - 0x020000 - Static
    /// - 0x040000 - Contains/Has Sp levels present
    /// - 0x080000 - Ignore persistent data
    /// - 0x100000 - Any size array
    /// - 0x200000 - Persistent datatype
    /// - 0x400000 - Init on reset
    /// - 0x800000 - Is/Contains PLC pointer type
    /// - 0x01000000 - Refactor infos present
    pub flags: u32,
}

/// Represents a field of a structure type.
pub struct Field {
    /// Name of the field.
    pub name: String,
    /// Type name of the field.
    pub typ: String,
    /// Offset of the field in the structure.  If `None`, the field is defined
    /// in some other memory block and not inline to the structure.
    pub offset: Option<u32>,
    /// Size of the field, in bytes.
    pub size: usize,
    /// If the field is an array, (lower, upper) index bounds for all dimensions.
    pub array: Vec<(i32, i32)>,
    /// Base type (see [`Symbol::base_type`]).
    pub base_type: u32,
    /// Type flags (see [`Type::flags`]).
    pub flags: u32,
}

/// A mapping from type name to type.
pub type TypeMap = HashMap<String, Type>;

/// Get and decode symbol and type information from the PLC.
pub fn get_symbol_info(device: Device<'_>) -> Result<(Vec<Symbol>, TypeMap)> {
    // Query the sizes of symbol and type info.
    let mut read_data = [0; 64];
    device.read_exact(index::SYM_UPLOAD_INFO2, 0, &mut read_data)?;
    let symbol_len = LE::read_u32(&read_data[4..]) as usize;
    let types_len = LE::read_u32(&read_data[12..]) as usize;

    // Query the type info.
    let mut type_data = vec![0; types_len];
    let type_id = device.read_exact_into(index::SYM_DT_UPLOAD, 0, &mut type_data)?;

    // Query the symbol info.
    let mut symbol_data = vec![0; symbol_len];
    let symbol_id = device.read_exact_into(index::SYM_UPLOAD, 0, &mut symbol_data)?;

    decode_uploads(&symbol_data, Some(symbol_id), &type_data, Some(type_id))
}

fn take_bytes<'a>(data: &mut &'a [u8], size: usize) -> io::Result<&'a [u8]> {
    let bytes = data.get(..size).ok_or(io::ErrorKind::UnexpectedEof)?;
    *data = &data[size..];
    Ok(bytes)
}

fn take_entry<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let size = data.read_u32::<LE>()? as usize;
    let payload = size
        .checked_sub(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("invalid entry size {size}")))?;

    take_bytes(data, payload)
}

fn take_string(data: &mut &[u8], len: usize) -> io::Result<String> {
    let bytes = take_bytes(data, len + 1)?;
    Ok(String::from_utf8_lossy(&bytes[..len]).into_owned())
}

/// Decode symbol and type information from the PLC.
///
/// The data must come from the `SYM_UPLOAD` and `SYM_DT_UPLOAD` queries,
/// respectively.
///
/// Returns a list of symbols, and a map of type names to types.
pub fn decode_symbol_info(symbol_data: Vec<u8>, type_data: Vec<u8>) -> Result<(Vec<Symbol>, TypeMap)> {
    decode_uploads(&symbol_data, None, &type_data, None)
}

fn decode_uploads(
    mut symbol_data: &[u8], symbol_id: Option<InvokeId>, mut type_data: &[u8], type_id: Option<InvokeId>,
) -> Result<(Vec<Symbol>, TypeMap)> {
    fn decode_type_info(
        mut ptr: &[u8], parent: Option<&mut Type>, type_id: Option<InvokeId>,
    ) -> Result<Option<Type>> {
        let parse_error = |err| Error::reply("decoding type info", err, type_id);
        let version = ptr.read_u32::<LE>().map_err(parse_error)?;

        if version != 1 {
            return Err(Error::reply(
                "decoding type info",
                format!("unknown type info version {version}"),
                type_id,
            ));
        }

        let _subitem_index = ptr.read_u16::<LE>().map_err(parse_error)?;
        let _plc_interface_id = ptr.read_u16::<LE>().map_err(parse_error)?;
        let _reserved = ptr.read_u32::<LE>().map_err(parse_error)?;
        let size = ptr.read_u32::<LE>().map_err(parse_error)? as usize;
        let offset = ptr.read_u32::<LE>().map_err(parse_error)?;
        let base_type = ptr.read_u32::<LE>().map_err(parse_error)?;
        let flags = ptr.read_u32::<LE>().map_err(parse_error)?;
        let len_name = ptr.read_u16::<LE>().map_err(parse_error)? as usize;
        let len_type = ptr.read_u16::<LE>().map_err(parse_error)? as usize;
        let len_comment = ptr.read_u16::<LE>().map_err(parse_error)? as usize;
        let array_dim = ptr.read_u16::<LE>().map_err(parse_error)?;
        let sub_items = ptr.read_u16::<LE>().map_err(parse_error)?;

        let name = take_string(&mut ptr, len_name).map_err(parse_error)?;
        let typ = take_string(&mut ptr, len_type).map_err(parse_error)?;
        take_bytes(&mut ptr, len_comment + 1).map_err(parse_error)?;

        let mut array = vec![];
        for _ in 0..array_dim {
            let lower = ptr.read_i32::<LE>().map_err(parse_error)?;
            let total = ptr.read_i32::<LE>().map_err(parse_error)?;
            let upper = i32::try_from(i64::from(lower) + i64::from(total) - 1)
                .map_err(|_| Error::reply("decoding type info", "invalid array bounds", type_id))?;

            array.push((lower, upper));
        }

        if let Some(parent) = parent {
            if sub_items != 0 {
                return Err(Error::reply("decoding type info", "unexpected nested fields", type_id));
            }

            // Offset -1 marks that the field is placed somewhere else in memory
            // (e.g. AT %Mxx).
            let offset = if offset == 0xFFFF_FFFF { None } else { Some(offset) };
            parent.fields.push(Field { name, typ, offset, size, array, base_type, flags });
            Ok(None)
        } else {
            if offset != 0 {
                let detail = format!("unexpected base type offset {offset}");
                return Err(Error::reply("decoding type info", detail, type_id));
            }

            let mut typinfo = Type { name, size, array, base_type, flags, fields: Vec::new() };

            for _ in 0..sub_items {
                let sub_ptr = take_entry(&mut ptr).map_err(parse_error)?;
                decode_type_info(sub_ptr, Some(&mut typinfo), type_id)?;
            }

            // following fields (variable length), which we jump over:
            // - type GUID if flags has Type GUID
            // - copy mask of *size* bytes
            // - # of methods and method entries if flags has Method infos
            // - # of attributes and attributes if flags has Attributes
            // - # of enum infos and enum infos if flags has Enum infos
            // - refactor infos if flags has Refactor infos
            // - splevels if flags has SP levels

            Ok(Some(typinfo))
        }
    }

    let mut type_map = HashMap::new();
    let parse_type_error = |err| Error::reply("decoding type info", err, type_id);

    while !type_data.is_empty() {
        let entry = take_entry(&mut type_data).map_err(parse_type_error)?;
        let typ = decode_type_info(entry, None, type_id)?.expect("base type");
        type_map.insert(typ.name.clone(), typ);
    }

    let mut symbols = Vec::new();
    let parse_error = |err| Error::reply("decoding symbol info", err, symbol_id);

    while !symbol_data.is_empty() {
        let mut entry_ptr = take_entry(&mut symbol_data).map_err(parse_error)?;
        let ix_group = entry_ptr.read_u32::<LE>().map_err(parse_error)?;
        let ix_offset = entry_ptr.read_u32::<LE>().map_err(parse_error)?;
        let size = entry_ptr.read_u32::<LE>().map_err(parse_error)? as usize;
        let base_type = entry_ptr.read_u32::<LE>().map_err(parse_error)?;
        let flags = entry_ptr.read_u16::<LE>().map_err(parse_error)? as u32;
        let _legacy_array_dim = entry_ptr.read_u16::<LE>().map_err(parse_error)?;
        let len_name = entry_ptr.read_u16::<LE>().map_err(parse_error)? as usize;
        let len_type = entry_ptr.read_u16::<LE>().map_err(parse_error)? as usize;
        let _len_comment = entry_ptr.read_u16::<LE>().map_err(parse_error)? as usize;

        let name = take_string(&mut entry_ptr, len_name).map_err(parse_error)?;
        let typ = take_string(&mut entry_ptr, len_type).map_err(parse_error)?;

        // following fields (variable length), which we jump over:
        // - comment with \0
        // - type GUID if flags has Type GUID
        // - # of attributes and attribute entries if flags has Attributes
        // - flags2 if flags has Extended flags
        // - if flags2 has Old names

        symbols.push(Symbol { name, ix_group, ix_offset, typ, size, base_type, flags });
    }

    Ok((symbols, type_map))
}
