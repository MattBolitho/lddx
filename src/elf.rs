use crate::{DynamicDependency, DynamicDependencyParser};
use std::{error::Error, io::Read};

#[derive(Debug, Default)]
pub struct ElfDynamicDependencyParser;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ElfClass {
    Bit32,
    Bit64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ElfEndianness {
    Little,
    Big,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ElfObjectFileType {
    None,
    Relocatable,
    Executable,
    SharedObject,
    Core,
}

/// The fields from the ELF header that we need to parse dynamic dependencies.
struct ElfHeader {
    class: ElfClass,
    endianness: ElfEndianness,
    section_header_offset: u64,
    section_header_string_table_index: u16,
}

impl ElfHeader {
    /// Attempt to read the entirety of an ELF header from a reader.
    fn from_reader(mut reader: impl Read) -> Result<Self, Box<dyn Error>> {
        const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if magic != ELF_MAGIC {
            return Err("The binary does not start with the ELF magic number.".into());
        }

        let mut class_byte = [0u8; 1];
        reader.read_exact(&mut class_byte)?;
        let class = match class_byte[0] {
            1 => ElfClass::Bit32,
            2 => ElfClass::Bit64,
            _ => return Err(format!("Invalid class byte: '{}'", class_byte[0]).into()),
        };

        let mut endianness_byte = [0u8; 1];
        reader.read_exact(&mut endianness_byte)?;
        let endianness = match endianness_byte[0] {
            1 => ElfEndianness::Little,
            2 => ElfEndianness::Big,
            _ => return Err(format!("Invalid endianness byte: '{}'", endianness_byte[0]).into()),
        };

        // Skipping
        // - ELF version (1 byte)
        // - OS ABI (1 byte)
        // - ABI version (1 byte)
        // - Reserved Padding (7 bytes)
        reader.read_exact(&mut [0u8; 10])?;

        let mut object_file_type_bytes = [0u8; 2];
        reader.read_exact(&mut object_file_type_bytes)?;
        let object_file_type = match endianness {
            ElfEndianness::Little => u16::from_le_bytes(object_file_type_bytes),
            ElfEndianness::Big => u16::from_be_bytes(object_file_type_bytes),
        };
        match object_file_type {
            0 => ElfObjectFileType::None,
            1 => ElfObjectFileType::Relocatable,
            2 => ElfObjectFileType::Executable,
            3 => ElfObjectFileType::SharedObject,
            4 => ElfObjectFileType::Core,
            0xFE00..=0xFEFF | 0xFF00..=0xFFFF => {
                return Err(format!(
                    "Unsupported OS-specific ELF object file type: '{}'",
                    object_file_type
                )
                .into());
            }
            _ => {
                return Err(
                    format!("Unsupported ELF object file type: '{}'", object_file_type).into(),
                );
            }
        };

        // Skipping
        // - Machine (2 bytes)
        // - Version (4 bytes)
        // - Entry point address (4 or 8 bytes for 32/64 bit respectively)
        // - Program header table offset (4 or 8 bytes for 32/64 bit respectively)
        let section_header_offset_skip_bytes = match class {
            ElfClass::Bit32 => 14,
            ElfClass::Bit64 => 22,
        };
        reader.read_exact(&mut vec![0u8; section_header_offset_skip_bytes])?;

        let section_header_offset = match class {
            ElfClass::Bit32 => {
                let mut offset_bytes = [0u8; 4];
                reader.read_exact(&mut offset_bytes)?;
                match endianness {
                    ElfEndianness::Little => u32::from_le_bytes(offset_bytes) as u64,
                    ElfEndianness::Big => u32::from_be_bytes(offset_bytes) as u64,
                }
            }
            ElfClass::Bit64 => {
                let mut offset_bytes = [0u8; 8];
                reader.read_exact(&mut offset_bytes)?;
                match endianness {
                    ElfEndianness::Little => u64::from_le_bytes(offset_bytes),
                    ElfEndianness::Big => u64::from_be_bytes(offset_bytes),
                }
            }
        };

        // Skipping
        // - Flags (4 bytes)
        // - ELF header size (2 bytes)
        // - Program header table entry size (2 bytes)
        // - Number of program header table entries (2 bytes)
        // - Section header table entry size (2 bytes)
        reader.read_exact(&mut [0u8; 12])?;

        let mut number_of_section_headers_bytes = [0u8; 2];
        reader.read_exact(&mut number_of_section_headers_bytes)?;
        let number_of_section_headers = match endianness {
            ElfEndianness::Little => u16::from_le_bytes(number_of_section_headers_bytes),
            ElfEndianness::Big => u16::from_be_bytes(number_of_section_headers_bytes),
        };
        if number_of_section_headers == 0 {
            return Err("The ELF binary has no section headers.".into());
        }

        let mut section_header_string_table_index_bytes = [0u8; 2];
        reader.read_exact(&mut section_header_string_table_index_bytes)?;
        let section_header_string_table_index = match endianness {
            ElfEndianness::Little => u16::from_le_bytes(section_header_string_table_index_bytes),
            ElfEndianness::Big => u16::from_be_bytes(section_header_string_table_index_bytes),
        };
        if section_header_string_table_index >= number_of_section_headers {
            return Err(format!(
                "The section header string table index is out of bounds. The binary
                contains {} section headers, but the section header string table index is {}.",
                number_of_section_headers, section_header_string_table_index
            )
            .into());
        }

        Ok(Self {
            class,
            endianness,
            section_header_offset,
            section_header_string_table_index,
        })
    }
}

impl DynamicDependencyParser for ElfDynamicDependencyParser {
    fn parse_dependencies(
        &self,
        data: impl Read,
    ) -> Result<Vec<DynamicDependency>, Box<dyn Error>> {
        let mut reader = data;

        let _elf_header = ElfHeader::from_reader(&mut reader)?;

        const SECTION_HEADER_STRING_TABLE_NAME: &str = ".shstrtab";
        const DYNAMIC_SYMBOL_TABLE_SECTION_NAME: &str = ".dymsym";
        const DYNAMIC_STRING_TABLE_SECTION_NAME: &str = ".dynstr";



        Ok(Default::default())
    }
}
