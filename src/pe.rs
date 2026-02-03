use crate::{DynamicDependency, DynamicDependencyParser};
use std::{error::Error, io::Read};

#[derive(Debug, Default)]
pub struct PeDynamicDependencyParser;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum PeFormat {
    Pe32,
    Pe32Plus,
}

struct PeHeader {
    format: PeFormat,
    import_table_rva: u32,
    import_table_size: u32,
}

impl PeHeader {
    fn from_reader(mut reader: impl Read) -> Result<Self, Box<dyn Error>> {
        const SIGNATURE_OFFSET: u32 = 0x3C;
        reader.read_exact(&mut [0u8; SIGNATURE_OFFSET as usize])?;
        let signature_offset_bytes = &mut [0u8; 4];
        reader.read_exact(signature_offset_bytes)?;
        let signature_offset = u32::from_le_bytes(*signature_offset_bytes);
        reader.read_exact(&mut vec![0u8; (signature_offset - SIGNATURE_OFFSET - 4) as usize])?;

        const PE_SIGNATURE: [u8; 4] = [b'P', b'E', 0x00, 0x00]; // "PE\0\0"
        let mut signature = [0u8; 4];
        reader.read_exact(&mut signature)?;
        if signature != PE_SIGNATURE {
            return Err("The PE signature was not found.".into());
        }

        // Skipping the COFF File Header
        reader.read_exact(&mut [0u8; 20])?;

        let magic_bytes = &mut [0u8; 2];
        reader.read_exact(magic_bytes)?;
        let format = match u16::from_le_bytes(*magic_bytes) {
            0x10B => PeFormat::Pe32,
            0x20B => PeFormat::Pe32Plus,
            _ => return Err("Unknown PE magic number format.".into()),
        };

        // Skipping the remainder of the standard fields to the number of RVAs and sizes.
        match format {
            PeFormat::Pe32 => {
                reader.read_exact(&mut [0u8; 90])?;
            }
            PeFormat::Pe32Plus => {
                reader.read_exact(&mut [0u8; 106])?;
            }
        }

        let mut number_of_rva_and_sizes_bytes = [0u8; 4];
        reader.read_exact(&mut number_of_rva_and_sizes_bytes)?;
        let number_of_rva_and_sizes = u32::from_le_bytes(number_of_rva_and_sizes_bytes);
        if number_of_rva_and_sizes < 2 {
            return Err("The PE file does not contain an import table.".into());
        }

        // Skip over the export table entry
        reader.read_exact(&mut [0u8; 8])?;

        let mut import_table_rva_bytes = [0u8; 4];
        reader.read_exact(&mut import_table_rva_bytes)?;
        let import_table_rva = u32::from_le_bytes(import_table_rva_bytes);
        let mut import_table_size_bytes = [0u8; 4];
        reader.read_exact(&mut import_table_size_bytes)?;
        let import_table_size = u32::from_le_bytes(import_table_size_bytes);

        let remaining_directories = number_of_rva_and_sizes - 2;
        reader.read_exact(&mut vec![0u8; (remaining_directories * 8) as usize])?;

        Ok(Self {
            format,
            import_table_rva,
            import_table_size,
        })
    }
}

impl DynamicDependencyParser for PeDynamicDependencyParser {
    fn parse_dependencies(
        &self,
        data: impl Read,
    ) -> Result<Vec<DynamicDependency>, Box<dyn Error>> {
        let mut reader = data;

        let pe_header = PeHeader::from_reader(&mut reader)?;

        println!("Import Table RVA: {}", pe_header.import_table_rva);
        println!("Import Table Size: {}", pe_header.import_table_size);

        Ok(Default::default())
    }
}
