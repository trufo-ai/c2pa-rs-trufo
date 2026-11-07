// Copyright 2026 Trufo, Inc. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

use std::io::{Cursor, Read};

use byteorder::{BigEndian, ReadBytesExt};
use id3::Tag;

use super::{is_c2pa_mime_type, ID3V2Header};
use crate::{
    asset_io::ReadSeek,
    error::{Error, Result},
    utils::io_utils::stream_len,
};

/// Reads C2PA GEOB frames individually so duplicate descriptions cannot hide stores.
pub(crate) fn read_manifest_from_id3(input: &mut dyn ReadSeek) -> Result<Option<Vec<u8>>> {
    input.rewind()?;
    let mut raw = [0u8; 10];
    if input.read_exact(&mut raw).is_err() {
        return Ok(None);
    }
    let Ok(Some(header)) = ID3V2Header::parse_from_bytes(&raw) else {
        return Ok(None);
    };
    if u64::from(header.get_size()) > stream_len(input)? {
        return Ok(None);
    }
    let version = header._version_major;
    let mut remaining = u64::from(header.tag_size);
    let mut body = input.take(remaining);
    let mut frames: Box<dyn Read + '_> = if version < 4 && header._flags & 0x80 != 0 {
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes)?;
        let mut after_ff = false;
        bytes.retain(|byte| {
            let keep = !(after_ff && *byte == 0);
            after_ff = keep && *byte == 0xff;
            keep
        });
        Box::new(Cursor::new(bytes))
    } else {
        Box::new(body)
    };
    if header._flags & 0x40 != 0 {
        // v2.2 uses this bit for unsupported tag compression
        if version == 2 {
            return Ok(None);
        }
        let Ok(size) = frames.read_u32::<BigEndian>() else {
            return Ok(None);
        };
        // v2.3 excludes the size field; v2.4 includes it and uses synchsafe sizes
        let size = if version == 3 {
            u64::from(size) + 4
        } else {
            u64::from(ID3V2Header::decode_tag_size(size))
        };
        let Some(left) = remaining
            .checked_sub(size)
            .filter(|_| size >= if version == 3 { 10 } else { 6 })
        else {
            return Ok(None);
        };
        if std::io::copy(&mut (&mut frames).take(size - 4), &mut std::io::sink())? != size - 4 {
            return Ok(None);
        }
        remaining = left;
    }

    let header_len = if version == 2 { 6 } else { 10 };
    let mut manifest = None;
    while remaining >= header_len as u64 {
        let mut raw = [0u8; 10];
        if frames.read_exact(&mut raw[..header_len]).is_err() || raw[0] == 0 {
            break;
        }
        let size = if version == 2 {
            u32::from_be_bytes([0, raw[3], raw[4], raw[5]])
        } else {
            let size = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
            if version == 3 {
                size
            } else {
                ID3V2Header::decode_tag_size(size)
            }
        };
        // check the declared size before the v2.3 decoder allocates a frame buffer
        let Some(left) = remaining.checked_sub(header_len as u64 + u64::from(size)) else {
            return Ok(None);
        };
        // one-frame tags preserve the dependency's decoding without description deduplication
        let mut single = vec![b'I', b'D', b'3', version, 0, 0];
        single.extend_from_slice(&encode_tag_size(header_len as u32 + size).to_be_bytes());
        single.extend_from_slice(&raw[..header_len]);
        let mut content = (&mut frames).take(u64::from(size));
        content.read_to_end(&mut single)?;
        if content.limit() != 0 {
            return Ok(None);
        }
        let Ok(tag) = Tag::read_from2(Cursor::new(single)) else {
            return Ok(None);
        };
        for object in tag
            .encapsulated_objects()
            .filter(|object| is_c2pa_mime_type(&object.mime_type))
        {
            if manifest.is_some() {
                return Err(Error::TooManyManifestStores);
            }
            manifest = Some(object.data.clone());
        }
        remaining = left;
    }
    Ok(manifest)
}

fn encode_tag_size(n: u32) -> u32 {
    (n & 0x7f) | ((n & 0x3f80) << 1) | ((n & 0x1f_c000) << 2) | ((n & 0x0fe0_0000) << 3)
}
