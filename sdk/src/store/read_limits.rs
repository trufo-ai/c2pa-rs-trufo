// Copyright 2026 Trufo, Inc. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

use crate::settings::Settings;

/// What the manifests of a store, or of all the ingredients of a claim, may still take up, as
/// they are all held at once.
#[derive(Clone, Debug)]
pub(crate) struct ReadLimits {
    /// Bytes that compressed manifests may unpack to.
    pub(crate) unpacked_size: usize,
}

impl ReadLimits {
    pub(crate) fn new(settings: &Settings) -> Self {
        Self {
            unpacked_size: settings
                .core
                .max_decompressed_manifest_size_in_mb
                .saturating_mul(1024 * 1024),
        }
    }
}
