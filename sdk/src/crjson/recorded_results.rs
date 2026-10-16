// Copyright 2026 Trufo, Inc. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

//! The results that ingredient assertions record about the manifests of a store.

use std::collections::HashMap;

use super::CrJsonExporter;
use crate::{
    assertion::AssertionBase,
    assertions::Ingredient,
    jumbf::labels::manifest_label_from_uri,
    validation_results::{referenced_claim_labels, StatusCodes},
    validation_status::log_kind,
};

impl CrJsonExporter<'_> {
    /// Adds the results recorded about each ingredient manifest, recorded ingredientDeltas
    /// included. With the read-time entries that are not among them, which the reader's deltas
    /// hold, they are the manifest's results (C2PA 2.4 §15.11.3.3).
    pub(super) fn add_recorded_results(
        &self,
        map: &mut HashMap<String, (StatusCodes, String)>,
        validation_time: &str,
    ) {
        let referenced = referenced_claim_labels(&self.reader.store);
        for ingredient in self
            .reader
            .store
            .claims()
            .iter()
            .filter(|c| referenced.contains(c.label()))
            .flat_map(|c| c.ingredient_assertions())
            .filter_map(|a| Ingredient::from_assertion(a.assertion()).ok())
        {
            let Some(target_label) = ingredient
                .c2pa_manifest()
                .and_then(|hashed| manifest_label_from_uri(&hashed.url()))
            else {
                continue;
            };
            if let Some(results) = &ingredient.validation_results {
                if let Some(codes) = results.active_manifest() {
                    merge_status_codes(map, target_label, codes, validation_time);
                }
                for idv in results.ingredient_deltas().into_iter().flatten() {
                    if let Some(delta_label) = self
                        .ingredient_assertion_uri_to_manifest_label(idv.ingredient_assertion_uri())
                    {
                        let codes = idv.validation_deltas();
                        merge_status_codes(map, delta_label, codes, validation_time);
                    }
                }
            } else if let Some(statuses) = &ingredient.validation_status {
                // v1 and v2 ingredients record a flat list, sorted here by kind
                // as the reader sorts it
                let mut codes = StatusCodes::default();
                for status in statuses {
                    codes.add_status(status.clone().set_kind(log_kind(status.code())));
                }
                merge_status_codes(map, target_label, &codes, validation_time);
            }
        }
    }
}

/// Adds `codes` to the entry for `label`, skipping any status the entry already
/// holds with the same code and url in the same category.
pub(super) fn merge_status_codes(
    map: &mut HashMap<String, (StatusCodes, String)>,
    label: String,
    codes: &StatusCodes,
    validation_time: &str,
) {
    let (merged, _) = map
        .entry(label)
        .or_insert_with(|| (StatusCodes::default(), validation_time.to_string()));
    for (existing, statuses) in [
        (&mut merged.success, &codes.success),
        (&mut merged.informational, &codes.informational),
        (&mut merged.failure, &codes.failure),
    ] {
        for status in statuses {
            // not PartialEq: kind is not serialized, so recorded statuses lack it
            if !existing
                .iter()
                .any(|s| s.code() == status.code() && s.url() == status.url())
            {
                existing.push(status.clone());
            }
        }
    }
}
