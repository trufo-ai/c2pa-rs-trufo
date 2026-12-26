// Copyright 2026 Trufo, Inc. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

use std::collections::{HashMap, HashSet};

use crate::{
    assertion::AssertionBase,
    assertions::Ingredient,
    claim::Claim,
    crypto::cose::open_cose_sign1,
    error::{Error, Result},
    identity::{claim_aggregation::IcaCredential, IdentityAssertion, SignerPayload},
    jumbf::{boxes::JUMBFSuperBox, labels::to_absolute_uri},
    settings::Settings,
    store::Store,
};

/// Values that the CBOR and JSON of a store may hold. The memory that a store takes follows the
/// number of its values, not its size.
pub(crate) const MAX_VALUES: usize = 200_000;

/// Bytes that a label, a media type or the name of an algorithm may have. They are copied for each
/// thing that refers to them, which the number of values does not show.
const MAX_NAME_SIZE: usize = 500;

/// What the manifests of a store, or of all the ingredients of a claim, may still take up, as
/// they are all held at once.
#[derive(Clone, Debug)]
pub(crate) struct ReadLimits {
    /// Bytes that compressed manifests may unpack to.
    pub(crate) unpacked_size: usize,

    values: usize,
}

impl ReadLimits {
    pub(crate) fn new(settings: &Settings) -> Self {
        Self {
            unpacked_size: settings
                .core
                .max_decompressed_manifest_size_in_mb
                .saturating_mul(1024 * 1024),
            values: MAX_VALUES,
        }
    }

    pub(crate) fn check_name(name: &str) -> Result<()> {
        if name.len() > MAX_NAME_SIZE {
            return Err(Error::TooManyValues { max: MAX_NAME_SIZE });
        }
        Ok(())
    }

    /// Takes the values in the boxes of a manifest off the limit, before any of them is decoded.
    pub(crate) fn take_values(&mut self, sbox: &JUMBFSuperBox) -> Result<()> {
        Self::check_name(&sbox.desc_box().label())?;
        for idx in 0..sbox.data_box_count() {
            if let Some(inner) = sbox.data_box_as_superbox(idx) {
                self.take_values(inner)?;
            } else if let Some(json) = sbox.data_box_as_json_box(idx) {
                self.take(count_json(json.json()))?;
            } else if let Some(cbor) = sbox.data_box_as_cbor_box(idx) {
                self.take(count_cbor(cbor.cbor()))?;
            } else if let Some(file) = sbox.data_box_as_embedded_media_type_box(idx) {
                Self::check_name(&file.media_type())?;
            }
        }
        Ok(())
    }

    /// Takes the values that the signatures of a claim and of its identities hold as bytes off the
    /// limit. What cannot be opened here is not opened later either.
    pub(crate) fn take_signatures(&mut self, claim: &Claim) -> Result<()> {
        if let Ok((_, held)) = open_cose_sign1(claim.signature_val()) {
            self.take(held)?;
        }
        for assertion in claim.claim_assertion_store() {
            let Ok(identity) = IdentityAssertion::from_assertion(assertion.assertion()) else {
                continue;
            };
            self.take_hashes(&identity.signer_payload)?;
            if let Ok((sign1, held)) = open_cose_sign1(&identity.signature) {
                self.take(count_cbor(&identity.signature) + held)?;
                let credential = sign1.payload.unwrap_or_default();
                if let Ok(credential) = serde_json::from_slice::<IcaCredential>(&credential) {
                    self.take_hashes(&credential.credential_subjects.first().c2pa_asset)?;
                }
            }
        }
        Ok(())
    }

    /// The results of an identity give the hashes of its payload as JSON, one number for each byte.
    fn take_hashes(&mut self, payload: &SignerPayload) -> Result<()> {
        let hashes = payload
            .referenced_assertions
            .iter()
            .map(|it| it.hash().len());
        self.take(hashes.sum())
    }

    /// Takes what is read again off the limit: an assertion for each reference to it, by its bytes,
    /// and a manifest for each ingredient that names it, by its values. The first use of each is free,
    /// as it has been counted with the boxes.
    pub(crate) fn take_references(
        &mut self,
        store: &Store,
        manifest_values: &HashMap<String, usize>,
    ) -> Result<()> {
        let mut ingredients = HashSet::new();
        let mut assertions = HashSet::new();
        for claim in store.claims() {
            for ingredient in claim.ingredient_assertions() {
                let ingredient = Ingredient::from_assertion(ingredient.assertion()).ok();
                if let Some(manifest) = ingredient.and_then(|it| it.c2pa_manifest()) {
                    let label = Store::manifest_label_from_path(&manifest.url());
                    let values = manifest_values.get(&label).copied().unwrap_or(0);
                    if !ingredients.insert(label) {
                        self.take(values)?;
                    }
                }
            }
            for reference in claim.assertions() {
                let uri = to_absolute_uri(claim.label(), &reference.url());
                let manifest = Store::manifest_label_from_path(&uri);
                if !assertions.insert((manifest, Claim::assertion_label_from_link(&uri))) {
                    if let Ok(assertion) = store.get_claim_assertion_from_uri(&uri) {
                        self.take(assertion.assertion().data().len())?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn taken(&self) -> usize {
        MAX_VALUES - self.values
    }

    fn take(&mut self, count: usize) -> Result<()> {
        self.values = self
            .values
            .checked_sub(count)
            .ok_or(Error::TooManyValues { max: MAX_VALUES })?;
        Ok(())
    }
}

/// Counts the values and tags of CBOR data by their heads. Invalid data counts as at least what a
/// decoder reads before it fails.
pub(crate) fn count_cbor(mut data: &[u8]) -> usize {
    let mut count = 0;
    while let Some((head, rest)) = data.split_first() {
        count += 1;
        let info = head & 0x1f;
        let argument_len = match info {
            24..=27 => 1 << (info - 24),
            _ => 0,
        };
        let Some((argument, rest)) = rest.split_at_checked(argument_len) else {
            break;
        };
        // only byte and text strings have content that is not values itself
        let content_len = match head >> 5 {
            2 | 3 if info < 24 => u64::from(info),
            2 | 3 => argument.iter().fold(0, |len, b| len << 8 | u64::from(*b)),
            _ => 0,
        };
        let content_len = usize::try_from(content_len).unwrap_or(usize::MAX);
        data = rest.get(content_len..).unwrap_or_default();
    }
    count
}

/// Counts the values of JSON data, keys included, by the punctuation around them.
pub(crate) fn count_json(data: &[u8]) -> usize {
    let (mut count, mut in_text, mut escaped) = (1, false, false);
    for byte in data {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_text => escaped = true,
            b'"' => in_text = !in_text,
            b'[' | b'{' | b',' | b':' if !in_text => count += 1,
            _ => {}
        }
    }
    count
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::{
        assertions::{Relationship, User},
        hashed_uri::HashedUri,
        jumbf::boxes::{
            BMFFBox, Cai, JUMBFCBORContentBox, JUMBFEmbeddedFileDescriptionBox,
            JUMBFJSONContentBox, CAI_CBOR_ASSERTION_UUID, CAI_MANIFEST_UUID,
        },
        status_tracker::StatusTracker,
        store::Store,
        utils::test::create_test_claim,
        validation_results::ValidationResults,
        Context,
    };

    #[test]
    fn test_counts_values() {
        for (cbor, count) in [
            (&b"\x00"[..], 1),
            // [1, 24, 256, 65536, 4294967296], with arguments of 0 to 8 bytes
            (b"\x85\x01\x18\x18\x19\x01\x00\x1a\x00\x01\x00\x00\x1b\x00\x00\x00\x01\x00\x00\x00\x00", 6),
            // {"ab": h'8080', "c": [_ 1, 2]}, the last ended by a break
            (b"\xa2\x62ab\x42\x80\x80\x61c\x9f\x01\x02\xff", 8),
            // two tags on a string with a length byte
            (b"\xc1\xd8\x2a\x78\x03\x80\x80\x80", 3),
            // cut off in an argument and in a string
            (b"\x82\x00\x19\x01", 3),
            (b"\x82\x00\x5bzzzzzzzz\x00", 3),
        ] {
            assert_eq!(count_cbor(cbor), count, "{cbor:x?}");
        }

        for (json, count) in [
            ("0", 1),
            (r#"{"a": [1, 2], "b": "c"}"#, 7),
            (r#"["[,\":{", 1]"#, 3),
        ] {
            assert_eq!(count_json(json.as_bytes()), count, "{json}");
        }
    }

    // nothing else reads a claim whose references repeat
    #[test]
    fn test_takes_what_is_read_again() {
        let mut claim = create_test_claim().unwrap();
        let json = "[0, 0]";
        let user = claim
            .add_assertion(&User::new("com.example.json", json))
            .unwrap();
        let manifest = HashedUri::new(claim.uri(), None, &[]);
        for _ in 0..3 {
            let mut ingredient = Ingredient::new_v3(Relationship::ComponentOf)
                .set_active_manifests_and_signature_from_hashed_uri(Some(manifest.clone()), None);
            ingredient.validation_results = Some(ValidationResults::default());
            claim.add_assertion(&ingredient).unwrap();
        }
        let values = HashMap::from([(claim.label().to_owned(), 1000)]);

        // the same claim with two more references to the assertion, one of them absolute
        let mut references = claim.created_assertions().clone();
        for url in [user.url(), to_absolute_uri(claim.label(), &user.url())] {
            references.push(HashedUri::new(url, None, &[]));
        }
        let mut data: c2pa_cbor::Value = c2pa_cbor::from_slice(&claim.data().unwrap()).unwrap();
        if let c2pa_cbor::Value::Map(fields) = &mut data {
            let field = c2pa_cbor::Value::Text("created_assertions".to_string());
            fields.insert(field, c2pa_cbor::value::to_value(references).unwrap());
        }
        let mut repeated =
            Claim::from_data(claim.label(), &c2pa_cbor::to_vec(&data).unwrap()).unwrap();
        for assertion in claim.claim_assertion_store() {
            repeated.put_assertion_store(assertion.clone());
        }

        for (claim, taken) in [(claim, 2 * 1000), (repeated, 2 * 1000 + 2 * json.len())] {
            let mut store = Store::new();
            store.insert_restored_claim(claim.label().to_owned(), claim);
            let mut limits = ReadLimits::new(&Settings::default());
            limits.take_references(&store, &values).unwrap();
            assert_eq!(limits.taken(), taken);
        }
    }

    #[test]
    fn test_from_jumbf_rejects_too_many_values() {
        let cbor_array = |len: usize| [vec![0x9f], vec![0; len]].concat();
        let json_array = |len: usize| format!("[{}0]", "0,".repeat(len - 1)).into_bytes();
        let cbor_box = |data| Box::new(JUMBFCBORContentBox::new(data)) as Box<dyn BMFFBox>;
        let json_box = |data| Box::new(JUMBFJSONContentBox::new(data)) as Box<dyn BMFFBox>;
        let media_box = |media_type| {
            Box::new(JUMBFEmbeddedFileDescriptionBox::new(media_type, None)) as Box<dyn BMFFBox>
        };
        let name = |len| "a".repeat(len);
        let test = "test".to_string();

        for (label, boxes, exceeded) in [
            (&test, vec![cbor_box(cbor_array(MAX_VALUES - 1))], None),
            (
                &test,
                vec![cbor_box(cbor_array(MAX_VALUES))],
                Some(MAX_VALUES),
            ),
            (
                &test,
                vec![json_box(json_array(MAX_VALUES))],
                Some(MAX_VALUES),
            ),
            // the limit is on all the boxes of a store together
            (
                &test,
                vec![
                    cbor_box(cbor_array(MAX_VALUES / 2)),
                    json_box(json_array(MAX_VALUES / 2)),
                ],
                Some(MAX_VALUES),
            ),
            // names are copied for each thing that refers to them
            (&name(MAX_NAME_SIZE), vec![], None),
            (&name(MAX_NAME_SIZE + 1), vec![], Some(MAX_NAME_SIZE)),
            (&test, vec![media_box(name(MAX_NAME_SIZE))], None),
            (
                &test,
                vec![media_box(name(MAX_NAME_SIZE + 1))],
                Some(MAX_NAME_SIZE),
            ),
        ] {
            let mut manifest = JUMBFSuperBox::new(label, Some(CAI_MANIFEST_UUID));
            for content in boxes {
                let mut superbox = JUMBFSuperBox::new(&test, Some(CAI_CBOR_ASSERTION_UUID));
                superbox.add_data_box(content);
                manifest.add_data_box(Box::new(superbox));
            }
            let mut cai = Cai::new();
            cai.add_box(Box::new(manifest));
            let mut store = Vec::new();
            cai.super_box().write_box(&mut store).unwrap();

            // a store within the limit fails later, as it has no claim
            let error = Store::from_jumbf_with_context(
                &store,
                &mut StatusTracker::default(),
                &Context::new(),
            )
            .unwrap_err();
            let max = match error {
                Error::TooManyValues { max } => Some(max),
                _ => None,
            };
            assert_eq!(max, exceeded, "{error:?}");
        }
    }
}
