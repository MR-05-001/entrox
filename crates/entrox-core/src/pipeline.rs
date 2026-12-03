use std::cell::Cell;
use std::io::{self, Read};

use crate::{base64_codec, compression, hashing, registry::Operation, EntroxError};

#[derive(Clone, Copy)]
enum Stage {
    Base64Decode,
    GzipDecompress,
}

/// Streaming transformations followed by a hash. Recipes currently end in SHA-256.
#[derive(Default)]
pub struct Pipeline {
    stages: Vec<Stage>,
    hash: hashing::Algorithm,
}

impl Pipeline {
    pub const MAX_STAGES: usize = 8;

    pub fn for_hash(name: &str) -> Result<Self, EntroxError> {
        Ok(Self {
            hash: hashing::Algorithm::parse(name)?,
            ..Self::default()
        })
    }

    pub fn hash_algorithm(&self) -> hashing::Algorithm {
        self.hash
    }

    pub fn parse(recipe: &str) -> Result<Self, EntroxError> {
        let mut stages = recipe.split('|').map(str::trim);
        if stages.next_back().and_then(Operation::by_recipe) != Some(Operation::Sha256) {
            return Err(EntroxError::Usage("pipeline must end with sha256"));
        }

        let mut pipeline = Self::default();
        for name in stages {
            if pipeline.stages.len() == Self::MAX_STAGES - 1 {
                return Err(EntroxError::Usage("pipeline exceeds eight stages"));
            }
            let stage = match Operation::by_recipe(name) {
                Some(Operation::Base64) => Stage::Base64Decode,
                Some(Operation::Gzip) => Stage::GzipDecompress,
                _ => return Err(EntroxError::Usage("unknown pipeline stage")),
            };
            pipeline.stages.push(stage);
        }
        Ok(pipeline)
    }

    pub fn digest(&self, input: impl Read, max_expanded_bytes: u64) -> io::Result<String> {
        let remaining = Cell::new(max_expanded_bytes);
        let mut reader: Box<dyn Read + '_> = Box::new(input);
        for stage in &self.stages {
            reader = match stage {
                Stage::Base64Decode => Box::new(base64_codec::decoder(
                    base64_codec::Variant::Standard,
                    reader,
                )),
                Stage::GzipDecompress => Box::new(compression::gzip_decoder(reader, &remaining)),
            };
        }

        self.hash.digest(reader)
    }
}
