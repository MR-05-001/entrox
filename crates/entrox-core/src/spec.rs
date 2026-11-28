#[derive(Clone, Copy)]
pub enum Category {
    Encoding,
    Classical,
    Envelope,
    SymmetricCrypto,
    AsymmetricCrypto,
    Compression,
    Hash,
    Checksum,
}

impl Category {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::Classical => "classical",
            Self::Envelope => "envelope",
            Self::SymmetricCrypto => "symmetric-crypto",
            Self::AsymmetricCrypto => "asymmetric-crypto",
            Self::Compression => "compression",
            Self::Hash => "hash",
            Self::Checksum => "checksum",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityLevel {
    Neutral,
    Recommended,
    Broken,
}

impl SecurityLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neutral => "neutral",
            Self::Recommended => "recommended",
            Self::Broken => "broken",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SolverTier {
    Tier1Fast,
    Tier2Heavy,
    ManualOnly,
}

impl SolverTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier1Fast => "tier1-fast",
            Self::Tier2Heavy => "tier2-heavy",
            Self::ManualOnly => "manual-only",
        }
    }
}

pub struct RecipeSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
}

pub struct DirectionSpec {
    pub name: &'static str,
    pub recipe: Option<RecipeSpec>,
    pub input: &'static str,
    pub output: &'static str,
    pub streamable: bool,
    pub security: SecurityLevel,
}

pub struct OperationSpec {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub category: Category,
    pub solver_tier: SolverTier,
    pub weak_layer: bool,
    pub search_space_bits: f64,
    pub summary: &'static str,
    pub description: &'static str,
    pub directions: &'static [DirectionSpec],
}
