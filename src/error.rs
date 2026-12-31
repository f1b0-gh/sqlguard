//! Machine-readable refusals. Display messages are diagnostic only.
use serde::Serialize;
use sqlparser::parser::ParserError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Syntax(#[source] ParserError),
    #[error(transparent)]
    Unsupported(#[from] Unsupported),
    #[error(transparent)]
    Denied(#[from] Denial),
    #[error(transparent)]
    BudgetExceeded(#[from] Budget),
}

/// Broad refusal category for callers that do not need the detailed reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Syntax,
    Unsupported,
    Denied,
    BudgetExceeded,
}

impl Error {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Syntax(_) => ErrorKind::Syntax,
            Self::Unsupported(_) => ErrorKind::Unsupported,
            Self::Denied(_) => ErrorKind::Denied,
            Self::BudgetExceeded(_) => ErrorKind::BudgetExceeded,
        }
    }
}

impl From<ParserError> for Error {
    fn from(source: ParserError) -> Self {
        match source {
            ParserError::RecursionLimitExceeded => Budget::ParserRecursion { source }.into(),
            _ => Self::Syntax(source),
        }
    }
}

#[cfg(feature = "policy-compiler")]
impl From<sqlguard_policy::LowerError> for Error {
    fn from(source: sqlguard_policy::LowerError) -> Self {
        match source {
            sqlguard_policy::LowerError::BudgetExceeded => Budget::PolicySql { source }.into(),
            _ => Unsupported::Policy { source }.into(),
        }
    }
}

/// Which authority check failed.
#[derive(Debug, thiserror::Error, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Denial {
    #[error("Invalid column authority")]
    ColumnAuthority,
    #[error("Schema lacks a policy/time column")]
    MissingScopeColumn,
    #[error("Query uses a column outside its authorized schema")]
    ColumnAccess,
    #[error("No authorized output columns")]
    NoOutputColumns,
    #[error("Unknown logical relation")]
    UnknownRelation,
    #[error("Scope outside the fixture policy domain")]
    ScopeDomain,
    #[error("Only logs and lexically visible CTEs may be queried")]
    Relation,
    #[error("Policy requirements need an authoritative schema")]
    MissingSchema,
    #[error("Policy attribute unavailable to the native reader")]
    PolicyAttribute,
    #[error("Unexpected remote relation")]
    RemoteRelation,
    #[error("Remote restriction missing")]
    MissingRemoteRestriction,
    #[error("Remote predicate does not establish the authorized scope and time bounds")]
    RemoteScope,
    #[error("Remote predicate does not establish every required row restriction")]
    RemoteRowRule,
    #[error("Non-null evidence contains an unmapped policy field")]
    UnmappedEvidence,
    #[error("Missing predicate")]
    MissingPredicate,
    #[error("Remote predicate does not establish the compiled policy")]
    RemotePolicy,
    #[error("Required policy attribute is not available to this native reader")]
    RequiredAttribute,
    #[error("Policy names a field outside the authoritative schema")]
    UnknownPolicyColumn,
}

/// The specific resource or complexity bound that stopped admission.
#[derive(Debug, thiserror::Error, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Budget {
    #[error("LIMIT exceeds {maximum}")]
    Limit { maximum: u64 },
    #[error("{source}")]
    ParserRecursion {
        #[serde(skip)]
        source: ParserError,
    },
    #[cfg(feature = "policy-compiler")]
    #[error("{source}")]
    PolicySql { source: sqlguard_policy::LowerError },
    #[error("At most 128 schema columns")]
    SchemaColumns,
    #[error("Query nesting limit exceeded")]
    QueryDepth,
    #[error("Too many policy scopes")]
    Scopes,
    #[error("SQL is limited to 16 KiB")]
    SqlBytes,
    #[error("Scoped branches exceed budget")]
    Branches,
    #[error("Rewritten SQL exceeds output budget")]
    RewrittenSqlBytes,
    #[error("At most eight sources after CTE expansion")]
    ExpandedSources,
    #[error("At most eight CTEs per WITH")]
    CteCount,
    #[error("At most eight relation references per statement")]
    SourceReferences,
    #[error("Expression is too complex")]
    ExpressionNodes,
    #[error("Remote statement exceeds admission budget")]
    RemoteSqlBytes,
    #[error("Remote predicate exceeds admission complexity budget")]
    RemotePredicate,
    #[error("Wildcard native scan envelope is outside the qualified range")]
    WildcardScanRows,
    #[error("Compiled-policy proof exceeds expression budget")]
    ProofExpressions,
    #[error("Proof field budget")]
    ProofFields {
        #[serde(skip)]
        source: std::num::TryFromIntError,
    },
    #[error("Proof state overflow")]
    ProofOverflow,
    #[error("Compiled-policy proof exceeds state budget")]
    ProofStates,
    #[error("Policy requirements exceed admission budget")]
    PolicyRequirements,
    #[error("Policy value exceeds 128 bytes")]
    PolicyValueBytes,
    #[error("Too many search segments")]
    Segments,
    #[error("Too many files in search segment")]
    FilesPerSegment,
    #[error("Segment paths exceed budget")]
    SegmentPathBytes,
    #[error("Search index envelope exceeds budget")]
    IndexEnvelope,
    #[error("Search index file inventory exceeds fixture bounds")]
    IndexInventory,
    #[error("Search pattern exceeds 4096 bytes")]
    SearchPatternBytes,
    #[error("At most 16 search predicates are supported")]
    SearchPredicates,
}

/// Which construct or input falls outside the supported profile.
#[derive(Debug, thiserror::Error, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Unsupported {
    #[error("Unknown column in logical query: {name}")]
    UnknownColumn { name: String },
    #[cfg(feature = "policy-compiler")]
    #[error("{source}")]
    Policy { source: sqlguard_policy::LowerError },
    #[error("Duplicate relation alias")]
    DuplicateRelationAlias,
    #[error("Invalid logical log schema")]
    EmptySchema,
    #[error("Duplicate schema column")]
    DuplicateSchemaColumn,
    #[error("Missing column")]
    MissingColumn,
    #[error("Unknown relation qualifier")]
    UnknownQualifier,
    #[error("Unsupported column reference")]
    ColumnReference,
    #[error("Ambiguous column in logical query")]
    AmbiguousColumn,
    #[error("Only unqualified count(*) is supported")]
    CountWildcard,
    #[error("Duplicate or shadowing CTE")]
    DuplicateCte,
    #[error("Set branches have different column counts")]
    SetColumnCount,
    #[error("Unsupported join")]
    Join,
    #[error("Duplicate USING key")]
    DuplicateUsingKey,
    #[error("Join requires ON or USING")]
    JoinConstraint,
    #[error("Output alias shadows an input column; use a distinct alias")]
    ShadowedColumn,
    #[error("Unknown wildcard qualifier")]
    WildcardQualifier,
    #[error("Unsupported projection")]
    Projection,
    #[error("Only SELECT query bodies are supported")]
    QueryBody,
    #[error("Alias computed columns before using a wildcard")]
    WildcardNeedsAlias,
    #[error("Unsupported logical source")]
    LogicalSource,
    #[error("Use explicit aliases for computed columns in a CTE or derived table")]
    MissingOutputAlias,
    #[error("Use unique column names in a CTE or derived table")]
    DuplicateOutputName,
    #[error("Submit exactly one SELECT query")]
    StatementCount,
    #[error("Only SELECT queries are allowed")]
    Statement,
    #[error("Unsupported identifier")]
    Identifier,
    #[error("Use the logical logs relation; qualified sources/functions are not allowed")]
    QualifiedName,
    #[error("Column-list aliases are not supported")]
    ColumnListAlias,
    #[error("Backslash escapes are not supported by the ClickHouse SQL profile")]
    ClickHouseEscape,
    #[error("Query must read the logical logs relation")]
    MissingLogSource,
    #[error("Missing scoped branch")]
    MissingBranch,
    #[error("Only a literal LIMIT without OFFSET is supported")]
    LimitClause,
    #[error("LIMIT must be an unsigned integer")]
    LimitValue,
    #[error("Query settings, locks and output commands are not allowed")]
    QueryClause,
    #[error("Recursive WITH is not supported")]
    RecursiveWith,
    #[error("Unsupported or shadowing CTE")]
    Cte,
    #[error("INTERPOLATE is not supported")]
    Interpolate,
    #[error("Unsupported ORDER BY")]
    OrderBy,
    #[error("Unsupported sort modifier")]
    SortModifier,
    #[error("Unsupported set quantifier")]
    SetQuantifier,
    #[error("Unsupported SELECT clause")]
    SelectClause,
    #[error("DISTINCT ON is not supported")]
    DistinctOn,
    #[error("Unsupported GROUP BY")]
    GroupBy,
    #[error("GLOBAL JOIN is not supported")]
    GlobalJoin,
    #[error("Only read-only SELECT query bodies are allowed")]
    ReadOnlyBody,
    #[error("Table functions, sampling and table modifiers are disabled")]
    TableModifier,
    #[error("Unsupported table source")]
    TableSource,
    #[error("Expression subqueries are not supported; use a scoped CTE or derived table")]
    ExpressionSubquery,
    #[error("Unsupported expression or function in SQL search")]
    Expression,
    #[error("Wildcard compilation requires PostgreSQL and mapped native schema evidence")]
    WildcardPolicy,
    #[error("Invalid generated predicate")]
    GeneratedPredicate,
    #[error("Missing generated predicate")]
    MissingGeneratedPredicate,
    #[error("Remote backslash decoding is outside the qualified SQL profile")]
    RemoteEscape,
    #[error("Unsupported remote query clause")]
    RemoteClause,
    #[error("Remote query must be a single SELECT")]
    RemoteSelect,
    #[error(
        "Remote projections must be explicit expressions without aliases or wildcard modifiers"
    )]
    RemoteProjection,
    #[error("Remote query must have one log source")]
    RemoteSourceCount,
    #[error("Unsupported remote source")]
    RemoteSource,
    #[error("Remote result cap missing")]
    MissingRemoteLimit,
    #[error("Wildcard scan needs a column projection")]
    WildcardProjection,
    #[error("Unknown wildcard scan column")]
    WildcardColumn,
    #[error("Unexpected wildcard scan ordering")]
    WildcardOrder,
    #[error("Unsupported wildcard remote SELECT shape")]
    WildcardSelect,
    #[error("Remote expression subqueries are unsupported")]
    RemoteSubquery,
    #[error("Unsupported wildcard scan expression")]
    WildcardExpression,
    #[error("Remote expression aliases are unsupported")]
    RemoteAlias,
    #[cfg(feature = "managed-policy")]
    #[error("Invalid wildcard UTC time bound")]
    WildcardTimeBound {
        #[serde(skip)]
        source: chrono::ParseError,
    },
    #[error("Wildcard bound exceeds microsecond precision")]
    WildcardTimePrecision,
    #[error("Expected a SELECT")]
    ExpectedSelect,
    #[error("Policy requires unsupported enforcement capabilities")]
    PolicyCapabilities,
    #[error("Policy value outside the qualified string profile")]
    PolicyValue,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid Boolean row-group plan")]
    RowGroupPlan {
        #[serde(skip)]
        source: libwildcard::puffin::rowgroup::Error,
    },
    #[error("Cannot replace segmented sidecars")]
    SegmentedSidecars,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid identity sidecar")]
    IdentitySidecar {
        #[serde(skip)]
        source: libwildcard::puffin::identity::Error,
    },
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid identity footer")]
    IdentityFooter {
        #[serde(skip)]
        source: libwildcard::puffin::codec::PuffinError,
    },
    #[error("Identity index binding differs from fixture")]
    IdentityBinding,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid sparse identity plan")]
    IdentityPlan {
        #[serde(skip)]
        source: libwildcard::puffin::identity::Error,
    },
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid guard column")]
    GuardColumn {
        #[serde(skip)]
        source: libwildcard::antalya::ChError,
    },
    #[error("Invalid segment count")]
    SegmentCount,
    #[error("Incompatible or nested search segment")]
    SegmentBinding,
    #[error("Missing segment groups")]
    MissingSegmentGroups,
    #[error("Missing segment identities")]
    MissingSegmentIdentities,
    #[error("Segment sidecar inventories differ")]
    SegmentInventory,
    #[error("Segment paths overlap")]
    SegmentOverlap,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid segment identity plan")]
    SegmentIdentityPlan {
        #[serde(skip)]
        source: libwildcard::puffin::identity::Error,
    },
    #[error("Invalid search index envelope")]
    IndexEnvelope,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid search index footer")]
    IndexFooter {
        #[serde(skip)]
        source: libwildcard::puffin::codec::PuffinError,
    },
    #[error("Search index requires exactly one blob")]
    IndexBlobCount,
    #[error("Search index metadata does not describe message")]
    IndexMetadata,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid or oversized search index blob")]
    IndexBlob {
        #[serde(skip)]
        source: libwildcard::puffin::codec::PuffinError,
    },
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid search index postings")]
    IndexPostings {
        #[serde(skip)]
        source: libwildcard::puffin::ngram::NgramError,
    },
    #[error("Invalid or duplicate search index path")]
    IndexPath,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid group sidecar")]
    GroupSidecar {
        #[serde(skip)]
        source: libwildcard::puffin::rowgroup::Error,
    },
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid group footer")]
    GroupFooter {
        #[serde(skip)]
        source: libwildcard::puffin::codec::PuffinError,
    },
    #[error("Group index binding differs from fixture")]
    GroupBinding,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid search index plan")]
    IndexPlan {
        #[serde(skip)]
        source: libwildcard::puffin::ngram::NgramError,
    },
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid timestamp range")]
    TimestampRange {
        #[serde(skip)]
        source: libwildcard::antalya::ChError,
    },
    #[error("Search patterns and views must be string literals")]
    SearchLiteral,
    #[error("Unsupported search function")]
    SearchFunction,
    #[error("Search function is outside this engine profile or has unsupported modifiers")]
    SearchModifier,
    #[error("Search arguments required")]
    MissingSearchArguments,
    #[error("Search argument modifiers are unsupported")]
    SearchArgumentModifier,
    #[error("Search arguments must be positional expressions")]
    SearchArgument,
    #[error("Invalid search argument count")]
    SearchArity,
    #[error("Search input must be a column reference")]
    SearchInput,
    #[error("Search pattern exceeds its supported byte domain")]
    SearchPatternBytes,
    #[error("Regex case flag must be a Boolean literal")]
    RegexCaseFlag,
    #[error("Unknown search view")]
    SearchView,
    #[error("The qualified PostgreSQL matcher requires the raw view")]
    PostgresSearchView,
    #[cfg(feature = "wildcard-search")]
    #[error("Invalid or oversized search pattern")]
    SearchPattern {
        #[serde(skip)]
        source: libwildcard::core::verify::MatchError,
    },
    #[error("Invalid generated search expression")]
    GeneratedSearchExpression,
    #[error("Invalid generated LIKE expression")]
    GeneratedLike,
    #[error("Invalid generated regex expression")]
    GeneratedRegex,
}
