//! TPM 2.0 constant code points (TPM 2.0 Library, Part 2, §6).
//!
//! These are grouped into modules by their specification namespace — `cc`
//! (`TPM_CC` command codes), `st` (`TPM_ST` structure tags), `su`
//! (`TPM_SU` startup types), `se` (`TPM_SE` session types), `cap`
//! (`TPM_CAP` capability groups), and `pt` (`TPM_PT` properties) — plus the
//! [`Alg`] algorithm-id newtype and the [`rh`] reserved-handle constants.

/// `TPM_ST` — structure (command/response) tags.
pub mod st {
    /// A command/response carrying no authorization sessions.
    pub const NO_SESSIONS: u16 = 0x8001;
    /// A command/response whose handle area is followed by an authorization
    /// (session) area.
    pub const SESSIONS: u16 = 0x8002;
    /// `TPM_ST_HASHCHECK` — a ticket type (used by some signing flows).
    pub const HASHCHECK: u16 = 0x8024;
    /// `TPM_ST_CREATION` — a creation ticket.
    pub const CREATION: u16 = 0x8021;

    // --- key operations & attestation (Part 2, §6.9) ---
    /// `TPM_ST_ATTEST_NV` — an `NV_Certify` attestation.
    pub const ATTEST_NV: u16 = 0x8014;
    /// `TPM_ST_ATTEST_COMMAND_AUDIT` — a `GetCommandAuditDigest` attestation.
    pub const ATTEST_COMMAND_AUDIT: u16 = 0x8015;
    /// `TPM_ST_ATTEST_SESSION_AUDIT` — a `GetSessionAuditDigest` attestation.
    pub const ATTEST_SESSION_AUDIT: u16 = 0x8016;
    /// `TPM_ST_ATTEST_CERTIFY` — a `Certify` attestation.
    pub const ATTEST_CERTIFY: u16 = 0x8017;
    /// `TPM_ST_ATTEST_QUOTE` — a `Quote` attestation.
    pub const ATTEST_QUOTE: u16 = 0x8018;
    /// `TPM_ST_ATTEST_TIME` — a `GetTime` attestation.
    pub const ATTEST_TIME: u16 = 0x8019;
    /// `TPM_ST_ATTEST_CREATION` — a `CertifyCreation` attestation.
    pub const ATTEST_CREATION: u16 = 0x801A;
    /// `TPM_ST_ATTEST_NV_DIGEST` — an `NV_Certify` digest attestation.
    pub const ATTEST_NV_DIGEST: u16 = 0x801C;
    /// `TPM_ST_VERIFIED` — a `VerifySignature` ticket.
    pub const VERIFIED: u16 = 0x8022;

    // --- policy tickets (Part 2, §6.9, §10.7.5) ---
    /// `TPM_ST_AUTH_SECRET` — a `TPMT_TK_AUTH` from `TPM2_PolicySecret`.
    pub const AUTH_SECRET: u16 = 0x8023;
    /// `TPM_ST_AUTH_SIGNED` — a `TPMT_TK_AUTH` from `TPM2_PolicySigned`.
    pub const AUTH_SIGNED: u16 = 0x8025;
}

/// `TPM_SU` — startup / shutdown types.
pub mod su {
    /// Cold/warm reset: TPM state is reinitialised.
    pub const CLEAR: u16 = 0x0000;
    /// Resume previously-saved state.
    pub const STATE: u16 = 0x0001;
}

/// `TPM_SE` — session types, as passed to `TPM2_StartAuthSession`.
pub mod se {
    /// An HMAC session.
    pub const HMAC: u8 = 0x00;
    /// A policy session.
    pub const POLICY: u8 = 0x01;
    /// A trial policy session (computes a policy digest without enforcing it).
    pub const TRIAL: u8 = 0x03;
}

/// `TPM_CC` — command codes (Part 2, §6.5).
pub mod cc {
    // ----- Enhanced authorization (policy) commands, Part 3 §23 -----------
    /// `TPM2_PolicyNV`.
    pub const POLICY_NV: u32 = 0x0000_0149;
    /// `TPM2_PolicySecret`.
    pub const POLICY_SECRET: u32 = 0x0000_0151;
    /// `TPM2_PolicySigned`.
    pub const POLICY_SIGNED: u32 = 0x0000_0160;
    /// `TPM2_PolicyAuthorize`.
    pub const POLICY_AUTHORIZE: u32 = 0x0000_016A;
    /// `TPM2_PolicyAuthValue`.
    pub const POLICY_AUTH_VALUE: u32 = 0x0000_016B;
    /// `TPM2_PolicyCommandCode`.
    pub const POLICY_COMMAND_CODE: u32 = 0x0000_016C;
    /// `TPM2_PolicyCpHash`.
    pub const POLICY_CP_HASH: u32 = 0x0000_016E;
    /// `TPM2_PolicyLocality`.
    pub const POLICY_LOCALITY: u32 = 0x0000_016F;
    /// `TPM2_PolicyNameHash`.
    pub const POLICY_NAME_HASH: u32 = 0x0000_0170;
    /// `TPM2_PolicyOR`.
    pub const POLICY_OR: u32 = 0x0000_0171;
    /// `TPM2_PolicyPCR`.
    pub const POLICY_PCR: u32 = 0x0000_017F;
    /// `TPM2_PolicyRestart`.
    pub const POLICY_RESTART: u32 = 0x0000_0180;
    /// `TPM2_PolicyPhysicalPresence`.
    pub const POLICY_PHYSICAL_PRESENCE: u32 = 0x0000_0187;
    /// `TPM2_PolicyDuplicationSelect`.
    pub const POLICY_DUPLICATION_SELECT: u32 = 0x0000_0188;
    /// `TPM2_PolicyGetDigest`.
    pub const POLICY_GET_DIGEST: u32 = 0x0000_0189;
    /// `TPM2_PolicyPassword`.
    pub const POLICY_PASSWORD: u32 = 0x0000_018C;
    /// `TPM2_PolicyNvWritten`.
    pub const POLICY_NV_WRITTEN: u32 = 0x0000_018F;
    /// `TPM2_PolicyCounterTimer`.
    pub const POLICY_COUNTER_TIMER: u32 = 0x0000_016D;
    /// `TPM2_PolicyTicket`.
    pub const POLICY_TICKET: u32 = 0x0000_0172;
    /// `TPM2_PolicyTemplate`.
    pub const POLICY_TEMPLATE: u32 = 0x0000_0190;
    /// `TPM2_PolicyAuthorizeNV`.
    pub const POLICY_AUTHORIZE_NV: u32 = 0x0000_0192;
    // ----- end of policy commands ------------------------------------------

    /// `TPM2_Startup`.
    pub const STARTUP: u32 = 0x0000_0144;
    /// `TPM2_Shutdown`.
    pub const SHUTDOWN: u32 = 0x0000_0145;
    /// `TPM2_SelfTest`.
    pub const SELF_TEST: u32 = 0x0000_0143;
    /// `TPM2_GetCapability`.
    pub const GET_CAPABILITY: u32 = 0x0000_017A;
    /// `TPM2_GetRandom`.
    pub const GET_RANDOM: u32 = 0x0000_017B;
    /// `TPM2_StirRandom`.
    pub const STIR_RANDOM: u32 = 0x0000_0146;
    /// `TPM2_PCR_Read`.
    pub const PCR_READ: u32 = 0x0000_017E;
    /// `TPM2_PCR_Extend`.
    pub const PCR_EXTEND: u32 = 0x0000_0182;
    /// `TPM2_StartAuthSession`.
    pub const START_AUTH_SESSION: u32 = 0x0000_0176;
    /// `TPM2_CreatePrimary`.
    pub const CREATE_PRIMARY: u32 = 0x0000_0131;
    /// `TPM2_Create`.
    pub const CREATE: u32 = 0x0000_0153;
    /// `TPM2_Load`.
    pub const LOAD: u32 = 0x0000_0157;
    /// `TPM2_Unseal`.
    pub const UNSEAL: u32 = 0x0000_015E;
    /// `TPM2_FlushContext`.
    pub const FLUSH_CONTEXT: u32 = 0x0000_0165;

    // --- NV storage (Part 3, §31) ---
    /// `TPM2_NV_UndefineSpaceSpecial`.
    pub const NV_UNDEFINE_SPACE_SPECIAL: u32 = 0x0000_011F;
    /// `TPM2_NV_UndefineSpace`.
    pub const NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
    /// `TPM2_NV_DefineSpace`.
    pub const NV_DEFINE_SPACE: u32 = 0x0000_012A;
    /// `TPM2_NV_GlobalWriteLock`.
    pub const NV_GLOBAL_WRITE_LOCK: u32 = 0x0000_0132;
    /// `TPM2_NV_Increment`.
    pub const NV_INCREMENT: u32 = 0x0000_0134;
    /// `TPM2_NV_SetBits`.
    pub const NV_SET_BITS: u32 = 0x0000_0135;
    /// `TPM2_NV_Extend`.
    pub const NV_EXTEND: u32 = 0x0000_0136;
    /// `TPM2_NV_Write`.
    pub const NV_WRITE: u32 = 0x0000_0137;
    /// `TPM2_NV_WriteLock`.
    pub const NV_WRITE_LOCK: u32 = 0x0000_0138;
    /// `TPM2_NV_ChangeAuth`.
    pub const NV_CHANGE_AUTH: u32 = 0x0000_013B;
    /// `TPM2_NV_Read`.
    pub const NV_READ: u32 = 0x0000_014E;
    /// `TPM2_NV_ReadLock`.
    pub const NV_READ_LOCK: u32 = 0x0000_014F;
    /// `TPM2_NV_ReadPublic`.
    pub const NV_READ_PUBLIC: u32 = 0x0000_0169;
    // --- object model / object lifecycle (context & hierarchy commands) ---
    /// `TPM2_EvictControl`.
    pub const EVICT_CONTROL: u32 = 0x0000_0120;
    /// `TPM2_Clear`.
    pub const CLEAR: u32 = 0x0000_0126;
    /// `TPM2_HierarchyChangeAuth`.
    pub const HIERARCHY_CHANGE_AUTH: u32 = 0x0000_0129;
    /// `TPM2_ObjectChangeAuth`.
    pub const OBJECT_CHANGE_AUTH: u32 = 0x0000_0150;
    /// `TPM2_ContextLoad`.
    pub const CONTEXT_LOAD: u32 = 0x0000_0161;
    /// `TPM2_ContextSave`.
    pub const CONTEXT_SAVE: u32 = 0x0000_0162;
    /// `TPM2_LoadExternal`.
    pub const LOAD_EXTERNAL: u32 = 0x0000_0167;
    /// `TPM2_ReadPublic`.
    pub const READ_PUBLIC: u32 = 0x0000_0173;
    /// `TPM2_CreateLoaded`.
    pub const CREATE_LOADED: u32 = 0x0000_0191;
    // --- misc / PCR / clock / testing commands (capability work) ---
    /// `TPM2_PCR_Reset`.
    pub const PCR_RESET: u32 = 0x0000_013D;
    /// `TPM2_PCR_Event`.
    pub const PCR_EVENT: u32 = 0x0000_013C;
    /// `TPM2_GetTestResult`.
    pub const GET_TEST_RESULT: u32 = 0x0000_017C;
    /// `TPM2_ReadClock`.
    pub const READ_CLOCK: u32 = 0x0000_0181;
    /// `TPM2_ClockSet`.
    pub const CLOCK_SET: u32 = 0x0000_0128;
    /// `TPM2_TestParms`.
    pub const TEST_PARMS: u32 = 0x0000_018A;
    /// `TPM2_Hash`.
    pub const HASH: u32 = 0x0000_017D;
    // --- end misc / PCR / clock / testing commands ---

    // --- key operations & attestation (Part 3, §14–18, §20) ---
    /// `TPM2_Certify`.
    pub const CERTIFY: u32 = 0x0000_0148;
    /// `TPM2_CertifyCreation`.
    pub const CERTIFY_CREATION: u32 = 0x0000_014A;
    /// `TPM2_GetTime`.
    pub const GET_TIME: u32 = 0x0000_014C;
    /// `TPM2_SequenceComplete`.
    pub const SEQUENCE_COMPLETE: u32 = 0x0000_013E;
    /// `TPM2_ECDH_ZGen`.
    pub const ECDH_ZGEN: u32 = 0x0000_0154;
    /// `TPM2_HMAC`.
    pub const HMAC: u32 = 0x0000_0155;
    /// `TPM2_Quote`.
    pub const QUOTE: u32 = 0x0000_0158;
    /// `TPM2_RSA_Decrypt`.
    pub const RSA_DECRYPT: u32 = 0x0000_0159;
    /// `TPM2_HMAC_Start`.
    pub const HMAC_START: u32 = 0x0000_015B;
    /// `TPM2_SequenceUpdate`.
    pub const SEQUENCE_UPDATE: u32 = 0x0000_015C;
    /// `TPM2_Sign`.
    pub const SIGN: u32 = 0x0000_015D;
    /// `TPM2_ECDH_KeyGen`.
    pub const ECDH_KEYGEN: u32 = 0x0000_0163;
    /// `TPM2_RSA_Encrypt`.
    pub const RSA_ENCRYPT: u32 = 0x0000_0174;
    /// `TPM2_VerifySignature`.
    pub const VERIFY_SIGNATURE: u32 = 0x0000_0177;
    /// `TPM2_HashSequenceStart`.
    pub const HASH_SEQUENCE_START: u32 = 0x0000_0186;
    /// `TPM2_EncryptDecrypt2`.
    pub const ENCRYPT_DECRYPT2: u32 = 0x0000_0193;
    // --- credential activation and duplication (Part 3, §12.5-12.6, §13) ---
    /// `TPM2_ActivateCredential`.
    pub const ACTIVATE_CREDENTIAL: u32 = 0x0000_0147;
    /// `TPM2_Duplicate`.
    pub const DUPLICATE: u32 = 0x0000_014B;
    /// `TPM2_Rewrap`.
    pub const REWRAP: u32 = 0x0000_0152;
    /// `TPM2_Import`.
    pub const IMPORT: u32 = 0x0000_0156;
    /// `TPM2_MakeCredential`.
    pub const MAKE_CREDENTIAL: u32 = 0x0000_0168;

    // --- multi-authorization attestation & audit (Part 3, §17.6, §18, §31.16) ---
    /// `TPM2_GetCommandAuditDigest`.
    pub const GET_COMMAND_AUDIT_DIGEST: u32 = 0x0000_0133;
    /// `TPM2_GetSessionAuditDigest`.
    pub const GET_SESSION_AUDIT_DIGEST: u32 = 0x0000_014D;
    /// `TPM2_NV_Certify`.
    pub const NV_CERTIFY: u32 = 0x0000_0184;
    /// `TPM2_EventSequenceComplete`.
    pub const EVENT_SEQUENCE_COMPLETE: u32 = 0x0000_0185;
    // --- end multi-authorization attestation & audit ---
    // --- ECC two-phase / anonymous signing, CertifyX509, EncryptDecrypt ---
    /// `TPM2_EncryptDecrypt` (v1, Part 3, §15.2).
    pub const ENCRYPT_DECRYPT: u32 = 0x0000_0164;
    /// `TPM2_Commit` (Part 3, §19.2).
    pub const COMMIT: u32 = 0x0000_018B;
    /// `TPM2_ZGen_2Phase` (Part 3, §14.7).
    pub const ZGEN_2PHASE: u32 = 0x0000_018D;
    /// `TPM2_EC_Ephemeral` (Part 3, §19.3).
    pub const EC_EPHEMERAL: u32 = 0x0000_018E;
    /// `TPM2_CertifyX509` (Part 3, §18.8).
    pub const CERTIFY_X509: u32 = 0x0000_0197;
    // --- end ECC two-phase / anonymous signing, CertifyX509, EncryptDecrypt ---
    // --- dictionary-attack functions (Part 3, §25) ---
    /// `TPM2_DictionaryAttackLockReset`.
    pub const DICTIONARY_ATTACK_LOCK_RESET: u32 = 0x0000_0139;
    /// `TPM2_DictionaryAttackParameters`.
    pub const DICTIONARY_ATTACK_PARAMETERS: u32 = 0x0000_013A;
    // --- hierarchy and platform administration (Part 3, §22, §24, §26, §29) ---
    /// `TPM2_HierarchyControl`.
    pub const HIERARCHY_CONTROL: u32 = 0x0000_0121;
    /// `TPM2_ChangeEPS`.
    pub const CHANGE_EPS: u32 = 0x0000_0124;
    /// `TPM2_ChangePPS`.
    pub const CHANGE_PPS: u32 = 0x0000_0125;
    /// `TPM2_ClearControl`.
    pub const CLEAR_CONTROL: u32 = 0x0000_0127;
    /// `TPM2_PCR_Allocate`.
    pub const PCR_ALLOCATE: u32 = 0x0000_012B;
    /// `TPM2_PCR_SetAuthPolicy`.
    pub const PCR_SET_AUTH_POLICY: u32 = 0x0000_012C;
    /// `TPM2_PP_Commands`.
    pub const PP_COMMANDS: u32 = 0x0000_012D;
    /// `TPM2_SetPrimaryPolicy`.
    pub const SET_PRIMARY_POLICY: u32 = 0x0000_012E;
    /// `TPM2_ClockRateAdjust`.
    pub const CLOCK_RATE_ADJUST: u32 = 0x0000_0130;
    /// `TPM2_SetAlgorithmSet`.
    pub const SET_ALGORITHM_SET: u32 = 0x0000_013F;
    /// `TPM2_PCR_SetAuthValue`.
    pub const PCR_SET_AUTH_VALUE: u32 = 0x0000_0183;
    // --- end hierarchy and platform administration ---
}

/// `TPM_CAP` — capability groups for `TPM2_GetCapability`.
pub mod cap {
    /// `TPM_CAP_ALGS`.
    pub const ALGS: u32 = 0x0000_0000;
    /// `TPM_CAP_HANDLES`.
    pub const HANDLES: u32 = 0x0000_0001;
    /// `TPM_CAP_COMMANDS`.
    pub const COMMANDS: u32 = 0x0000_0002;
    /// `TPM_CAP_PCRS`.
    pub const PCRS: u32 = 0x0000_0005;
    /// `TPM_CAP_TPM_PROPERTIES`.
    pub const TPM_PROPERTIES: u32 = 0x0000_0006;

    // --- remaining TPM_CAP values (Part 2, §6.12) ---
    /// `TPM_CAP_PP_COMMANDS`.
    pub const PP_COMMANDS: u32 = 0x0000_0003;
    /// `TPM_CAP_AUDIT_COMMANDS`.
    pub const AUDIT_COMMANDS: u32 = 0x0000_0004;
    /// `TPM_CAP_PCR_PROPERTIES`.
    pub const PCR_PROPERTIES: u32 = 0x0000_0007;
    /// `TPM_CAP_ECC_CURVES`.
    pub const ECC_CURVES: u32 = 0x0000_0008;
    /// `TPM_CAP_AUTH_POLICIES`.
    pub const AUTH_POLICIES: u32 = 0x0000_0009;
    /// `TPM_CAP_ACT`.
    pub const ACT: u32 = 0x0000_000A;
    /// `TPM_CAP_VENDOR_PROPERTY` (the first vendor-defined capability).
    pub const VENDOR_PROPERTY: u32 = 0x0000_0100;
    // --- end remaining TPM_CAP values ---
}

/// `TPM_PT` — a selection of fixed/variable properties (Part 2, §6.13).
pub mod pt {
    /// Base for the "fixed" property group.
    pub const FIXED: u32 = 0x0000_0100;
    /// Manufacturer id (`TPM_PT_MANUFACTURER`).
    pub const MANUFACTURER: u32 = FIXED + 5;
    /// First of the four `TPM_PT_VENDOR_STRING_*` properties.
    pub const VENDOR_STRING_1: u32 = FIXED + 6;
    /// Firmware version, high word (`TPM_PT_FIRMWARE_VERSION_1`).
    pub const FIRMWARE_VERSION_1: u32 = FIXED + 11;

    // --- remaining TPM_PT values (Part 2, §6.13) ---
    /// Base for the "variable" property group (`PT_VAR`).
    pub const VAR: u32 = 0x0000_0200;
    /// `TPM_PT_FAMILY_INDICATOR` — spec family, e.g. `"2.0"` as ASCII.
    pub const FAMILY_INDICATOR: u32 = FIXED;
    /// `TPM_PT_LEVEL` — spec level.
    pub const LEVEL: u32 = FIXED + 1;
    /// `TPM_PT_REVISION` — spec revision × 100.
    pub const REVISION: u32 = FIXED + 2;
    /// `TPM_PT_DAY_OF_YEAR` — spec publication day.
    pub const DAY_OF_YEAR: u32 = FIXED + 3;
    /// `TPM_PT_YEAR` — spec publication year.
    pub const YEAR: u32 = FIXED + 4;
    /// `TPM_PT_VENDOR_STRING_2`.
    pub const VENDOR_STRING_2: u32 = FIXED + 7;
    /// `TPM_PT_VENDOR_STRING_3`.
    pub const VENDOR_STRING_3: u32 = FIXED + 8;
    /// `TPM_PT_VENDOR_STRING_4`.
    pub const VENDOR_STRING_4: u32 = FIXED + 9;
    /// `TPM_PT_VENDOR_TPM_TYPE`.
    pub const VENDOR_TPM_TYPE: u32 = FIXED + 10;
    /// Firmware version, low word (`TPM_PT_FIRMWARE_VERSION_2`).
    pub const FIRMWARE_VERSION_2: u32 = FIXED + 12;
    /// `TPM_PT_INPUT_BUFFER` — max `TPM2B_MAX_BUFFER` size accepted.
    pub const INPUT_BUFFER: u32 = FIXED + 13;
    /// `TPM_PT_HR_TRANSIENT_MIN`.
    pub const HR_TRANSIENT_MIN: u32 = FIXED + 14;
    /// `TPM_PT_HR_PERSISTENT_MIN`.
    pub const HR_PERSISTENT_MIN: u32 = FIXED + 15;
    /// `TPM_PT_HR_LOADED_MIN`.
    pub const HR_LOADED_MIN: u32 = FIXED + 16;
    /// `TPM_PT_ACTIVE_SESSIONS_MAX`.
    pub const ACTIVE_SESSIONS_MAX: u32 = FIXED + 17;
    /// `TPM_PT_PCR_COUNT` — number of PCRs implemented.
    pub const PCR_COUNT: u32 = FIXED + 18;
    /// `TPM_PT_PCR_SELECT_MIN` — minimum `sizeofSelect` in a PCR selection.
    pub const PCR_SELECT_MIN: u32 = FIXED + 19;
    /// `TPM_PT_CONTEXT_GAP_MAX`.
    pub const CONTEXT_GAP_MAX: u32 = FIXED + 20;
    /// `TPM_PT_NV_COUNTERS_MAX`.
    pub const NV_COUNTERS_MAX: u32 = FIXED + 22;
    /// `TPM_PT_NV_INDEX_MAX` — max NV index data size.
    pub const NV_INDEX_MAX: u32 = FIXED + 23;
    /// `TPM_PT_MEMORY` (a `TPMA_MEMORY`).
    pub const MEMORY: u32 = FIXED + 24;
    /// `TPM_PT_CLOCK_UPDATE`.
    pub const CLOCK_UPDATE: u32 = FIXED + 25;
    /// `TPM_PT_CONTEXT_HASH`.
    pub const CONTEXT_HASH: u32 = FIXED + 26;
    /// `TPM_PT_CONTEXT_SYM`.
    pub const CONTEXT_SYM: u32 = FIXED + 27;
    /// `TPM_PT_CONTEXT_SYM_SIZE`.
    pub const CONTEXT_SYM_SIZE: u32 = FIXED + 28;
    /// `TPM_PT_ORDERLY_COUNT`.
    pub const ORDERLY_COUNT: u32 = FIXED + 29;
    /// `TPM_PT_MAX_COMMAND_SIZE`.
    pub const MAX_COMMAND_SIZE: u32 = FIXED + 30;
    /// `TPM_PT_MAX_RESPONSE_SIZE`.
    pub const MAX_RESPONSE_SIZE: u32 = FIXED + 31;
    /// `TPM_PT_MAX_DIGEST` — largest digest the TPM produces.
    pub const MAX_DIGEST: u32 = FIXED + 32;
    /// `TPM_PT_MAX_OBJECT_CONTEXT`.
    pub const MAX_OBJECT_CONTEXT: u32 = FIXED + 33;
    /// `TPM_PT_MAX_SESSION_CONTEXT`.
    pub const MAX_SESSION_CONTEXT: u32 = FIXED + 34;
    /// `TPM_PT_PS_FAMILY_INDICATOR`.
    pub const PS_FAMILY_INDICATOR: u32 = FIXED + 35;
    /// `TPM_PT_PS_LEVEL`.
    pub const PS_LEVEL: u32 = FIXED + 36;
    /// `TPM_PT_PS_REVISION`.
    pub const PS_REVISION: u32 = FIXED + 37;
    /// `TPM_PT_PS_DAY_OF_YEAR`.
    pub const PS_DAY_OF_YEAR: u32 = FIXED + 38;
    /// `TPM_PT_PS_YEAR`.
    pub const PS_YEAR: u32 = FIXED + 39;
    /// `TPM_PT_SPLIT_MAX`.
    pub const SPLIT_MAX: u32 = FIXED + 40;
    /// `TPM_PT_TOTAL_COMMANDS`.
    pub const TOTAL_COMMANDS: u32 = FIXED + 41;
    /// `TPM_PT_LIBRARY_COMMANDS`.
    pub const LIBRARY_COMMANDS: u32 = FIXED + 42;
    /// `TPM_PT_VENDOR_COMMANDS`.
    pub const VENDOR_COMMANDS: u32 = FIXED + 43;
    /// `TPM_PT_NV_BUFFER_MAX`.
    pub const NV_BUFFER_MAX: u32 = FIXED + 44;
    /// `TPM_PT_MODES` (a `TPMA_MODES`).
    pub const MODES: u32 = FIXED + 45;
    /// `TPM_PT_MAX_CAP_BUFFER`.
    pub const MAX_CAP_BUFFER: u32 = FIXED + 46;
    /// `TPM_PT_PERMANENT` (a `TPMA_PERMANENT`).
    pub const PERMANENT: u32 = VAR;
    /// `TPM_PT_STARTUP_CLEAR` (a `TPMA_STARTUP_CLEAR`).
    pub const STARTUP_CLEAR: u32 = VAR + 1;
    /// `TPM_PT_HR_NV_INDEX` — NV indices currently defined.
    pub const HR_NV_INDEX: u32 = VAR + 2;
    /// `TPM_PT_HR_LOADED` — sessions currently loaded.
    pub const HR_LOADED: u32 = VAR + 3;
    /// `TPM_PT_HR_LOADED_AVAIL`.
    pub const HR_LOADED_AVAIL: u32 = VAR + 4;
    /// `TPM_PT_HR_ACTIVE`.
    pub const HR_ACTIVE: u32 = VAR + 5;
    /// `TPM_PT_HR_ACTIVE_AVAIL`.
    pub const HR_ACTIVE_AVAIL: u32 = VAR + 6;
    /// `TPM_PT_HR_TRANSIENT_AVAIL`.
    pub const HR_TRANSIENT_AVAIL: u32 = VAR + 7;
    /// `TPM_PT_HR_PERSISTENT` — persistent objects currently defined.
    pub const HR_PERSISTENT: u32 = VAR + 8;
    /// `TPM_PT_HR_PERSISTENT_AVAIL`.
    pub const HR_PERSISTENT_AVAIL: u32 = VAR + 9;
    /// `TPM_PT_NV_COUNTERS`.
    pub const NV_COUNTERS: u32 = VAR + 10;
    /// `TPM_PT_NV_COUNTERS_AVAIL`.
    pub const NV_COUNTERS_AVAIL: u32 = VAR + 11;
    /// `TPM_PT_ALGORITHM_SET`.
    pub const ALGORITHM_SET: u32 = VAR + 12;
    /// `TPM_PT_LOADED_CURVES`.
    pub const LOADED_CURVES: u32 = VAR + 13;
    /// `TPM_PT_LOCKOUT_COUNTER`.
    pub const LOCKOUT_COUNTER: u32 = VAR + 14;
    /// `TPM_PT_MAX_AUTH_FAIL`.
    pub const MAX_AUTH_FAIL: u32 = VAR + 15;
    /// `TPM_PT_LOCKOUT_INTERVAL`.
    pub const LOCKOUT_INTERVAL: u32 = VAR + 16;
    /// `TPM_PT_LOCKOUT_RECOVERY`.
    pub const LOCKOUT_RECOVERY: u32 = VAR + 17;
    /// `TPM_PT_NV_WRITE_RECOVERY`.
    pub const NV_WRITE_RECOVERY: u32 = VAR + 18;
    /// `TPM_PT_AUDIT_COUNTER_0`.
    pub const AUDIT_COUNTER_0: u32 = VAR + 19;
    /// `TPM_PT_AUDIT_COUNTER_1`.
    pub const AUDIT_COUNTER_1: u32 = VAR + 20;
    // --- end remaining TPM_PT values ---
}

/// Reserved handles (`TPM_RH_*`) and the password-authorization pseudo-session.
pub mod rh {
    /// `TPM_RH_OWNER` — the storage (owner) hierarchy.
    pub const OWNER: u32 = 0x4000_0001;
    /// `TPM_RH_NULL` — the null hierarchy (ephemeral; keys vanish on reset).
    pub const NULL: u32 = 0x4000_0007;
    /// `TPM_RH_LOCKOUT` — the dictionary-attack lockout authority.
    pub const LOCKOUT: u32 = 0x4000_000A;
    /// `TPM_RH_ENDORSEMENT` — the endorsement (privacy) hierarchy.
    pub const ENDORSEMENT: u32 = 0x4000_000B;
    /// `TPM_RH_PLATFORM` — the platform hierarchy.
    pub const PLATFORM: u32 = 0x4000_000C;
    /// `TPM_RS_PW` — the password authorization "session" (no HMAC).
    pub const PW: u32 = 0x4000_0009;
    /// `TPM_RH_PLATFORM_NV` — the platform NV enable, only named by
    /// `TPM2_HierarchyControl`.
    pub const PLATFORM_NV: u32 = 0x4000_000D;
}

use crate::error::Result;
use crate::marshal::{Marshal, Reader, Unmarshal};
use alloc::vec::Vec;

/// `TPM_ALG_ID` — a 16-bit algorithm identifier (Part 2, §6.3).
///
/// A thin newtype over the wire value with named constants for the algorithms
/// this crate handles, plus [`digest_size`](Alg::digest_size) for the hash
/// algorithms (the one piece of per-algorithm knowledge the session layer
/// needs).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Alg(pub u16);

#[allow(missing_docs)]
impl Alg {
    pub const ERROR: Alg = Alg(0x0000);
    pub const RSA: Alg = Alg(0x0001);
    pub const SHA1: Alg = Alg(0x0004);
    pub const HMAC: Alg = Alg(0x0005);
    pub const AES: Alg = Alg(0x0006);
    pub const KEYEDHASH: Alg = Alg(0x0008);
    pub const XOR: Alg = Alg(0x000A);
    pub const SHA256: Alg = Alg(0x000B);
    pub const SHA384: Alg = Alg(0x000C);
    pub const SHA512: Alg = Alg(0x000D);
    pub const NULL: Alg = Alg(0x0010);
    pub const SM3_256: Alg = Alg(0x0012);
    pub const ECDSA: Alg = Alg(0x0018);
    pub const ECDH: Alg = Alg(0x0019);
    pub const RSASSA: Alg = Alg(0x0014);
    pub const RSAES: Alg = Alg(0x0015);
    pub const RSAPSS: Alg = Alg(0x0016);
    pub const OAEP: Alg = Alg(0x0017);
    pub const ECC: Alg = Alg(0x0023);
    pub const SYMCIPHER: Alg = Alg(0x0025);
    pub const CFB: Alg = Alg(0x0043);

    /// The raw 16-bit value.
    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// The output size in bytes of a hash algorithm, or `None` for any
    /// non-hash (or unknown) algorithm. `TPM_ALG_NULL` maps to `Some(0)`.
    pub const fn digest_size(self) -> Option<usize> {
        match self.0 {
            x if x == Self::SHA1.0 => Some(20),
            x if x == Self::SHA256.0 => Some(32),
            x if x == Self::SHA384.0 => Some(48),
            x if x == Self::SHA512.0 => Some(64),
            x if x == Self::SM3_256.0 => Some(32),
            x if x == Self::NULL.0 => Some(0),
            _ => None,
        }
    }
}

impl core::fmt::Debug for Alg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Alg(0x{:04x})", self.0)
    }
}

impl crate::marshal::Sealed for Alg {}

impl Marshal for Alg {
    #[inline]
    fn marshal(&self, out: &mut Vec<u8>) {
        self.0.marshal(out);
    }
}

impl Unmarshal for Alg {
    #[inline]
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Alg(r.u16()?))
    }
}

// ---------------------------------------------------------------------------
// Object model & object-lifecycle additions (TPMT_PUBLIC unions, context and
// hierarchy commands). Kept as a separate block so concurrent additions merge
// cleanly.
// ---------------------------------------------------------------------------

/// `TPM_ALG_ID` values used by the `TPMT_PUBLIC` parameter unions (Part 2,
/// §6.3): extra symmetric ciphers and modes, the remaining asymmetric
/// schemes, and the KDFs.
#[allow(missing_docs)]
impl Alg {
    pub const MGF1: Alg = Alg(0x0007);
    pub const SM4: Alg = Alg(0x0013);
    pub const ECDAA: Alg = Alg(0x001A);
    pub const SM2: Alg = Alg(0x001B);
    pub const ECSCHNORR: Alg = Alg(0x001C);
    pub const ECMQV: Alg = Alg(0x001D);
    pub const KDF1_SP800_56A: Alg = Alg(0x0020);
    pub const KDF2: Alg = Alg(0x0021);
    pub const KDF1_SP800_108: Alg = Alg(0x0022);
    pub const CAMELLIA: Alg = Alg(0x0026);
    pub const CTR: Alg = Alg(0x0040);
    pub const OFB: Alg = Alg(0x0041);
    pub const CBC: Alg = Alg(0x0042);
    pub const ECB: Alg = Alg(0x0044);
}
// ============================================================================
// Capability-related constants: handle ranges and PCR properties.
// ============================================================================

/// `TPM_HT` handle ranges (Part 2, §7.2), expressed as the *first handle* of
/// each range — the `property` to pass to `TPM2_GetCapability(TPM_CAP_HANDLES)`
/// (see [`Tpm::list_handles`](crate::Tpm::list_handles)).
pub mod ht {
    /// `TPM_HT_PCR` — PCRs.
    pub const PCR: u32 = 0x0000_0000;
    /// `TPM_HT_NV_INDEX` — NV indices.
    pub const NV_INDEX: u32 = 0x0100_0000;
    /// `TPM_HT_HMAC_SESSION` / `TPM_HT_LOADED_SESSION` — loaded sessions.
    pub const LOADED_SESSION: u32 = 0x0200_0000;
    /// `TPM_HT_POLICY_SESSION` / `TPM_HT_SAVED_SESSION` — saved
    /// (context-swapped) sessions.
    pub const SAVED_SESSION: u32 = 0x0300_0000;
    /// `TPM_HT_PERMANENT` — permanent handles (`TPM_RH_*`).
    pub const PERMANENT: u32 = 0x4000_0000;
    /// `TPM_HT_TRANSIENT` — loaded transient objects.
    pub const TRANSIENT: u32 = 0x8000_0000;
    /// `TPM_HT_PERSISTENT` — persistent (`EvictControl`-ed) objects.
    pub const PERSISTENT: u32 = 0x8100_0000;
    /// `TPM_HT_AC` — attached components.
    pub const AC: u32 = 0x9000_0000;
}

/// `TPM_PT_PCR` — PCR property tags reported by
/// `TPM2_GetCapability(TPM_CAP_PCR_PROPERTIES)` (Part 2, §6.14).
pub mod pt_pcr {
    /// `TPM_PT_PCR_SAVE` — PCRs saved across `Shutdown(STATE)`.
    pub const SAVE: u32 = 0x0000_0000;
    /// `TPM_PT_PCR_EXTEND_L0` — extendable from locality 0.
    pub const EXTEND_L0: u32 = 0x0000_0001;
    /// `TPM_PT_PCR_RESET_L0` — resettable from locality 0.
    pub const RESET_L0: u32 = 0x0000_0002;
    /// `TPM_PT_PCR_EXTEND_L1`.
    pub const EXTEND_L1: u32 = 0x0000_0003;
    /// `TPM_PT_PCR_RESET_L1`.
    pub const RESET_L1: u32 = 0x0000_0004;
    /// `TPM_PT_PCR_EXTEND_L2`.
    pub const EXTEND_L2: u32 = 0x0000_0005;
    /// `TPM_PT_PCR_RESET_L2`.
    pub const RESET_L2: u32 = 0x0000_0006;
    /// `TPM_PT_PCR_EXTEND_L3`.
    pub const EXTEND_L3: u32 = 0x0000_0007;
    /// `TPM_PT_PCR_RESET_L3`.
    pub const RESET_L3: u32 = 0x0000_0008;
    /// `TPM_PT_PCR_EXTEND_L4`.
    pub const EXTEND_L4: u32 = 0x0000_0009;
    /// `TPM_PT_PCR_RESET_L4`.
    pub const RESET_L4: u32 = 0x0000_000A;
    /// `TPM_PT_PCR_NO_INCREMENT` — PCRs whose change doesn't bump the
    /// update counter.
    pub const NO_INCREMENT: u32 = 0x0000_0011;
    /// `TPM_PT_PCR_DRTM_RESET` — PCRs reset by a D-RTM event.
    pub const DRTM_RESET: u32 = 0x0000_0012;
    /// `TPM_PT_PCR_POLICY` — PCRs in a policy group.
    pub const POLICY: u32 = 0x0000_0013;
    /// `TPM_PT_PCR_AUTH` — PCRs in an authorization-value group.
    pub const AUTH: u32 = 0x0000_0014;
}

// ============================================================================
// End capability-related constants.
// ============================================================================

// ============================================================================
// Hierarchy and platform administration: TPMA_PERMANENT / TPMA_STARTUP_CLEAR
// bits, as read with `TPM2_GetCapability(TPM_PT_PERMANENT /
// TPM_PT_STARTUP_CLEAR)`.
// ============================================================================

/// `TPMA_PERMANENT` bits (Part 2, §8.6), the value of [`pt::PERMANENT`].
pub mod tpma_permanent {
    /// `ownerAuthSet` — `ownerAuth` is not empty.
    pub const OWNER_AUTH_SET: u32 = 1 << 0;
    /// `endorsementAuthSet` — `endorsementAuth` is not empty.
    pub const ENDORSEMENT_AUTH_SET: u32 = 1 << 1;
    /// `lockoutAuthSet` — `lockoutAuth` is not empty.
    pub const LOCKOUT_AUTH_SET: u32 = 1 << 2;
    /// `disableClear` — `TPM2_Clear` is disabled (`TPM2_ClearControl`).
    pub const DISABLE_CLEAR: u32 = 1 << 8;
    /// `inLockout` — the TPM is in dictionary-attack lockout.
    pub const IN_LOCKOUT: u32 = 1 << 9;
    /// `tpmGeneratedEPS` — the EPS was generated by the TPM.
    pub const TPM_GENERATED_EPS: u32 = 1 << 10;
}

/// `TPMA_STARTUP_CLEAR` bits (Part 2, §8.7), the value of
/// [`pt::STARTUP_CLEAR`]: the hierarchy enables `TPM2_HierarchyControl` sets.
pub mod tpma_startup_clear {
    /// `phEnable` — the platform hierarchy is enabled.
    pub const PH_ENABLE: u32 = 1 << 0;
    /// `shEnable` — the storage (owner) hierarchy is enabled.
    pub const SH_ENABLE: u32 = 1 << 1;
    /// `ehEnable` — the endorsement hierarchy is enabled.
    pub const EH_ENABLE: u32 = 1 << 2;
    /// `phEnableNV` — platform NV indices are enabled.
    pub const PH_ENABLE_NV: u32 = 1 << 3;
    /// `orderly` — the last shutdown was orderly.
    pub const ORDERLY: u32 = 1 << 31;
}

// ============================================================================
// End hierarchy and platform administration.
// ============================================================================
