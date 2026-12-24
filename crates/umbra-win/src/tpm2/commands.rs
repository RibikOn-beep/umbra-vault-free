//! TPM 2.0 commands, marshalled by hand (TPM 2.0 Library Specification, Part 3).
//! Built from the Faza 0 probe (`crates/umbra-tpm-probe`), which verified each one on PTT.

use super::host::{ct_equal, hmac256, kdfa, random, rsa_oaep_encrypt, sha256, strip_trailing_zeros};
use super::tbs::Tbs;
use super::wire::{R, W};
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const RH_NULL: u32 = 0x4000_0007;
pub(crate) const RS_PW: u32 = 0x4000_0009;
/// Storage root key that Windows creates and keeps persistent.
pub(crate) const SRK: u32 = 0x8100_0001;

pub(crate) const ALG_RSA: u16 = 0x0001;
pub(crate) const ALG_AES: u16 = 0x0006;
pub(crate) const ALG_KEYEDHASH: u16 = 0x0008;
pub(crate) const ALG_SHA256: u16 = 0x000B;
pub(crate) const ALG_NULL: u16 = 0x0010;
pub(crate) const ALG_CFB: u16 = 0x0043;

pub(crate) const CC_CREATE: u32 = 0x153;
pub(crate) const CC_LOAD: u32 = 0x157;
pub(crate) const CC_UNSEAL: u32 = 0x15E;
pub(crate) const CC_FLUSH: u32 = 0x165;
pub(crate) const CC_POLICY_AUTH_VALUE: u32 = 0x16B;
pub(crate) const CC_READ_PUBLIC: u32 = 0x173;
pub(crate) const CC_START_AUTH_SESSION: u32 = 0x176;
pub(crate) const CC_GET_CAPABILITY: u32 = 0x17A;
pub(crate) const CC_PCR_READ: u32 = 0x17E;
pub(crate) const CC_POLICY_PCR: u32 = 0x17F;
pub(crate) const CC_READ_CLOCK: u32 = 0x181;
pub(crate) const CC_POLICY_GET_DIGEST: u32 = 0x189;

pub(crate) const SE_HMAC: u8 = 0x00;
pub(crate) const SE_POLICY: u8 = 0x01;
pub(crate) const SE_TRIAL: u8 = 0x03;

pub(crate) const ATTR_DECRYPT: u8 = 0x20;
pub(crate) const ATTR_ENCRYPT: u8 = 0x40;

/// The PCR the sealed objects are bound to: Secure Boot policy, as in BitLocker's PCR7 binding.
pub(crate) const BOOT_STATE_PCR: u32 = 7;

// Response codes the module reacts to.
const RC_FMT1: u32 = 0x080;
const RC1_AUTH_FAIL: u32 = 0x00E;
const RC1_POLICY_FAIL: u32 = 0x01D;
const RC1_BAD_AUTH: u32 = 0x022;
const RC_LOCKOUT: u32 = 0x921;
const RC_RETRY: u32 = 0x922;
const RC_YIELDED: u32 = 0x908;
const RC_CANCELED: u32 = 0x909;
const RC_TESTING: u32 = 0x90A;
/// Attempts for a command the TPM or TBS reports as not executed.
const MAX_ATTEMPTS: u32 = 8;
pub(crate) const RC_PCR_CHANGED: u32 = 0x128;

#[derive(Debug)]
pub(crate) enum TpmError {
    Rc(u32),
    Io(String),
}

impl TpmError {
    /// Format-1 error code without the handle/parameter/session number.
    fn fmt1(&self) -> Option<u32> {
        match self {
            TpmError::Rc(rc) if rc & RC_FMT1 != 0 => Some(rc & 0x3F),
            _ => None,
        }
    }

    pub(crate) fn is_auth_fail(&self) -> bool {
        matches!(self.fmt1(), Some(RC1_AUTH_FAIL) | Some(RC1_BAD_AUTH))
    }

    pub(crate) fn is_policy_fail(&self) -> bool {
        self.fmt1() == Some(RC1_POLICY_FAIL)
    }

    pub(crate) fn is_lockout(&self) -> bool {
        matches!(self, TpmError::Rc(RC_LOCKOUT))
    }

    pub(crate) fn is_format1(&self) -> bool {
        self.fmt1().is_some()
    }

    pub(crate) fn is_rc(&self, code: u32) -> bool {
        matches!(self, TpmError::Rc(rc) if *rc == code)
    }
}

impl fmt::Display for TpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TpmError::Rc(rc) => write!(f, "TPM_RC {} [0x{rc:03X}]", rc_label(*rc)),
            TpmError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl From<String> for TpmError {
    fn from(e: String) -> Self {
        TpmError::Io(e)
    }
}

fn rc_label(rc: u32) -> &'static str {
    if rc == 0x8028_0400 {
        return "command blocked by Windows (TPM_E_COMMAND_BLOCKED)";
    }
    if rc & RC_FMT1 != 0 {
        // PTT does not fill in which handle, parameter or session failed (Faza 0 report, 4.5),
        // so only the error number is used.
        return match rc & 0x3F {
            0x01 => "ASYMMETRIC",
            0x02 => "ATTRIBUTES",
            0x03 => "HASH",
            0x04 => "VALUE",
            0x09 => "MODE",
            0x0A => "TYPE",
            0x0B => "HANDLE",
            0x0C => "KDF",
            0x0D => "RANGE",
            0x0E => "AUTH_FAIL",
            0x0F => "NONCE",
            0x12 => "SCHEME",
            0x15 => "SIZE",
            0x16 => "SYMMETRIC",
            0x17 => "TAG",
            0x18 => "SELECTOR",
            0x1A => "INSUFFICIENT",
            0x1C => "KEY",
            0x1D => "POLICY_FAIL",
            0x1F => "INTEGRITY",
            0x22 => "BAD_AUTH",
            _ => "format-1 (unknown)",
        };
    }
    match rc {
        0x100 => "INITIALIZE",
        0x101 => "FAILURE",
        0x124 => "AUTH_TYPE",
        0x125 => "AUTH_MISSING",
        0x126 => "POLICY",
        0x127 => "PCR",
        0x128 => "PCR_CHANGED",
        0x12F => "AUTH_UNAVAILABLE",
        0x143 => "COMMAND_CODE",
        0x144 => "AUTHSIZE",
        0x145 => "AUTH_CONTEXT",
        0x902 => "OBJECT_MEMORY",
        0x903 => "SESSION_MEMORY",
        0x908 => "YIELDED",
        0x909 => "CANCELED",
        0x90A => "TESTING",
        0x921 => "LOCKOUT",
        0x922 => "RETRY",
        _ => "unknown",
    }
}

pub(crate) struct AuthCmd {
    pub handle: u32,
    pub nonce: Vec<u8>,
    pub attrs: u8,
    pub hmac: Vec<u8>,
}

impl AuthCmd {
    /// Password authorization with an empty password (the Windows SRK has no authValue).
    pub(crate) fn empty_password() -> Self {
        Self {
            handle: RS_PW,
            nonce: Vec::new(),
            attrs: 0,
            hmac: Vec::new(),
        }
    }
}

pub(crate) struct AuthResp {
    pub nonce: Vec<u8>,
    pub attrs: u8,
    pub hmac: Vec<u8>,
}

pub(crate) struct Reply {
    pub handles: Vec<u32>,
    pub params: Zeroizing<Vec<u8>>,
    pub auths: Vec<AuthResp>,
}

/// Sends a command and parses the response. Warnings that mean "not executed, try again"
/// (RETRY, YIELDED, CANCELED, TESTING) are retried with a growing pause. CANCELED is what TBS
/// returns when several programs use the TPM at the same moment (seen in Faza 2 with parallel
/// tests; Windows Hello can do the same to the application).
pub(crate) fn exec(
    tbs: &Tbs,
    cc: u32,
    handles: &[u32],
    auths: &[AuthCmd],
    params: &[u8],
    response_handles: usize,
) -> Result<Reply, TpmError> {
    let tag: u16 = if auths.is_empty() { 0x8001 } else { 0x8002 };
    let mut body = W::new();
    for h in handles {
        body.u32(*h);
    }
    if !auths.is_empty() {
        let mut a = W::new();
        for auth in auths {
            a.u32(auth.handle)
                .b2b(&auth.nonce)
                .u8(auth.attrs)
                .b2b(&auth.hmac);
        }
        body.u32(a.0.len() as u32).raw(&a.0);
    }
    body.raw(params);

    let mut cmd = W::new();
    cmd.u16(tag)
        .u32((10 + body.0.len()) as u32)
        .u32(cc)
        .raw(&body.0);

    let mut attempts = 0;
    let resp = loop {
        let resp = Zeroizing::new(tbs.submit(&cmd.0)?);
        let rc = R::new(&resp).take(10).map(|h| u32::from_be_bytes([h[6], h[7], h[8], h[9]]))?;
        attempts += 1;
        if matches!(rc, RC_RETRY | RC_YIELDED | RC_CANCELED | RC_TESTING) && attempts < MAX_ATTEMPTS
        {
            std::thread::sleep(std::time::Duration::from_millis(20 << attempts.min(5)));
            continue;
        }
        break resp;
    };

    let mut r = R::new(&resp);
    let rtag = r.u16()?;
    let _size = r.u32()?;
    let rc = r.u32()?;
    if rc != 0 {
        return Err(TpmError::Rc(rc));
    }
    let mut out_handles = Vec::new();
    for _ in 0..response_handles {
        out_handles.push(r.u32()?);
    }
    let (params, auth_bytes) = if rtag == 0x8002 {
        let ps = r.u32()? as usize;
        let p = r.take(ps)?.to_vec();
        (p, r.rest().to_vec())
    } else {
        (r.rest().to_vec(), Vec::new())
    };
    let mut ar = R::new(&auth_bytes);
    let mut out_auths = Vec::new();
    for _ in 0..auths.len() {
        let nonce = ar.b2b()?.to_vec();
        let attrs = ar.u8()?;
        let hmac = ar.b2b()?.to_vec();
        out_auths.push(AuthResp { nonce, attrs, hmac });
    }
    Ok(Reply {
        handles: out_handles,
        params: Zeroizing::new(params),
        auths: out_auths,
    })
}

/// Reads TPM properties (`TPM_CAP_TPM_PROPERTIES`) starting at `first`.
pub(crate) fn get_tpm_properties(
    tbs: &Tbs,
    first: u32,
    count: u32,
) -> Result<Vec<(u32, u32)>, TpmError> {
    let mut p = W::new();
    p.u32(6).u32(first).u32(count);
    let reply = exec(tbs, CC_GET_CAPABILITY, &[], &[], &p.0, 0)?;
    let mut r = R::new(&reply.params);
    let _more = r.u8()?;
    let _cap = r.u32()?;
    let n = r.u32()?;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push((r.u32()?, r.u32()?));
    }
    Ok(out)
}

/// Marshalled TPML_PCR_SELECTION for the SHA-256 bank.
pub(crate) fn pcr_selection(pcrs: &[u32]) -> Vec<u8> {
    let mut select = [0u8; 3];
    for &pcr in pcrs {
        select[(pcr / 8) as usize] |= 1 << (pcr % 8);
    }
    let mut w = W::new();
    w.u32(1).u16(ALG_SHA256).u8(3).raw(&select);
    w.into_vec()
}

pub(crate) fn pcr_read(tbs: &Tbs, pcrs: &[u32]) -> Result<Vec<Vec<u8>>, TpmError> {
    let reply = exec(tbs, CC_PCR_READ, &[], &[], &pcr_selection(pcrs), 0)?;
    let mut r = R::new(&reply.params);
    let _update_counter = r.u32()?;
    let sel_count = r.u32()?;
    for _ in 0..sel_count {
        let _hash = r.u16()?;
        let size = r.u8()? as usize;
        r.take(size)?;
    }
    let n = r.u32()?;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(r.b2b()?.to_vec());
    }
    Ok(out)
}

/// TPMS_CLOCK_INFO from TPM2_ReadClock.
pub(crate) struct ClockInfo {
    /// Incremented at every TPM Reset (a full restart). Sleep and hibernation (including the
    /// Windows "fast startup" shutdown) only change `restartCount`, which is not used.
    pub reset_count: u32,
}

pub(crate) fn read_clock(tbs: &Tbs) -> Result<ClockInfo, TpmError> {
    let reply = exec(tbs, CC_READ_CLOCK, &[], &[], &[], 0)?;
    let mut r = R::new(&reply.params);
    let _time = r.u64()?;
    let _clock = r.u64()?;
    let reset_count = r.u32()?;
    Ok(ClockInfo { reset_count })
}

pub(crate) struct PublicInfo {
    pub kind: u16,
    pub name: Vec<u8>,
    pub rsa_exponent: u32,
    pub rsa_modulus: Vec<u8>,
}

pub(crate) fn read_public(tbs: &Tbs, handle: u32) -> Result<PublicInfo, TpmError> {
    let reply = exec(tbs, CC_READ_PUBLIC, &[handle], &[], &[], 0)?;
    let mut r = R::new(&reply.params);
    let public = r.b2b()?.to_vec();
    let name = r.b2b()?.to_vec();

    let mut p = R::new(&public);
    let kind = p.u16()?;
    let _name_alg = p.u16()?;
    let _attributes = p.u32()?;
    let _policy = p.b2b()?;
    let mut info = PublicInfo {
        kind,
        name,
        rsa_exponent: 0,
        rsa_modulus: Vec::new(),
    };
    if kind == ALG_RSA {
        let sym = p.u16()?;
        if sym != ALG_NULL {
            p.u16()?;
            p.u16()?;
        }
        let scheme = p.u16()?;
        if scheme != ALG_NULL {
            p.u16()?;
        }
        let _bits = p.u16()?;
        info.rsa_exponent = p.u32()?;
        info.rsa_modulus = p.b2b()?.to_vec();
    }
    Ok(info)
}

pub(crate) fn flush(tbs: &Tbs, handle: u32) {
    let mut p = W::new();
    p.u32(handle);
    let _ = exec(tbs, CC_FLUSH, &[], &[], &p.0, 0);
}

/// An authorization session together with the host-side state needed for HMACs.
pub(crate) struct Session {
    pub handle: u32,
    pub nonce_tpm: Vec<u8>,
    pub session_key: Zeroizing<Vec<u8>>,
}

/// Starts a session. With `salt_key` the session is salted with that RSA key (RSA-OAEP, label
/// "SECRET"), giving it a session key only the host and the TPM know. With `aes_cfb` the session
/// can encrypt the first parameter of commands and responses.
pub(crate) fn start_session(
    tbs: &Tbs,
    session_type: u8,
    salt_key: Option<(u32, &PublicInfo)>,
    aes_cfb: bool,
) -> Result<Session, TpmError> {
    let nonce_caller = random::<32>()?;
    let (tpm_key, encrypted_salt, salt) = match salt_key {
        Some((handle, public)) => {
            if public.kind != ALG_RSA {
                return Err(TpmError::Io(
                    "the storage key is not RSA; ECC-salted sessions are not implemented".into(),
                ));
            }
            let salt = Zeroizing::new(random::<32>()?);
            let enc = rsa_oaep_encrypt(&public.rsa_modulus, public.rsa_exponent, b"SECRET\0", &*salt)?;
            (handle, enc, Some(salt))
        }
        None => (RH_NULL, Vec::new(), None),
    };

    let mut p = W::new();
    p.b2b(&nonce_caller).b2b(&encrypted_salt).u8(session_type);
    if aes_cfb {
        p.u16(ALG_AES).u16(128).u16(ALG_CFB);
    } else {
        p.u16(ALG_NULL);
    }
    p.u16(ALG_SHA256);

    let reply = exec(
        tbs,
        CC_START_AUTH_SESSION,
        &[tpm_key, RH_NULL],
        &[],
        &p.0,
        1,
    )?;
    let mut r = R::new(&reply.params);
    let nonce_tpm = r.b2b()?.to_vec();
    let session_key = match salt {
        Some(salt) => kdfa(&*salt, b"ATH", &nonce_tpm, &nonce_caller, 256),
        None => Zeroizing::new(Vec::new()),
    };
    Ok(Session {
        handle: reply.handles[0],
        nonce_tpm,
        session_key,
    })
}

pub(crate) fn policy_pcr(
    tbs: &Tbs,
    session: u32,
    pcr_digest: &[u8],
    selection: &[u8],
) -> Result<(), TpmError> {
    let mut p = W::new();
    p.b2b(pcr_digest).raw(selection);
    exec(tbs, CC_POLICY_PCR, &[session], &[], &p.0, 0).map(|_| ())
}

pub(crate) fn policy_auth_value(tbs: &Tbs, session: u32) -> Result<(), TpmError> {
    exec(tbs, CC_POLICY_AUTH_VALUE, &[session], &[], &[], 0).map(|_| ())
}

pub(crate) fn policy_get_digest(tbs: &Tbs, session: u32) -> Result<Vec<u8>, TpmError> {
    let reply = exec(tbs, CC_POLICY_GET_DIGEST, &[session], &[], &[], 0)?;
    Ok(R::new(&reply.params).b2b()?.to_vec())
}

/// Policy digest of PolicyPCR(selection, pcr_digest) followed by PolicyAuthValue.
pub(crate) fn policy_pcr_and_auth(pcr_digest: &[u8; 32], selection: &[u8]) -> [u8; 32] {
    let after_pcr = sha256(&[
        &[0u8; 32],
        &CC_POLICY_PCR.to_be_bytes(),
        selection,
        pcr_digest,
    ]);
    sha256(&[&after_pcr, &CC_POLICY_AUTH_VALUE.to_be_bytes()])
}

/// Policy digest of PolicyAuthValue alone.
pub(crate) fn policy_auth_only() -> [u8; 32] {
    sha256(&[&[0u8; 32], &CC_POLICY_AUTH_VALUE.to_be_bytes()])
}

/// TPMT_PUBLIC of a sealed-data object: fixedTPM + fixedParent (cannot leave this TPM), usable
/// only through its policy (userWithAuth clear), under dictionary-attack protection (noDA clear).
fn sealed_public(policy: &[u8]) -> Vec<u8> {
    const FIXED_TPM: u32 = 1 << 1;
    const FIXED_PARENT: u32 = 1 << 4;
    let mut w = W::new();
    w.u16(ALG_KEYEDHASH)
        .u16(ALG_SHA256)
        .u32(FIXED_TPM | FIXED_PARENT)
        .b2b(policy)
        .u16(ALG_NULL)
        .b2b(&[]);
    w.into_vec()
}

/// HMAC over a command: HMAC(key, cpHash ‖ nonceCaller ‖ nonceTPM ‖ attrs).
fn command_hmac(key: &[u8], cp_hash: &[u8], nonce_caller: &[u8], nonce_tpm: &[u8], attrs: u8) -> [u8; 32] {
    hmac256(key, &[cp_hash, nonce_caller, nonce_tpm, &[attrs]])
}

/// Checks a response HMAC: HMAC(key, rpHash ‖ nonceTPM ‖ nonceCaller ‖ attrs), with
/// rpHash = SHA-256(responseCode ‖ commandCode ‖ parameters).
fn response_hmac_ok(key: &[u8], cc: u32, params: &[u8], nonce_caller: &[u8], auth: &AuthResp) -> bool {
    let rp_hash = sha256(&[&0u32.to_be_bytes(), &cc.to_be_bytes(), params]);
    let expected = hmac256(key, &[&rp_hash, &auth.nonce, nonce_caller, &[auth.attrs]]);
    ct_equal(&expected, &auth.hmac)
}

/// TPM2_Create of a sealed-data object under the SRK. The sensitive part (authValue and secret)
/// travels encrypted with a salted session, so it never crosses TBS in clear. The response is
/// checked with the session HMAC. Returns (private, public).
pub(crate) fn create_sealed(
    tbs: &Tbs,
    srk: &PublicInfo,
    policy: &[u8; 32],
    auth: &[u8],
    secret: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let session = start_session(tbs, SE_HMAC, Some((SRK, srk)), true)?;
    let result = create_with_session(tbs, srk, &session, policy, auth, secret);
    flush(tbs, session.handle);
    result
}

fn create_with_session(
    tbs: &Tbs,
    srk: &PublicInfo,
    session: &Session,
    policy: &[u8; 32],
    auth: &[u8],
    secret: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let mut sensitive = W::new();
    sensitive.b2b(auth).b2b(secret);
    let nonce_caller = random::<32>()?;
    let kb = kdfa(&session.session_key, b"CFB", &nonce_caller, &session.nonce_tpm, 256);
    super::host::aes128_cfb(&kb, &mut sensitive.0, false);

    let mut params = W::new();
    params
        .b2b(&sensitive.0)
        .b2b(&sealed_public(policy))
        .b2b(&[])
        .u32(0);
    let cp_hash = sha256(&[&CC_CREATE.to_be_bytes(), &srk.name, &params.0]);
    let hmac = command_hmac(
        &session.session_key,
        &cp_hash,
        &nonce_caller,
        &session.nonce_tpm,
        ATTR_DECRYPT,
    );
    let reply = exec(
        tbs,
        CC_CREATE,
        &[SRK],
        &[
            AuthCmd::empty_password(),
            AuthCmd {
                handle: session.handle,
                nonce: nonce_caller.to_vec(),
                attrs: ATTR_DECRYPT,
                hmac: hmac.to_vec(),
            },
        ],
        &params.0,
        0,
    )?;
    if !response_hmac_ok(&session.session_key, CC_CREATE, &reply.params, &nonce_caller, &reply.auths[1]) {
        return Err(TpmError::Io("TPM response to Create failed authentication".into()));
    }
    let mut r = R::new(&reply.params);
    let private = r.b2b()?.to_vec();
    let public = r.b2b()?.to_vec();
    Ok((private, public))
}

/// Loads a sealed object under the SRK. Returns its transient handle and name.
pub(crate) fn load(
    tbs: &Tbs,
    private: &[u8],
    public: &[u8],
) -> Result<(u32, Vec<u8>), TpmError> {
    let mut p = W::new();
    p.b2b(private).b2b(public);
    let reply = exec(tbs, CC_LOAD, &[SRK], &[AuthCmd::empty_password()], &p.0, 1)?;
    let name = R::new(&reply.params).b2b()?.to_vec();
    Ok((reply.handles[0], name))
}

/// Starts a salted policy session and runs the policy commands of a sealed object:
/// PolicyPCR(PCR7, current values) when `boot_bound`, then PolicyAuthValue.
pub(crate) fn policy_session(
    tbs: &Tbs,
    srk: &PublicInfo,
    boot_bound: bool,
) -> Result<Session, TpmError> {
    let session = start_session(tbs, SE_POLICY, Some((SRK, srk)), true)?;
    let result = (|| {
        if boot_bound {
            // An empty digest makes the TPM use the current PCR values.
            policy_pcr(tbs, session.handle, &[], &pcr_selection(&[BOOT_STATE_PCR]))?;
        }
        policy_auth_value(tbs, session.handle)
    })();
    if let Err(error) = result {
        flush(tbs, session.handle);
        return Err(error);
    }
    Ok(session)
}

/// TPM2_Unseal through a salted policy session with response encryption: the secret leaves the
/// TPM encrypted under a key that includes the authValue. The response HMAC is checked.
pub(crate) fn unseal(
    tbs: &Tbs,
    item: u32,
    item_name: &[u8],
    session: &Session,
    auth: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let mut key = Zeroizing::new(session.session_key.to_vec());
    key.extend_from_slice(strip_trailing_zeros(auth));
    let nonce_caller = random::<32>()?;
    let cp_hash = sha256(&[&CC_UNSEAL.to_be_bytes(), item_name]);
    let hmac = command_hmac(&key, &cp_hash, &nonce_caller, &session.nonce_tpm, ATTR_ENCRYPT);
    let reply = exec(
        tbs,
        CC_UNSEAL,
        &[item],
        &[AuthCmd {
            handle: session.handle,
            nonce: nonce_caller.to_vec(),
            attrs: ATTR_ENCRYPT,
            hmac: hmac.to_vec(),
        }],
        &[],
        0,
    )?;
    let resp_auth = &reply.auths[0];
    if !response_hmac_ok(&key, CC_UNSEAL, &reply.params, &nonce_caller, resp_auth) {
        return Err(TpmError::Io("TPM response to Unseal failed authentication".into()));
    }
    let mut data = Zeroizing::new(R::new(&reply.params).b2b()?.to_vec());
    let kb = kdfa(&key, b"CFB", &resp_auth.nonce, &nonce_caller, 256);
    super::host::aes128_cfb(&kb, &mut data, true);
    Ok(data)
}

/// Policy digest the TPM itself computes for `policy_pcr_and_auth`, through a trial session.
/// Used by the tests to check the host-side computation.
pub(crate) fn trial_policy_pcr_and_auth(
    tbs: &Tbs,
    pcr_digest: &[u8; 32],
) -> Result<Vec<u8>, TpmError> {
    let trial = start_session(tbs, SE_TRIAL, None, false)?;
    let result = policy_pcr(
        tbs,
        trial.handle,
        pcr_digest,
        &pcr_selection(&[BOOT_STATE_PCR]),
    )
    .and_then(|_| policy_auth_value(tbs, trial.handle))
    .and_then(|_| policy_get_digest(tbs, trial.handle));
    flush(tbs, trial.handle);
    result
}
