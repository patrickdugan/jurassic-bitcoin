use jb_model::ExecResult;
use jb_model::TestCase;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use std::env;

const BIP16_ENFORCEMENT_HEIGHT: u32 = 173_805;
const MAX_STACK_ITEMS: usize = 1_000;
const MAX_TOTAL_STACK_BYTES: usize = 1_048_576;

pub fn run_testcase_rust(tc: &TestCase) -> ExecResult {
    let template = tc.core_template.as_ref();
    let is_txhex_template = template
        .map(|t| t.kind == "testmempoolaccept_tx_hex")
        .unwrap_or(false);
    let is_decode_template = template.map(|t| t.kind == "decode_tx_hex").unwrap_or(false);

    if is_txhex_template {
        let spend_type = template.map(|t| t.spend_type.as_str()).unwrap_or("");
        return match spend_type {
            "legacy_sighash" => run_txhex_legacy_sighash_slice(tc),
            "p2wpkh" => run_txhex_p2wpkh_slice(tc),
            "p2sh" => run_txhex_p2sh_slice(tc),
            other => ExecResult::err(format!("unsupported spend_type in rust_shadow: {other}")),
        };
    }
    if is_decode_template {
        return match parse_transaction(&tc.tx_hex) {
            Ok(_) => ExecResult::ok(),
            Err(_) => ExecResult::err("invalid tx encoding"),
        };
    }

    if tc.tx_hex.len() % 2 != 0 {
        return ExecResult::err("invalid tx encoding");
    }

    let mut result = ExecResult::ok();
    result.details.insert(
        "validation".to_string(),
        "minimal-script-placeholder".to_string(),
    );
    result
}

fn run_txhex_p2sh_slice(tc: &TestCase) -> ExecResult {
    let tx = match parse_transaction(&tc.tx_hex) {
        Ok(v) => v,
        Err(_) => return ExecResult::err("invalid tx encoding"),
    };
    if tx.inputs.len() != 1 {
        return ExecResult::err("unsupported: exactly one input required");
    }

    let input = &tx.inputs[0];
    let script_pubkey = match resolve_script_pubkey(tc, &tx) {
        Some(v) => v,
        None => return ExecResult::err("missing script_pubkey for p2sh evaluation"),
    };

    let mut trace = Vec::new();
    let checksig_true = tc
        .metadata
        .get("checksighook")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let p2sh_detected = is_p2sh_scriptpubkey(&script_pubkey);
    let bip16_enforced = tc
        .context
        .as_ref()
        .map(|c| c.height >= BIP16_ENFORCEMENT_HEIGHT)
        .unwrap_or(false);

    let mut stack = Vec::new();
    if let Err(e) = execute_script(
        &input.script_sig,
        &mut stack,
        checksig_true,
        ScriptPhase::ScriptSig,
        &mut trace,
    ) {
        return script_error_result(
            &e,
            ScriptPhase::ScriptSig,
            &trace,
            p2sh_detected,
            bip16_enforced,
        );
    }

    let scriptsig_stack = stack.clone();

    if let Err(e) = execute_script(
        &script_pubkey,
        &mut stack,
        checksig_true,
        ScriptPhase::ScriptPubKey,
        &mut trace,
    ) {
        return script_error_result(
            &e,
            ScriptPhase::ScriptPubKey,
            &trace,
            p2sh_detected,
            bip16_enforced,
        );
    }
    if !stack_is_truthy(stack.last()) {
        return reason_result(
            "script failed: false top stack",
            ScriptPhase::ScriptPubKey,
            &trace,
            p2sh_detected,
            bip16_enforced,
            false,
        );
    }

    if p2sh_detected && bip16_enforced {
        let pushes = match decode_push_only_script(&input.script_sig) {
            Ok(p) if !p.is_empty() => p,
            _ => {
                return reason_result(
                    "p2sh missing redeemscript",
                    ScriptPhase::RedeemScript,
                    &trace,
                    p2sh_detected,
                    bip16_enforced,
                    false,
                );
            }
        };

        let redeem_script = match pushes.last() {
            Some(v) => v.clone(),
            None => {
                return reason_result(
                    "p2sh missing redeemscript",
                    ScriptPhase::RedeemScript,
                    &trace,
                    p2sh_detected,
                    bip16_enforced,
                    false,
                );
            }
        };

        let mut redeem_stack = scriptsig_stack;
        if redeem_stack.pop().is_none() {
            return reason_result(
                "p2sh missing redeemscript",
                ScriptPhase::RedeemScript,
                &trace,
                p2sh_detected,
                bip16_enforced,
                false,
            );
        }

        let mut finddelete = analyze_findanddelete_hook(tc, &tx, &redeem_script, &pushes);
        if let Some(info) = &finddelete {
            trace.push(format!(
                "{}:findanddelete:r{}:s{}:tag{}",
                ScriptPhase::RedeemScript.as_str(),
                info.removed_total,
                info.signature_count,
                &info.sighash_context_tag[..8]
            ));
        }

        if tc
            .metadata
            .get("dummygrind_hook")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        {
            return run_p2sh_dummygrind_slice(
                tc,
                &tx,
                &trace,
                p2sh_detected,
                bip16_enforced,
                &pushes,
                &redeem_script,
            );
        }

        if let Err(e) = execute_script(
            &redeem_script,
            &mut redeem_stack,
            checksig_true,
            ScriptPhase::RedeemScript,
            &mut trace,
        ) {
            return with_findanddelete_details(
                script_error_result(
                    &e,
                    ScriptPhase::RedeemScript,
                    &trace,
                    p2sh_detected,
                    bip16_enforced,
                ),
                finddelete.take(),
            );
        }

        if !stack_is_truthy(redeem_stack.last()) {
            return with_findanddelete_details(
                reason_result(
                    "script failed: false top stack",
                    ScriptPhase::RedeemScript,
                    &trace,
                    p2sh_detected,
                    bip16_enforced,
                    false,
                ),
                finddelete.take(),
            );
        }

        return with_findanddelete_details(
            reason_result(
                "",
                ScriptPhase::RedeemScript,
                &trace,
                p2sh_detected,
                bip16_enforced,
                true,
            ),
            finddelete.take(),
        );
    }

    reason_result(
        "",
        ScriptPhase::ScriptPubKey,
        &trace,
        p2sh_detected,
        bip16_enforced,
        true,
    )
}

fn run_p2sh_dummygrind_slice(
    tc: &TestCase,
    tx: &Transaction,
    trace: &[String],
    p2sh_detected: bool,
    bip16_enforced: bool,
    pushes: &[Vec<u8>],
    redeem_script: &[u8],
) -> ExecResult {
    let checksig_true = tc
        .metadata
        .get("checksighook")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut result = if checksig_true {
        reason_result(
            "",
            ScriptPhase::RedeemScript,
            trace,
            p2sh_detected,
            bip16_enforced,
            true,
        )
    } else {
        reason_result(
            "script failed: checksighook-false-multisig",
            ScriptPhase::RedeemScript,
            trace,
            p2sh_detected,
            bip16_enforced,
            false,
        )
    };
    let dummy = pushes.first().cloned().unwrap_or_default();
    let input_index = parse_u32_metadata(tc, "input_index").unwrap_or(0) as usize;
    let sighash_type = parse_u32_metadata(tc, "sighash_type").unwrap_or(1);
    if let Ok(digest) = compute_legacy_sighash(tx, input_index, redeem_script, sighash_type) {
        result.details.insert(
            "sighash_digest_hex".to_string(),
            hex::encode(digest.digest_bytes),
        );
        result.details.insert(
            "sighash_single_bug".to_string(),
            digest.single_bug.to_string(),
        );
    }
    result.details.insert(
        "sighash_type".to_string(),
        format!("0x{:02x}", sighash_type),
    );
    result
        .details
        .insert("dummygrind_hook".to_string(), "true".to_string());
    result
        .details
        .insert("dummy_len".to_string(), dummy.len().to_string());
    result
        .details
        .insert("dummy_affects_sighash".to_string(), "false".to_string());
    result.details.insert(
        "txid_hex".to_string(),
        txid_hex_from_tx_hex(&tc.tx_hex).unwrap_or_default(),
    );
    result
}

#[derive(Debug, Clone)]
struct FindAndDeleteInfo {
    signature_count: usize,
    removed_total: usize,
    scriptcode_sha256_hex: String,
    codeseparator_pos: i32,
    sighash_type: u32,
    sighash_context_tag: String,
    sighash_digest_hex: String,
    sighash_single_bug: bool,
}

fn analyze_findanddelete_hook(
    tc: &TestCase,
    tx: &Transaction,
    redeem_script: &[u8],
    pushes: &[Vec<u8>],
) -> Option<FindAndDeleteInfo> {
    let enabled = tc
        .metadata
        .get("findanddelete_hook")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !enabled || !redeem_script.contains(&0xae) {
        return None;
    }
    if pushes.is_empty() {
        return None;
    }
    let sigs: Vec<Vec<u8>> = pushes
        .iter()
        .take(pushes.len().saturating_sub(1))
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    let (removed_total, scriptcode) = apply_find_and_delete(redeem_script, &sigs);
    let scriptcode_sha256_hex = hex::encode(Sha256::digest(&scriptcode));
    let codeseparator_pos = parse_i32_metadata(tc, "codeseparator_pos").unwrap_or(-1);
    let sighash_type = parse_u32_metadata(tc, "sighash_type").unwrap_or(1);
    let scriptcode_for_sighash = apply_modeled_codeseparator(&scriptcode, codeseparator_pos);
    let mut tag_material = scriptcode.clone();
    tag_material.extend_from_slice(&codeseparator_pos.to_le_bytes());
    tag_material.extend_from_slice(&sighash_type.to_le_bytes());
    let sighash_context_tag = hex::encode(Sha256::digest(&tag_material));
    let input_index = parse_u32_metadata(tc, "input_index").unwrap_or(0) as usize;
    let legacy =
        compute_legacy_sighash(tx, input_index, &scriptcode_for_sighash, sighash_type).ok()?;
    Some(FindAndDeleteInfo {
        signature_count: sigs.len(),
        removed_total,
        scriptcode_sha256_hex,
        codeseparator_pos,
        sighash_type,
        sighash_context_tag,
        sighash_digest_hex: hex::encode(legacy.digest_bytes),
        sighash_single_bug: legacy.single_bug,
    })
}

fn apply_find_and_delete(script: &[u8], signatures: &[Vec<u8>]) -> (usize, Vec<u8>) {
    let mut out = script.to_vec();
    let mut removed_total = 0usize;
    for sig in signatures {
        if sig.is_empty() {
            continue;
        }
        while let Some(pos) = find_subslice(&out, sig) {
            let end = pos + sig.len();
            out.drain(pos..end);
            removed_total += 1;
        }
    }
    (removed_total, out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn apply_modeled_codeseparator(scriptcode: &[u8], codeseparator_pos: i32) -> Vec<u8> {
    if codeseparator_pos < 0 {
        return scriptcode.to_vec();
    }
    let pos = codeseparator_pos as usize;
    if pos.saturating_add(1) >= scriptcode.len() {
        return Vec::new();
    }
    scriptcode[pos + 1..].to_vec()
}

fn with_findanddelete_details(
    mut result: ExecResult,
    info: Option<FindAndDeleteInfo>,
) -> ExecResult {
    if let Some(info) = info {
        result
            .details
            .insert("findanddelete_hook".to_string(), "true".to_string());
        result.details.insert(
            "findanddelete_signature_count".to_string(),
            info.signature_count.to_string(),
        );
        result.details.insert(
            "findanddelete_removed_total".to_string(),
            info.removed_total.to_string(),
        );
        result.details.insert(
            "findanddelete_scriptcode_sha256".to_string(),
            info.scriptcode_sha256_hex,
        );
        result.details.insert(
            "findanddelete_codeseparator_pos".to_string(),
            info.codeseparator_pos.to_string(),
        );
        result.details.insert(
            "findanddelete_sighash_type".to_string(),
            info.sighash_type.to_string(),
        );
        result
            .details
            .insert("sighash_context_tag".to_string(), info.sighash_context_tag);
        result
            .details
            .insert("sighash_digest_hex".to_string(), info.sighash_digest_hex);
        result.details.insert(
            "sighash_single_bug".to_string(),
            info.sighash_single_bug.to_string(),
        );
    }
    result
}

fn parse_i32_metadata(tc: &TestCase, key: &str) -> Option<i32> {
    let raw = tc.metadata.get(key)?;
    raw.parse::<i32>().ok()
}

fn parse_u32_metadata(tc: &TestCase, key: &str) -> Option<u32> {
    let raw = tc.metadata.get(key)?;
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if raw.len() == 2 {
        if let Ok(v) = u32::from_str_radix(raw, 16) {
            return Some(v);
        }
    }
    raw.parse::<u32>().ok()
}

fn run_txhex_p2wpkh_slice(tc: &TestCase) -> ExecResult {
    let tx = match parse_transaction(&tc.tx_hex) {
        Ok(v) => v,
        Err(_) => return ExecResult::err("invalid tx encoding"),
    };
    if tx.inputs.len() != 1 {
        return ExecResult::err("unsupported: exactly one input required");
    }
    let input = &tx.inputs[0];
    match env::var("JB_FUNDING_OUTPOINT") {
        Ok(target) => {
            if format!("{}:{}", input.prevout.txid_hex, input.prevout.vout) != target {
                return ExecResult::err("wrong prevout (not harness funding outpoint)");
            }
        }
        Err(_) => {}
    }

    let witness = match &input.witness {
        Some(w) => w,
        None => return ExecResult::err("witness invalid stack"),
    };
    if witness.items.len() != 2 {
        let mut r = ExecResult::err("witness invalid stack");
        r.details.insert("segwit".to_string(), "true".to_string());
        r.details
            .insert("witness_items".to_string(), witness.items.len().to_string());
        r.details
            .insert("script_phase".to_string(), "witness".to_string());
        return r;
    }
    let program = match resolve_p2wpkh_program(tc) {
        Some(p) => p,
        None => return ExecResult::err("missing p2wpkh witness program"),
    };
    let signature = witness.items[0].clone();
    let pubkey = witness.items[1].clone();
    let pubkey_hash = hash160(&pubkey);
    if pubkey_hash != program {
        let mut r = ExecResult::err("witness program mismatch");
        r.details.insert("segwit".to_string(), "true".to_string());
        r.details
            .insert("witness_items".to_string(), "2".to_string());
        r.details
            .insert("script_phase".to_string(), "witness".to_string());
        return r;
    }
    let script_code = build_p2wpkh_script_code(&program);

    let mut stack = vec![signature, pubkey];
    let checksig_true = tc
        .metadata
        .get("checksighook")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut trace = Vec::new();

    let exec = execute_script(
        &script_code,
        &mut stack,
        checksig_true,
        ScriptPhase::ScriptPubKey,
        &mut trace,
    );
    match exec {
        Ok(()) => {
            if stack_is_truthy(stack.last()) {
                let mut result = ExecResult::ok();
                result
                    .details
                    .insert("validation".to_string(), "script-slice-p2wpkh".to_string());
                result
                    .details
                    .insert("checksighook".to_string(), checksig_true.to_string());
                result
                    .details
                    .insert("segwit".to_string(), "true".to_string());
                result
                    .details
                    .insert("witness_items".to_string(), "2".to_string());
                result
                    .details
                    .insert("script_phase".to_string(), "witness".to_string());
                result.details.insert(
                    "script_trace".to_string(),
                    trace
                        .last()
                        .cloned()
                        .unwrap_or_else(|| "<none>".to_string()),
                );
                result
            } else {
                ExecResult::err("script failed: false top stack")
            }
        }
        Err(e) => {
            let mut result = ExecResult::err(format!("script failed: {}", e.reason));
            result.details.insert(
                "script_phase".to_string(),
                ScriptPhase::ScriptPubKey.as_str().to_string(),
            );
            result
                .details
                .insert("script_trace".to_string(), trace.join("|"));
            result
        }
    }
}

fn run_txhex_legacy_sighash_slice(tc: &TestCase) -> ExecResult {
    let tx = match parse_transaction(&tc.tx_hex) {
        Ok(v) => v,
        Err(_) => return ExecResult::err("invalid tx encoding"),
    };
    let input_index = parse_u32_metadata(tc, "input_index").unwrap_or(0) as usize;
    let script_code_hex = match tc.metadata.get("script_code_hex") {
        Some(v) => v,
        None => return ExecResult::err("missing script_code_hex"),
    };
    let script_code = match hex::decode(script_code_hex) {
        Ok(v) => v,
        Err(_) => return ExecResult::err("invalid script_code_hex"),
    };
    let sighash_type = parse_u32_metadata(tc, "sighash_type").unwrap_or(1);
    let digest = match compute_legacy_sighash(&tx, input_index, &script_code, sighash_type) {
        Ok(v) => v,
        Err(e) => return ExecResult::err(e),
    };

    let mut result = ExecResult::ok();
    result
        .details
        .insert("validation".to_string(), "legacy-sighash".to_string());
    result.details.insert(
        "sighash_digest_hex".to_string(),
        hex::encode(digest.digest_bytes),
    );
    result.details.insert(
        "sighash_type".to_string(),
        format!("0x{:02x}", sighash_type),
    );
    result
        .details
        .insert("input_index".to_string(), input_index.to_string());
    result.details.insert(
        "sighash_single_bug".to_string(),
        digest.single_bug.to_string(),
    );
    result
}

struct LegacySighashDigest {
    digest_bytes: [u8; 32],
    single_bug: bool,
}

fn compute_legacy_sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    sighash_type: u32,
) -> Result<LegacySighashDigest, String> {
    if tx.has_witness {
        return Err("legacy_sighash requires non-segwit tx".to_string());
    }
    if input_index >= tx.inputs.len() {
        return Err("input_index out of range".to_string());
    }

    let anyonecanpay = (sighash_type & 0x80) != 0;
    let base_type = sighash_type & 0x1f;
    if base_type == 0x03 && input_index >= tx.outputs.len() {
        let mut one = [0u8; 32];
        one[0] = 1;
        return Ok(LegacySighashDigest {
            digest_bytes: one,
            single_bug: true,
        });
    }

    let mut ser = Vec::new();
    ser.extend_from_slice(&tx.version.to_le_bytes());

    if anyonecanpay {
        ser.extend_from_slice(&encode_varint_shadow(1));
        serialize_legacy_input_for_sighash(
            &mut ser,
            &tx.inputs[input_index],
            script_code,
            tx.inputs[input_index].sequence,
        );
    } else {
        ser.extend_from_slice(&encode_varint_shadow(tx.inputs.len() as u64));
        for (idx, input) in tx.inputs.iter().enumerate() {
            let script = if idx == input_index { script_code } else { &[] };
            let mut sequence = input.sequence;
            if idx != input_index && (base_type == 0x02 || base_type == 0x03) {
                sequence = 0;
            }
            serialize_legacy_input_for_sighash(&mut ser, input, script, sequence);
        }
    }

    match base_type {
        0x02 => ser.extend_from_slice(&encode_varint_shadow(0)),
        0x03 => {
            ser.extend_from_slice(&encode_varint_shadow((input_index + 1) as u64));
            for _idx in 0..input_index {
                ser.extend_from_slice(&u64::MAX.to_le_bytes());
                ser.extend_from_slice(&encode_varint_shadow(0));
            }
            let out = &tx.outputs[input_index];
            serialize_legacy_output(&mut ser, out);
        }
        _ => {
            ser.extend_from_slice(&encode_varint_shadow(tx.outputs.len() as u64));
            for out in &tx.outputs {
                serialize_legacy_output(&mut ser, out);
            }
        }
    }

    ser.extend_from_slice(&tx.locktime.to_le_bytes());
    ser.extend_from_slice(&sighash_type.to_le_bytes());
    let first = Sha256::digest(&ser);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    Ok(LegacySighashDigest {
        digest_bytes: out,
        single_bug: false,
    })
}

fn serialize_legacy_input_for_sighash(
    out: &mut Vec<u8>,
    input: &TxIn,
    script_code: &[u8],
    sequence: u32,
) {
    let mut txid = hex::decode(&input.prevout.txid_hex).unwrap_or_default();
    txid.reverse();
    out.extend_from_slice(&txid);
    out.extend_from_slice(&input.prevout.vout.to_le_bytes());
    out.extend_from_slice(&encode_varint_shadow(script_code.len() as u64));
    out.extend_from_slice(script_code);
    out.extend_from_slice(&sequence.to_le_bytes());
}

fn serialize_legacy_output(out: &mut Vec<u8>, txout: &TxOut) {
    out.extend_from_slice(&txout.value_sats.to_le_bytes());
    out.extend_from_slice(&encode_varint_shadow(txout.script_pubkey.len() as u64));
    out.extend_from_slice(&txout.script_pubkey);
}

fn encode_varint_shadow(n: u64) -> Vec<u8> {
    if n <= 0xfc {
        vec![n as u8]
    } else if n <= 0xffff {
        let mut out = vec![0xfd];
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out
    } else if n <= 0xffff_ffff {
        let mut out = vec![0xfe];
        out.extend_from_slice(&(n as u32).to_le_bytes());
        out
    } else {
        let mut out = vec![0xff];
        out.extend_from_slice(&n.to_le_bytes());
        out
    }
}

fn txid_hex_from_tx_hex(tx_hex: &str) -> Option<String> {
    let bytes = hex::decode(tx_hex).ok()?;
    let first = Sha256::digest(&bytes);
    let second = Sha256::digest(first);
    let mut rev = second.to_vec();
    rev.reverse();
    Some(hex::encode(rev))
}

fn resolve_p2wpkh_program(tc: &TestCase) -> Option<[u8; 20]> {
    let spk_hex = tc.metadata.get("script_pubkey_hex")?;
    let spk = hex::decode(spk_hex).ok()?;
    if spk.len() != 22 || spk[0] != 0x00 || spk[1] != 0x14 {
        return None;
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&spk[2..22]);
    Some(out)
}

fn resolve_script_pubkey(tc: &TestCase, tx: &Transaction) -> Option<Vec<u8>> {
    if let Some(spk_hex) = tc.metadata.get("script_pubkey_hex") {
        if let Ok(v) = hex::decode(spk_hex) {
            return Some(v);
        }
    }
    tx.outputs.first().map(|o| o.script_pubkey.clone())
}

fn is_p2sh_scriptpubkey(script: &[u8]) -> bool {
    script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87
}

fn decode_push_only_script(script: &[u8]) -> Result<Vec<Vec<u8>>, ScriptExecError> {
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < script.len() {
        let opcode = script[i];
        i += 1;
        match opcode {
            0x00 => out.push(Vec::new()),
            0x01..=0x4b => {
                let n = opcode as usize;
                if script.len() - i < n {
                    return Err(script_err("malformed pushdata length", "0x00", 0));
                }
                out.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4c => {
                if script.len() - i < 1 {
                    return Err(script_err("malformed pushdata1 header", "0x4c", 0));
                }
                let n = script[i] as usize;
                i += 1;
                if script.len() - i < n {
                    return Err(script_err("malformed pushdata1 length", "0x4c", 0));
                }
                out.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4d => {
                if script.len() - i < 2 {
                    return Err(script_err("malformed pushdata2 header", "0x4d", 0));
                }
                let n = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i += 2;
                if script.len() - i < n {
                    return Err(script_err("malformed pushdata2 length", "0x4d", 0));
                }
                out.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4e => {
                if script.len() - i < 4 {
                    return Err(script_err("malformed pushdata4 header", "0x4e", 0));
                }
                let n = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i += 4;
                if script.len() - i < n {
                    return Err(script_err("malformed pushdata4 length", "0x4e", 0));
                }
                out.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4f => out.push(vec![0x81]),
            0x51..=0x60 => out.push(vec![opcode - 0x50]),
            _ => return Err(script_err("non-push opcode in scriptsig", "0xff", 0)),
        }
    }
    Ok(out)
}

fn build_p2wpkh_script_code(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.push(0x76);
    s.push(0xa9);
    s.push(0x14);
    s.extend_from_slice(pubkey_hash);
    s.push(0x88);
    s.push(0xac);
    s
}

/// Bitcoin Core `CastToBool`: empty, all-zero, and negative-zero (`0x00* 0x80`) are false.
fn stack_is_truthy(top: Option<&Vec<u8>>) -> bool {
    let Some(v) = top else {
        return false;
    };
    for (idx, &b) in v.iter().enumerate() {
        if b != 0 {
            if idx == v.len() - 1 && b == 0x80 {
                return false;
            }
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy)]
enum ScriptPhase {
    ScriptSig,
    ScriptPubKey,
    RedeemScript,
}

impl ScriptPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::ScriptSig => "scriptsig",
            Self::ScriptPubKey => "scriptpubkey",
            Self::RedeemScript => "redeemscript",
        }
    }
}

#[derive(Debug)]
struct ScriptExecError {
    reason: String,
    last_opcode: String,
    stack_depth: usize,
}

fn execute_script(
    script: &[u8],
    stack: &mut Vec<Vec<u8>>,
    checksig_true: bool,
    phase: ScriptPhase,
    trace: &mut Vec<String>,
) -> Result<(), ScriptExecError> {
    let mut i = 0usize;
    let mut last_opcode: String;
    let mut stack_bytes: usize = stack.iter().map(Vec::len).sum();
    while i < script.len() {
        let opcode = script[i];
        i += 1;
        last_opcode = format!("0x{opcode:02x}");
        trace.push(format!(
            "{}:{}:d{}",
            phase.as_str(),
            last_opcode,
            stack.len()
        ));
        match opcode {
            0x00 => stack.push(Vec::new()),
            0x01..=0x4b => {
                let n = opcode as usize;
                if script.len() - i < n {
                    return Err(script_err(
                        "malformed pushdata length",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                stack_bytes = stack_bytes.saturating_add(n);
                stack.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4c => {
                if script.len() - i < 1 {
                    return Err(script_err(
                        "malformed pushdata1 header",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                let n = script[i] as usize;
                i += 1;
                if script.len() - i < n {
                    return Err(script_err(
                        "malformed pushdata1 length",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                stack_bytes = stack_bytes.saturating_add(n);
                stack.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4d => {
                if script.len() - i < 2 {
                    return Err(script_err(
                        "malformed pushdata2 header",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                let n = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i += 2;
                if script.len() - i < n {
                    return Err(script_err(
                        "malformed pushdata2 length",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                stack_bytes = stack_bytes.saturating_add(n);
                stack.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4e => {
                if script.len() - i < 4 {
                    return Err(script_err(
                        "malformed pushdata4 header",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                let n = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i += 4;
                if script.len() - i < n {
                    return Err(script_err(
                        "malformed pushdata4 length",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                stack_bytes = stack_bytes.saturating_add(n);
                stack.push(script[i..i + n].to_vec());
                i += n;
            }
            0x4f => {
                stack_bytes = stack_bytes.saturating_add(1);
                stack.push(vec![0x81]);
            }
            0x51..=0x60 => {
                let n = opcode - 0x50;
                stack_bytes = stack_bytes.saturating_add(1);
                stack.push(vec![n]);
            }
            0x69 => {
                let top = stack.pop().ok_or_else(|| {
                    script_err("stack underflow on OP_VERIFY", &last_opcode, stack.len())
                })?;
                stack_bytes = stack_bytes.saturating_sub(top.len());
                if !stack_is_truthy(Some(&top)) {
                    return Err(script_err("verify false", &last_opcode, stack.len()));
                }
            }
            0x6a => return Err(script_err("op_return", &last_opcode, stack.len())),
            0x75 => {
                let top = stack.pop().ok_or_else(|| {
                    script_err("stack underflow on OP_DROP", &last_opcode, stack.len())
                })?;
                stack_bytes = stack_bytes.saturating_sub(top.len());
            }
            0x76 => {
                let top = stack.last().cloned().ok_or_else(|| {
                    script_err("stack underflow on OP_DUP", &last_opcode, stack.len())
                })?;
                if stack_bytes.saturating_add(top.len()) > MAX_TOTAL_STACK_BYTES {
                    return Err(script_err(
                        "stack memory limit exceeded",
                        &last_opcode,
                        stack.len(),
                    ));
                }
                stack_bytes = stack_bytes.saturating_add(top.len());
                stack.push(top);
            }
            0x82 => {
                let top = stack.last().ok_or_else(|| {
                    script_err("stack underflow on OP_SIZE", &last_opcode, stack.len())
                })?;
                let n = top.len();
                if n <= 252 {
                    stack_bytes = stack_bytes.saturating_add(1);
                    stack.push(vec![n as u8]);
                } else {
                    return Err(script_err(
                        "unsupported size >252",
                        &last_opcode,
                        stack.len(),
                    ));
                }
            }
            0x87 => {
                let a = stack.pop().ok_or_else(|| {
                    script_err("stack underflow on OP_EQUAL", &last_opcode, stack.len())
                })?;
                let b = stack.pop().ok_or_else(|| {
                    script_err("stack underflow on OP_EQUAL", &last_opcode, stack.len())
                })?;
                stack_bytes = stack_bytes.saturating_sub(a.len() + b.len());
                if a == b {
                    stack_bytes = stack_bytes.saturating_add(1);
                    stack.push(vec![1]);
                } else {
                    stack.push(Vec::new());
                }
            }
            0x88 => {
                let a = stack.pop().ok_or_else(|| {
                    script_err(
                        "stack underflow on OP_EQUALVERIFY",
                        &last_opcode,
                        stack.len(),
                    )
                })?;
                let b = stack.pop().ok_or_else(|| {
                    script_err(
                        "stack underflow on OP_EQUALVERIFY",
                        &last_opcode,
                        stack.len(),
                    )
                })?;
                stack_bytes = stack_bytes.saturating_sub(a.len() + b.len());
                if a != b {
                    return Err(script_err(
                        "equalverify mismatch",
                        &last_opcode,
                        stack.len(),
                    ));
                }
            }
            0xa9 => {
                let v = stack.pop().ok_or_else(|| {
                    script_err("stack underflow on OP_HASH160", &last_opcode, stack.len())
                })?;
                stack_bytes = stack_bytes.saturating_sub(v.len()).saturating_add(20);
                stack.push(hash160(&v).to_vec());
            }
            0xac => {
                let pubkey = stack.pop().ok_or_else(|| {
                    script_err("stack underflow on OP_CHECKSIG", &last_opcode, stack.len())
                })?;
                let sig = stack.pop().ok_or_else(|| {
                    script_err("stack underflow on OP_CHECKSIG", &last_opcode, stack.len())
                })?;
                stack_bytes = stack_bytes.saturating_sub(pubkey.len() + sig.len());
                if checksig_true {
                    stack_bytes = stack_bytes.saturating_add(1);
                    stack.push(vec![1]);
                } else {
                    return Err(script_err("checksighook-false", &last_opcode, stack.len()));
                }
            }
            0xae => {
                let n_keys = stack.pop().ok_or_else(|| {
                    script_err(
                        "stack underflow on OP_CHECKMULTISIG",
                        &last_opcode,
                        stack.len(),
                    )
                })?;
                stack_bytes = stack_bytes.saturating_sub(n_keys.len());
                if checksig_true {
                    stack_bytes = stack_bytes.saturating_add(1);
                    stack.push(vec![1]);
                } else {
                    return Err(script_err(
                        "checksighook-false-multisig",
                        &last_opcode,
                        stack.len(),
                    ));
                }
            }
            _ => return Err(script_err("unsupported opcode", &last_opcode, stack.len())),
        }
        if stack.len() > MAX_STACK_ITEMS || stack_bytes > MAX_TOTAL_STACK_BYTES {
            return Err(script_err(
                "stack limit exceeded",
                &last_opcode,
                stack.len(),
            ));
        }
    }
    Ok(())
}

fn reason_result(
    reason: &str,
    phase: ScriptPhase,
    trace: &[String],
    p2sh_detected: bool,
    bip16_enforced: bool,
    ok: bool,
) -> ExecResult {
    let mut result = if ok {
        ExecResult::ok()
    } else {
        ExecResult::err(reason)
    };
    result
        .details
        .insert("script_phase".to_string(), phase.as_str().to_string());
    result
        .details
        .insert("p2sh_detected".to_string(), p2sh_detected.to_string());
    result
        .details
        .insert("bip16_enforced".to_string(), bip16_enforced.to_string());
    result
        .details
        .insert("script_trace".to_string(), trace.join("|"));
    result
}

fn script_error_result(
    e: &ScriptExecError,
    phase: ScriptPhase,
    trace: &[String],
    p2sh_detected: bool,
    bip16_enforced: bool,
) -> ExecResult {
    let mut result = ExecResult::err(format!("script failed: {}", e.reason));
    result
        .details
        .insert("script_phase".to_string(), phase.as_str().to_string());
    result
        .details
        .insert("p2sh_detected".to_string(), p2sh_detected.to_string());
    result
        .details
        .insert("bip16_enforced".to_string(), bip16_enforced.to_string());
    result.details.insert(
        "script_trace".to_string(),
        if trace.is_empty() {
            format!("{}:{}:d{}", phase.as_str(), e.last_opcode, e.stack_depth)
        } else {
            trace.join("|")
        },
    );
    result
}

fn script_err(reason: &str, last_opcode: &str, stack_depth: usize) -> ScriptExecError {
    ScriptExecError {
        reason: reason.to_string(),
        last_opcode: last_opcode.to_string(),
        stack_depth,
    }
}

fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let ripe = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripe);
    out
}

#[derive(Debug, Clone)]
struct Transaction {
    version: u32,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    locktime: u32,
    has_witness: bool,
}

#[derive(Debug, Clone)]
struct TxIn {
    prevout: Prevout,
    script_sig: Vec<u8>,
    sequence: u32,
    witness: Option<Witness>,
}

#[derive(Debug, Clone)]
struct TxOut {
    value_sats: u64,
    script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Prevout {
    txid_hex: String,
    vout: u32,
}

#[derive(Debug, Clone)]
struct Witness {
    items: Vec<Vec<u8>>,
}

fn parse_transaction(tx_hex: &str) -> Result<Transaction, ()> {
    let bytes = hex::decode(tx_hex).map_err(|_| ())?;
    if bytes.len() < 10 {
        return Err(());
    }
    let mut i = 0usize;
    let version = read_u32_le(&bytes, &mut i).ok_or(())?;
    let has_witness = bytes.get(i) == Some(&0x00) && bytes.get(i + 1) == Some(&0x01);
    if has_witness {
        i = advance(&bytes, i, 2)?;
    }

    let vin_count = read_varint(&bytes, &mut i)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(())?;
    if vin_count > (bytes.len() - i) / 41 {
        return Err(());
    }
    let mut inputs = Vec::with_capacity(vin_count);
    for _ in 0..vin_count {
        let txid_le = read_bytes(&bytes, &mut i, 32).ok_or(())?;
        let txid_hex: String = txid_le.iter().rev().map(|b| format!("{:02x}", b)).collect();
        let vout = read_u32_le(&bytes, &mut i).ok_or(())?;
        let script_len = read_varint(&bytes, &mut i)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(())?;
        let script_sig = read_bytes(&bytes, &mut i, script_len).ok_or(())?.to_vec();
        let sequence = read_u32_le(&bytes, &mut i).ok_or(())?;
        inputs.push(TxIn {
            prevout: Prevout { txid_hex, vout },
            script_sig,
            sequence,
            witness: None,
        });
    }

    let vout_count = read_varint(&bytes, &mut i)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(())?;
    if vout_count > (bytes.len() - i) / 9 {
        return Err(());
    }
    let mut outputs = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        let value_sats = read_u64_le(&bytes, &mut i).ok_or(())?;
        let spk_len = read_varint(&bytes, &mut i)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(())?;
        let script_pubkey = read_bytes(&bytes, &mut i, spk_len).ok_or(())?.to_vec();
        outputs.push(TxOut {
            value_sats,
            script_pubkey,
        });
    }

    if has_witness {
        for input in &mut inputs {
            let item_count = read_varint(&bytes, &mut i)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(())?;
            if item_count > bytes.len() - i {
                return Err(());
            }
            let mut items = Vec::with_capacity(item_count);
            for _ in 0..item_count {
                let n = read_varint(&bytes, &mut i)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or(())?;
                let item = read_bytes(&bytes, &mut i, n).ok_or(())?.to_vec();
                items.push(item);
            }
            input.witness = Some(Witness { items });
        }
    }
    let locktime = read_u32_le(&bytes, &mut i).ok_or(())?;
    if i != bytes.len() {
        return Err(());
    }

    Ok(Transaction {
        version,
        inputs,
        outputs,
        locktime,
        has_witness,
    })
}

fn advance(bytes: &[u8], idx: usize, n: usize) -> Result<usize, ()> {
    let next = idx.checked_add(n).ok_or(())?;
    if next > bytes.len() {
        return Err(());
    }
    Ok(next)
}

fn read_bytes<'a>(bytes: &'a [u8], idx: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = idx.checked_add(n)?;
    if end > bytes.len() {
        return None;
    }
    let out = &bytes[*idx..end];
    *idx = end;
    Some(out)
}

fn read_u16_le(bytes: &[u8], idx: &mut usize) -> Option<u16> {
    let raw = read_bytes(bytes, idx, 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32_le(bytes: &[u8], idx: &mut usize) -> Option<u32> {
    let raw = read_bytes(bytes, idx, 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_u64_le(bytes: &[u8], idx: &mut usize) -> Option<u64> {
    let raw = read_bytes(bytes, idx, 8)?;
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

fn read_varint(bytes: &[u8], idx: &mut usize) -> Option<u64> {
    let first = *read_bytes(bytes, idx, 1)?.first()?;
    match first {
        0x00..=0xfc => Some(first as u64),
        0xfd => Some(read_u16_le(bytes, idx)? as u64),
        0xfe => Some(read_u32_le(bytes, idx)? as u64),
        _ => read_u64_le(bytes, idx),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ScriptPhase, TestCase, apply_find_and_delete, execute_script, hash160, run_testcase_rust,
    };
    use jb_model::{CoreTemplate, ValidationContext};
    use std::collections::BTreeMap;

    #[test]
    fn pushdata_direct_success() {
        let mut stack = Vec::new();
        let mut trace = Vec::new();
        execute_script(
            &[0x02, 0xaa, 0xbb],
            &mut stack,
            true,
            ScriptPhase::ScriptSig,
            &mut trace,
        )
        .expect("exec");
        assert_eq!(stack, vec![vec![0xaa, 0xbb]]);
    }

    #[test]
    fn pushdata_malformed_fails() {
        let mut stack = Vec::new();
        let mut trace = Vec::new();
        let err = execute_script(
            &[0x4c, 0x02, 0xaa],
            &mut stack,
            true,
            ScriptPhase::ScriptSig,
            &mut trace,
        )
        .expect_err("must fail");
        assert!(err.reason.contains("malformed pushdata1"));
    }

    #[test]
    fn dup_hash160_equalverify_success() {
        let pubkey = vec![2u8; 33];
        let h = hash160(&pubkey);
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&h);
        script.push(0x88);
        let mut stack = vec![pubkey];
        let mut trace = Vec::new();
        execute_script(
            &script,
            &mut stack,
            true,
            ScriptPhase::ScriptSig,
            &mut trace,
        )
        .expect("exec");
        assert_eq!(stack.len(), 1);
    }

    #[test]
    fn stack_underflow_detected() {
        let mut stack = Vec::new();
        let mut trace = Vec::new();
        let err = execute_script(
            &[0x76],
            &mut stack,
            true,
            ScriptPhase::ScriptSig,
            &mut trace,
        )
        .expect_err("underflow");
        assert!(err.reason.contains("stack underflow"));
    }

    #[test]
    fn p2sh_bip16_boundary_flip() {
        let tx_hex = "010000000111111111111111111111111111111111111111111111111111111111111111110000000003517500ffffffff01102700000000000017a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb8700000000";
        let mut metadata = BTreeMap::new();
        metadata.insert(
            "script_pubkey_hex".to_string(),
            "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87".to_string(),
        );

        let tc_pre = TestCase {
            id: "pre".to_string(),
            description: "pre".to_string(),
            network: "mainnet".to_string(),
            utxo_set: Vec::new(),
            tx_hex: tx_hex.to_string(),
            flags: Vec::new(),
            context: Some(ValidationContext {
                height: 173_804,
                median_time_past: None,
                block_time: None,
                epoch: Some("pre-bip16".to_string()),
            }),
            core_template: Some(CoreTemplate {
                kind: "testmempoolaccept_tx_hex".to_string(),
                spend_type: "p2sh".to_string(),
                feerate_sats_vb: None,
            }),
            metadata: metadata.clone(),
        };
        let mut tc_post = tc_pre.clone();
        tc_post.id = "post".to_string();
        tc_post.context = Some(ValidationContext {
            height: 173_805,
            median_time_past: None,
            block_time: None,
            epoch: Some("post-bip16-pre-bip34".to_string()),
        });

        let pre = run_testcase_rust(&tc_pre);
        let post = run_testcase_rust(&tc_post);
        assert!(pre.ok);
        assert!(!post.ok);
        assert_eq!(post.reason.as_deref(), Some("p2sh missing redeemscript"));
    }

    #[test]
    fn p2wpkh_witness_shape_and_program_mismatch() {
        let good = "0100000000010111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01102700000000000016001400000000000000000000000000000000000000000201012102000000000000000000000000000000000000000000000000000000000000000000000000";
        let mut pubkey = vec![0x02u8];
        pubkey.extend_from_slice(&[0u8; 32]);
        let witness_program = hex::encode(hash160(&pubkey));
        let mut tc = TestCase {
            id: "w".to_string(),
            description: "w".to_string(),
            network: "mainnet".to_string(),
            utxo_set: Vec::new(),
            tx_hex: good.to_string(),
            flags: Vec::new(),
            context: Some(ValidationContext {
                height: 700_000,
                median_time_past: None,
                block_time: None,
                epoch: Some("segwit-active".to_string()),
            }),
            core_template: Some(CoreTemplate {
                kind: "testmempoolaccept_tx_hex".to_string(),
                spend_type: "p2wpkh".to_string(),
                feerate_sats_vb: None,
            }),
            metadata: BTreeMap::from([
                ("checksighook".to_string(), "true".to_string()),
                (
                    "script_pubkey_hex".to_string(),
                    format!("0014{}", witness_program),
                ),
            ]),
        };
        let ok = run_testcase_rust(&tc);
        assert!(ok.ok);

        tc.metadata.insert(
            "script_pubkey_hex".to_string(),
            "00141111111111111111111111111111111111111111".to_string(),
        );
        let mismatch = run_testcase_rust(&tc);
        assert_eq!(mismatch.reason.as_deref(), Some("witness program mismatch"));

        tc.tx_hex = "0100000000010111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff011027000000000000160014000000000000000000000000000000000000000001010100000000".to_string();
        let bad_shape = run_testcase_rust(&tc);
        assert_eq!(bad_shape.reason.as_deref(), Some("witness invalid stack"));
    }

    #[test]
    fn findanddelete_hook_reports_removed_occurrences() {
        let redeem_script = hex::decode("01aa01aa01bb52ae").expect("redeem");
        let sigs = vec![vec![0xaa], vec![0xbb]];
        let (removed, scriptcode) = apply_find_and_delete(&redeem_script, &sigs);
        assert_eq!(removed, 3);
        assert_eq!(hex::encode(scriptcode), "01010152ae");
    }

    #[test]
    fn findanddelete_sighash_context_tag_changes_by_subset() {
        let base = "01000000011111111111111111111111111111111111111111111111111111111111111111000000000d01aa01bb0801aa01aa01bb52aeffffffff01102700000000000017a91425f71fe2e821d78bfcae8f031eb893fd5eb2177a8700000000";
        let subset = "01000000011111111111111111111111111111111111111111111111111111111111111111000000000b01aa0801aa01aa01bb52aeffffffff01102700000000000017a91425f71fe2e821d78bfcae8f031eb893fd5eb2177a8700000000";
        let mk = |id: &str, tx_hex: &str| TestCase {
            id: id.to_string(),
            description: id.to_string(),
            network: "mainnet".to_string(),
            utxo_set: Vec::new(),
            tx_hex: tx_hex.to_string(),
            flags: Vec::new(),
            context: Some(ValidationContext {
                height: 173_805,
                median_time_past: None,
                block_time: None,
                epoch: Some("post-bip16-pre-bip34".to_string()),
            }),
            core_template: Some(CoreTemplate {
                kind: "testmempoolaccept_tx_hex".to_string(),
                spend_type: "p2sh".to_string(),
                feerate_sats_vb: None,
            }),
            metadata: BTreeMap::from([
                ("checksighook".to_string(), "false".to_string()),
                ("findanddelete_hook".to_string(), "true".to_string()),
                (
                    "script_pubkey_hex".to_string(),
                    "a91425f71fe2e821d78bfcae8f031eb893fd5eb2177a87".to_string(),
                ),
            ]),
        };
        let a = run_testcase_rust(&mk("a", base));
        let b = run_testcase_rust(&mk("b", subset));
        let ta = a
            .details
            .get("sighash_context_tag")
            .cloned()
            .expect("tag a");
        let tb = b
            .details
            .get("sighash_context_tag")
            .cloned()
            .expect("tag b");
        assert_ne!(ta, tb);
    }

    #[test]
    fn legacy_sighash_single_bug_returns_constant_one() {
        let tx_hex = "010000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220100000000ffffffff0110270000000000001976a914000000000000000000000000000000000000000088ac00000000";
        let tc = TestCase {
            id: "s".to_string(),
            description: "s".to_string(),
            network: "mainnet".to_string(),
            utxo_set: Vec::new(),
            tx_hex: tx_hex.to_string(),
            flags: Vec::new(),
            context: Some(ValidationContext {
                height: 133_000,
                median_time_past: None,
                block_time: None,
                epoch: Some("pre-bip16".to_string()),
            }),
            core_template: Some(CoreTemplate {
                kind: "testmempoolaccept_tx_hex".to_string(),
                spend_type: "legacy_sighash".to_string(),
                feerate_sats_vb: None,
            }),
            metadata: BTreeMap::from([
                ("input_index".to_string(), "1".to_string()),
                ("sighash_type".to_string(), "0x03".to_string()),
                (
                    "script_code_hex".to_string(),
                    "76a914000000000000000000000000000000000000000088ac".to_string(),
                ),
            ]),
        };
        let out = run_testcase_rust(&tc);
        assert_eq!(
            out.details.get("sighash_digest_hex").map(String::as_str),
            Some("0100000000000000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(
            out.details.get("sighash_single_bug").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn stack_truthiness_treats_negative_zero_as_false() {
        assert!(!super::stack_is_truthy(None));
        assert!(!super::stack_is_truthy(Some(&vec![])));
        assert!(!super::stack_is_truthy(Some(&vec![0x00])));
        assert!(!super::stack_is_truthy(Some(&vec![0x80])));
        assert!(!super::stack_is_truthy(Some(&vec![0x00, 0x80])));
        assert!(super::stack_is_truthy(Some(&vec![0x80, 0x00])));
        assert!(super::stack_is_truthy(Some(&vec![0x01])));
        // OP_PUSH1 0x80 OP_VERIFY must fail in Bitcoin Script.
        let mut stack = Vec::new();
        let mut trace = Vec::new();
        let err = execute_script(
            &[0x01, 0x80, 0x69],
            &mut stack,
            true,
            ScriptPhase::ScriptSig,
            &mut trace,
        )
        .expect_err("negative zero must fail OP_VERIFY");
        assert!(err.reason.contains("verify false"));
    }

    #[test]
    fn parse_transaction_and_script_reject_oom_bombs() {
        // Huge varint vin_count must return Err without OOM abort.
        assert!(super::parse_transaction("01000000ffffffffffffffffffff").is_err());

        // OP_DUP loop exceeding MAX_STACK_ITEMS must error cleanly.
        let mut script = vec![0x51]; // OP_1
        script.resize(1 + super::MAX_STACK_ITEMS + 5, 0x76); // OP_DUP
        let mut stack = Vec::new();
        let mut trace = Vec::new();
        let err = execute_script(&script, &mut stack, true, ScriptPhase::ScriptSig, &mut trace)
            .expect_err("must reject excessive stack growth");
        assert!(err.reason.contains("stack"));
    }
}
