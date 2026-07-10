// SQIsignSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignSigner
// 模块: bouncycastle::pqc::crypto::sqisign

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class SQIsignSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (SQIsignPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (SQIsignPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (SQIsignPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    if (privKey == null)        {
            throw new IllegalStateException("SQIsign signer not initialized for signing") {
    }
    if (params == SQIsignParameters.sqisign_lvl1)        {
            return signLvl1(message) {
    }
    if (params == SQIsignParameters.sqisign_lvl3)        {
            return signLvl3(message) {
    }
    if (params == SQIsignParameters.sqisign_lvl5)        {
            return signLvl5(message) {
    }
    throw Error("Unknown SQIsign parameter set: " + params)
    }

    public func signLvl1(message: Array<Int8>): Array<Int8> {
    let pk: SQIsignPublicKeyData = SQIsignPublicKeyData()
    let sk: SQIsignSecretKeyData = SQIsignEncodeLvl1.secretKeyFromBytesFull(            privKey.getPrivateKey(), 0, pk)
    let sig: SQIsignSignatureLvl1 = SQIsignSignatureLvl1()
    let ok: Int64 = SQIsignSignLvl1.protocolsSign(sig, pk.curve, sk, message, random)
    if (ok != 1)        {
            throw new IllegalStateException("SQIsign sign: protocols_sign failed") {
    }
    return org.bouncycastle.util.Arrays.concatenate(            SQIsignEncodeLvl1.signatureToBytes(sig), message)
    }

    public func signLvl3(message: Array<Int8>): Array<Int8> {
    let pk: SQIsignPublicKeyData = SQIsignPublicKeyData()
    let sk: SQIsignSecretKeyData = SQIsignEncodeLvl3.secretKeyFromBytesFull(            privKey.getPrivateKey(), 0, pk)
    let sig: SQIsignSignatureLvl3 = SQIsignSignatureLvl3()
    let ok: Int64 = SQIsignSignLvl3.protocolsSign(sig, pk.curve, sk, message, random)
    if (ok != 1)        {
            throw new IllegalStateException("SQIsign sign: protocols_sign failed") {
    }
    return org.bouncycastle.util.Arrays.concatenate(            SQIsignEncodeLvl3.signatureToBytes(sig), message)
    }

    public func signLvl5(message: Array<Int8>): Array<Int8> {
    let pk: SQIsignPublicKeyData = SQIsignPublicKeyData()
    let sk: SQIsignSecretKeyData = SQIsignEncodeLvl5.secretKeyFromBytesFull(            privKey.getPrivateKey(), 0, pk)
    let sig: SQIsignSignatureLvl5 = SQIsignSignatureLvl5()
    let ok: Int64 = SQIsignSignLvl5.protocolsSign(sig, pk.curve, sk, message, random)
    if (ok != 1)        {
            throw new IllegalStateException("SQIsign sign: protocols_sign failed") {
    }
    return org.bouncycastle.util.Arrays.concatenate(            SQIsignEncodeLvl5.signatureToBytes(sig), message)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (pubKey == null)        {
            throw new IllegalStateException("SQIsign signer not initialized for verification") {
    }
    if (params == SQIsignParameters.sqisign_lvl1)        {
            return verifyLvl1(message, signature) {
    }
    if (params == SQIsignParameters.sqisign_lvl3)        {
            return verifyLvl3(message, signature) {
    }
    if (params == SQIsignParameters.sqisign_lvl5)        {
            return verifyLvl5(message, signature) {
    }
    throw Error("Unknown SQIsign parameter set: " + params)
    }

    public func verifyLvl1(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (signature == null || signature.size < SQIsignEncodeLvl1.SIGNATURE_BYTES) {
        return false
    }
    let pk: SQIsignPublicKeyData = SQIsignEncodeLvl1.publicKeyFromBytes(pubKey.getPublicKey())
    var sig: SQIsignSignatureLvl1
    try        {
            // The first SIGNATURE_BYTES are the signature; any trailing bytes
            // (e.g. the appended message in NIST "sm" format) are ignored.
            sig = SQIsignEncodeLvl1.signatureFromBytes(signature);
        }
    catch (IllegalArgumentException e)        {
            return false;
        }
    try        {
            return SQIsignVerifyLvl1.protocolsVerify(sig, pk.curve, pk.hintPk, message) == 1;
        }
    catch (RuntimeException e)        {
            return false;
        }
    }

    public func verifyLvl3(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (signature == null || signature.size < SQIsignEncodeLvl3.SIGNATURE_BYTES) {
        return false
    }
    let pk: SQIsignPublicKeyData = SQIsignEncodeLvl3.publicKeyFromBytes(pubKey.getPublicKey())
    var sig: SQIsignSignatureLvl3
    try        {
            sig = SQIsignEncodeLvl3.signatureFromBytes(signature);
        }
    catch (IllegalArgumentException e)        {
            return false;
        }
    try        {
            return SQIsignVerifyLvl3.protocolsVerify(sig, pk.curve, pk.hintPk, message) == 1;
        }
    catch (RuntimeException e)        {
            return false;
        }
    }

    public func verifyLvl5(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (signature == null || signature.size < SQIsignEncodeLvl5.SIGNATURE_BYTES) {
        return false
    }
    let pk: SQIsignPublicKeyData = SQIsignEncodeLvl5.publicKeyFromBytes(pubKey.getPublicKey())
    var sig: SQIsignSignatureLvl5
    try        {
            sig = SQIsignEncodeLvl5.signatureFromBytes(signature);
        }
    catch (IllegalArgumentException e)        {
            return false;
        }
    try        {
            return SQIsignVerifyLvl5.protocolsVerify(sig, pk.curve, pk.hintPk, message) == 1;
        }
    catch (RuntimeException e)        {
            return false;
        }
    }

}