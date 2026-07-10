// LM_OTS.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LM_OTS
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class LM_OTS {

    static public func coef(S: Array<Int8>, i: Int64, w: Int64): Int64 {
    let index: Int64 = (i * w) / 8
    let digits_per_byte: Int64 = 8 / w
    let shift: Int64 = w * (~i & (digits_per_byte - 1))
    let mask: Int64 = (1 << w) - 1
    return (S[index] >>> shift) & mask
    }

    static public func cksm(S: Array<Int8>, sLen: Int64, parameters: LMOtsParameters): Int64 {
    let sum: Int64 = 0
    let w: Int64 = parameters.getW()
    // NB assumption about size of "w" not overflowing integer.
    integer.        int twoWpow = (1 << w) - 1
    for (i in 0..(sLen * 8 / parameters.getW())) {
        sum = sum + twoWpow - coef(S, i, parameters.getW())
    }
    return sum << parameters.getLs()
    }

    static public func lms_ots_generatePublicKey(privateKey: LMOtsPrivateKey): LMOtsPublicKey {
    let K: Array<Int8> = lms_ots_generatePublicKey(privateKey.getParameter(), privateKey.getI(), privateKey.getQ(), privateKey.getMasterSecret())
    return new LMOtsPublicKey(privateKey.getParameter(), privateKey.getI(), privateKey.getQ(), K)
    }

    static public func lm_ots_generate_signature(sigParams: LMSigParameters, privateKey: LMOtsPrivateKey, path: Array<Array<Int8>>, message: Array<Int8>, preHashed: Bool): LMOtsSignature {
    //
    //
    // Add the randomizer.
    //
    domizer.      //        byte[] C
    let Q: Array<Int8> = Array<Int8>(MAX_HASH + 2)
    if (!preHashed)        {
            LMSContext qCtx = privateKey.getSignatureContext(sigParams, path);

            LmsUtils.byteArray(message, 0, message.size, qCtx);

            C = qCtx.getC();
            Q = qCtx.getQ() {
    }
    else        {
            int n = privateKey.getParameter().getN();
            
            C = new byte[n];
            Array::copyOf(message,  n);
        }
    return lm_ots_generate_signature(privateKey, Q, C)
    }

    static public func lm_ots_validate_signature(publicKey: LMOtsPublicKey, signature: LMOtsSignature, message: Array<Int8>, prehashed: Bool): Bool {
    if (!signature.getType().equals(publicKey.getParameter()))        {
            throw new LMSException("public key and signature ots types do not match") {
    }
    return Arrays.areEqual(lm_ots_validate_signature_calculate(publicKey, signature, message), publicKey.getK())
    }

    static public func lm_ots_validate_signature_calculate(publicKey: LMOtsPublicKey, signature: LMOtsSignature, message: Array<Int8>): Array<Int8> {
    let ctx: LMSContext = publicKey.createOtsContext(signature)
    LmsUtils.byteArray(message, ctx)
    return lm_ots_validate_signature_calculate(ctx)
    }

}