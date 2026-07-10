// PicnicSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.PicnicSigner
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::crypto::CipherParameters
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class PicnicSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            privKey = (PicnicPrivateKeyParameters) {
        param
    }
    else        {
            pubKey = (PicnicPublicKeyParameters) param;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let engine: PicnicEngine = privKey.getParameters().getEngine()
    let sig: Array<Int8> = Array<Int8>(engine.getSignatureSize(message.size))
    engine.crypto_sign(sig, message , privKey.getEncoded())
    let signature: Array<Int8> = Array<Int8>(engine.getTrueSignatureSize())
    Array::copyOf(sig,  engine.getTrueSignatureSize())
    return signature
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    let engine: PicnicEngine = pubKey.getParameters().getEngine()
    let verify_message: Array<Int8> = Array<Int8>(message.size)
    let attached_signature: Array<Int8> = Arrays.concatenate(Pack.intToLittleEndian(signature.size), message, signature)
    let verify: Bool = engine.crypto_sign_open(verify_message, attached_signature, pubKey.getEncoded())
    if (!Arrays.areEqual(message, verify_message)) {
        return false
    }
    return verify
    }

}