// MessageSignerAdapter.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.MessageSignerAdapter
// 模块: bouncycastle::pqc::crypto

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Signer
use bouncycastle::util::Arrays
use std::io

class MessageSignerAdapter {

    public func init(forSigning: Bool, param: CipherParameters) {
    messageSigner.init(forSigning, param)
    }

    public func update(b: Int8) {
    buffer.write(b)
    }

    public func generateSignature(): Array<Int8> {
    return messageSigner.generateSignature(getMessage())
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    return messageSigner.verifySignature(getMessage(), signature)
    }

    public func reset() {
    buffer.reset()
    }

    public func getMessage(): Array<Int8> {
    try        {
            return buffer.toByteArray();
        }
    finally        {
            reset();
        }
    }

}