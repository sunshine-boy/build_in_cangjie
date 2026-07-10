// DigestingMessageSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.DigestingMessageSigner
// 模块: bouncycastle::pqc::crypto

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom

class DigestingMessageSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    this.forSigning = forSigning
    var k: AsymmetricKeyParameter
    if (param instanceof ParametersWithRandom)        {
            k = (AsymmetricKeyParameter)((ParametersWithRandom)param).getParameters() {
    }
    else        {
            k = (AsymmetricKeyParameter)param;
        }
    if (forSigning && !k.isPrivate())        {
            throw new IllegalArgumentException("Signing Requires Private Key.") {
    }
    if (!forSigning && k.isPrivate())        {
            throw new IllegalArgumentException("Verification Requires Public Key.") {
    }
    reset()
    messSigner.init(forSigning, param)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning)        {
            throw new IllegalStateException("DigestingMessageSigner not initialised for signature generation.") {
    }
    let hash: Array<Int8> = Array<Int8>(messDigest.getDigestSize())
    messDigest.doFinal(hash, 0)
    return messSigner.generateSignature(hash)
    }

    public func update(b: Int8) {
    messDigest.update(b)
    }

    public func reset() {
    messDigest.reset()
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning)        {
            throw new IllegalStateException("DigestingMessageSigner not initialised for verification") {
    }
    let hash: Array<Int8> = Array<Int8>(messDigest.getDigestSize())
    messDigest.doFinal(hash, 0)
    return messSigner.verifySignature(hash, signature)
    }

}