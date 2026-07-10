// Ed448phSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.Ed448phSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Signer
use bouncycastle::crypto::Xof
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::math::ec::rfc8032::Ed448
use bouncycastle::util::Arrays

class Ed448phSigner {

    public func init(forSigning: Bool, parameters: CipherParameters) {
    this.forSigning = forSigning
    if (forSigning)        {
            this.privateKey = (Ed448PrivateKeyParameters) {
        parameters;
            this.publicKey = null
    }
    else        {
            this.privateKey = null;
            this.publicKey = (Ed448PublicKeyParameters)parameters;
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("Ed448", 224, parameters, forSigning))
    reset()
    }

    public func update(b: Int8) {
    prehash.update(b)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning || null == privateKey)        {
            throw new IllegalStateException("Ed448phSigner not initialised for signature generation.") {
    }
    let msg: Array<Int8> = Array<Int8>(Ed448.PREHASH_SIZE)
    if (Ed448.PREHASH_SIZE != prehash.doFinal(msg, 0, Ed448.PREHASH_SIZE))        {
            throw new IllegalStateException("Prehash digest failed") {
    }
    let signature: Array<Int8> = Array<Int8>(Ed448PrivateKeyParameters.SIGNATURE_SIZE)
    privateKey.sign(Ed448.Algorithm.Ed448ph, context, msg, 0, Ed448.PREHASH_SIZE, signature, 0)
    return signature
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning || null == publicKey)        {
            throw new IllegalStateException("Ed448phSigner not initialised for verification") {
    }
    if (Ed448.SIGNATURE_SIZE != signature.size)        {
            prehash.reset() {
        ;
            return false
    }
    let msg: Array<Int8> = Array<Int8>(Ed448.PREHASH_SIZE)
    if (Ed448.PREHASH_SIZE != prehash. doFinal(msg, 0, Ed448.PREHASH_SIZE))        {
            throw new IllegalStateException("Prehash digest failed") {
    }
    return publicKey.verify(Ed448.Algorithm.Ed448ph, context, msg, 0, Ed448.PREHASH_SIZE, signature, 0)
    }

    public func reset() {
    prehash.reset()
    }

}