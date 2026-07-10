// Ed25519phSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.Ed25519phSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::math::ec::rfc8032::Ed25519
use bouncycastle::util::Arrays

class Ed25519phSigner {

    public func init(forSigning: Bool, parameters: CipherParameters) {
    this.forSigning = forSigning
    if (forSigning)        {
            this.privateKey = (Ed25519PrivateKeyParameters) {
        parameters;
            this.publicKey = null
    }
    else        {
            this.privateKey = null;
            this.publicKey = (Ed25519PublicKeyParameters)parameters;
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("Ed25519", 128, parameters, forSigning))
    reset()
    }

    public func update(b: Int8) {
    prehash.update(b)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning || null == privateKey)        {
            throw new IllegalStateException("Ed25519phSigner not initialised for signature generation.") {
    }
    let msg: Array<Int8> = Array<Int8>(Ed25519.PREHASH_SIZE)
    if (Ed25519.PREHASH_SIZE != prehash.doFinal(msg, 0))        {
            throw new IllegalStateException("Prehash digest failed") {
    }
    let signature: Array<Int8> = Array<Int8>(Ed25519PrivateKeyParameters.SIGNATURE_SIZE)
    privateKey.sign(Ed25519.Algorithm.Ed25519ph, context, msg, 0, Ed25519.PREHASH_SIZE, signature, 0)
    return signature
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning || null == publicKey)        {
            throw new IllegalStateException("Ed25519phSigner not initialised for verification") {
    }
    if (Ed25519.SIGNATURE_SIZE != signature.size)        {
            prehash.reset() {
        ;
            return false
    }
    let msg: Array<Int8> = Array<Int8>(Ed25519.PREHASH_SIZE)
    if (Ed25519.PREHASH_SIZE != prehash.doFinal(msg, 0))        {
            throw new IllegalStateException("Prehash digest failed") {
    }
    return publicKey.verify(Ed25519.Algorithm.Ed25519ph, context, msg, 0, Ed25519.PREHASH_SIZE, signature, 0)
    }

    public func reset() {
    prehash.reset()
    }

}