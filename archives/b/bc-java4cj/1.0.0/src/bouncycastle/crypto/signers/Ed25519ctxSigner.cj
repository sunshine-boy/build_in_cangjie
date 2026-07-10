// Ed25519ctxSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.Ed25519ctxSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::math::ec::rfc8032::Ed25519
use bouncycastle::util::Arrays
use std::io

class Ed25519ctxSigner {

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
    buffer.write(b)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning || null == privateKey)        {
            throw new IllegalStateException("Ed25519ctxSigner not initialised for signature generation.") {
    }
    return buffer.generateSignature(privateKey, context)
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning || null == publicKey)        {
            throw new IllegalStateException("Ed25519ctxSigner not initialised for verification") {
    }
    return buffer.verifySignature(publicKey, context, signature)
    }

    public func reset() {
    buffer.reset()
    }

}