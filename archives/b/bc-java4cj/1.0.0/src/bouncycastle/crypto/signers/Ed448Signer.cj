// Ed448Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.Ed448Signer
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::rfc8032::Ed448
use bouncycastle::util::Arrays
use std::io

class Ed448Signer {

    public func init(forSigning: Bool, parameters: CipherParameters) {
    this.forSigning = forSigning
    if (parameters instanceof ParametersWithRandom)        {
            parameters = ((ParametersWithRandom)parameters).getParameters() {
    }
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
    buffer.write(b)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning || null == privateKey)        {
            throw new IllegalStateException("Ed448Signer not initialised for signature generation.") {
    }
    return buffer.generateSignature(privateKey, context)
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning || null == publicKey)        {
            throw new IllegalStateException("Ed448Signer not initialised for verification") {
    }
    return buffer.verifySignature(publicKey, context, signature)
    }

    public func reset() {
    buffer.reset()
    }

}