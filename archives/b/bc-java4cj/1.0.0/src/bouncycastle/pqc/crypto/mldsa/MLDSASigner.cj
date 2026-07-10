// MLDSASigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
// 模块: bouncycastle::pqc::crypto::mldsa

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use std::security

class MLDSASigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    let ctx: Array<Int8> = EMPTY_CONTEXT
    if (param instanceof ParametersWithContext)        {
            ParametersWithContext withContext = (ParametersWithContext)param;
            ctx = withContext.getContext();
            param = withContext.getParameters();

            if (ctx.size > 255)
            {
                throw new IllegalArgumentException("context too long") {
        ;
            }
    }
    var parameters: MLDSAParameters
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (MLDSAPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (MLDSAPrivateKeyParameters)param;
                random = null;
            }

            parameters = privKey.getParameters();
            engine = parameters.getEngine(random);

            engine.initSign(privKey.tr, false, ctx) {
    }
    else        {
            pubKey = (MLDSAPublicKeyParameters)param;
            privKey = null;
            random = null;

            parameters = pubKey.getParameters();
            engine = parameters.getEngine(null);

            engine.initVerify(pubKey.rho, pubKey.t1, false, ctx);
        }
    if (parameters.isPreHash())        {
            throw new IllegalArgumentException("\"pure\" ml-dsa must use non pre-hash parameters") {
    }
    reset()
    }

    public func update(b: Int8) {
    msgDigest.update(b)
    }

    public func generateMu(): Array<Int8> {
    let mu: Array<Int8> = engine.generateMu(msgDigest)
    reset()
    return mu
    }

    public func generateMuSignature(mu: Array<Int8>): Array<Int8> {
    if (mu.size != MLDSAEngine.CrhBytes)        {
            throw new DataLengthException("mu value must be " + MLDSAEngine.CrhBytes + " bytes") {
    }
    let rnd: Array<Int8> = Array<Int8>(MLDSAEngine.RndBytes)
    if (random != null)        {
            random.nextBytes(rnd) {
    }
    msgDigest.reset()
    let sig: Array<Int8> = engine.generateSignature(mu, msgDigest, privKey.rho, privKey.k, privKey.t0, privKey.s1, privKey.s2, rnd)
    reset()
    return sig
    }

    public func generateSignature(): Array<Int8> {
    let rnd: Array<Int8> = Array<Int8>(MLDSAEngine.RndBytes)
    if (random != null)        {
            random.nextBytes(rnd) {
    }
    let mu: Array<Int8> = engine.generateMu(msgDigest)
    let sig: Array<Int8> = engine.generateSignature(mu, msgDigest, privKey.rho, privKey.k, privKey.t0, privKey.s1, privKey.s2, rnd)
    reset()
    return sig
    }

    public func verifyMu(mu: Array<Int8>): Bool {
    if (mu.size != MLDSAEngine.CrhBytes)        {
            throw new DataLengthException("mu value must be " + MLDSAEngine.CrhBytes + " bytes") {
    }
    let isTrue: Bool = engine.verifyInternalMu(mu)
    reset()
    return isTrue
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    let isTrue: Bool = engine.verifyInternal(signature, signature.size, msgDigest, pubKey.rho, pubKey.t1)
    reset()
    return isTrue
    }

    public func verifyMuSignature(mu: Array<Int8>, signature: Array<Int8>): Bool {
    if (mu.size != MLDSAEngine.CrhBytes)        {
            throw new DataLengthException("mu value must be " + MLDSAEngine.CrhBytes + " bytes") {
    }
    msgDigest.reset()
    let isTrue: Bool = engine.verifyInternalMuSignature(mu, signature, signature.size, msgDigest, pubKey.rho, pubKey.t1)
    reset()
    return isTrue
    }

    public func reset() {
    msgDigest = engine.getShake256Digest()
    }

    public func internalGenerateSignature(message: Array<Int8>, random: Array<Int8>): Array<Int8> {
    let engine: MLDSAEngine = privKey.getParameters().getEngine(this.random)
    engine.initSign(privKey.tr, false, null)
    return engine.signInternal(message, message.size, privKey.rho, privKey.k, privKey.t0, privKey.s1, privKey.s2, random)
    }

    public func internalVerifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    let engine: MLDSAEngine = pubKey.getParameters().getEngine(random)
    engine.initVerify(pubKey.rho, pubKey.t1, false, null)
    let msgDigest: SHAKEDigest = engine.getShake256Digest()
    msgDigest.update(message, 0, message.size)
    return engine.verifyInternal(signature, signature.size, msgDigest, pubKey.rho, pubKey.t1)
    }

}