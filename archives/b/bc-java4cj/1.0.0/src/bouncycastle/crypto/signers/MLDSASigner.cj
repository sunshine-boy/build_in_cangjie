// MLDSASigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.MLDSASigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::mldsa::MLDSAEngine
use std::security

class MLDSASigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    let ctx: Array<Int8> = EMPTY_CONTEXT
    this.rho = this.k = this.t0 = this.t1 = this.s1 = this.s2 = null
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
            engine = MLDSAEngine.getInstance(parameters, random);

            this.rho = privKey.getRho();
            this.t0 = privKey.getT0();
            this.k = privKey.getK();
            this.s1 = privKey.getS1();
            this.s2 = privKey.getS2();

            engine.initSign(privKey.getTr(), false, ctx) {
    }
    else        {
            pubKey = (MLDSAPublicKeyParameters)param;
            privKey = null;
            random = null;

            parameters = pubKey.getParameters();
            engine = MLDSAEngine.getInstance(parameters, null);

            this.t1 = pubKey.getT1();
            this.rho = pubKey.getRho();

            engine.initVerify(rho, t1, false, ctx);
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
    let sig: Array<Int8> = engine.generateSignature(mu, msgDigest, rho, k, t0, s1, s2, rnd)
    reset()
    return sig
    }

    public func generateSignature(): Array<Int8> {
    let rnd: Array<Int8> = Array<Int8>(MLDSAEngine.RndBytes)
    if (random != null)        {
            random.nextBytes(rnd) {
    }
    let mu: Array<Int8> = engine.generateMu(msgDigest)
    let sig: Array<Int8> = engine.generateSignature(mu, msgDigest, rho, k, t0, s1, s2, rnd)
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
    let isTrue: Bool = engine.verifyInternal(signature, signature.size, msgDigest, rho, t1)
    reset()
    return isTrue
    }

    public func verifyMuSignature(mu: Array<Int8>, signature: Array<Int8>): Bool {
    if (mu.size != MLDSAEngine.CrhBytes)        {
            throw new DataLengthException("mu value must be " + MLDSAEngine.CrhBytes + " bytes") {
    }
    msgDigest.reset()
    let isTrue: Bool = engine.verifyInternalMuSignature(mu, signature, signature.size, msgDigest, rho, t1)
    reset()
    return isTrue
    }

    public func reset() {
    msgDigest = engine.getShake256Digest()
    }

    public func internalGenerateSignature(message: Array<Int8>, random: Array<Int8>): Array<Int8> {
    let engine: MLDSAEngine = MLDSAEngine.getInstance(privKey.getParameters(), this.random)
    engine.initSign(privKey.getTr(), false, null)
    return engine.signInternal(message, message.size, rho, k, t0, s1, s2, random)
    }

    public func internalVerifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    let engine: MLDSAEngine = MLDSAEngine.getInstance(pubKey.getParameters(), random)
    engine.initVerify(rho, t1, false, null)
    let msgDigest: SHAKEDigest = engine.getShake256Digest()
    msgDigest.update(message, 0, message.size)
    return engine.verifyInternal(signature, signature.size, msgDigest, rho, t1)
    }

}