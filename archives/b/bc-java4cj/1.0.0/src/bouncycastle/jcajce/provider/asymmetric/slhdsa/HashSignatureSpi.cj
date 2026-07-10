// HashSignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.slhdsa.HashSignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::slhdsa

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::crypto::params::SLHDSAPublicKeyParameters
use bouncycastle::crypto::signers::HashSLHDSASigner
use bouncycastle::jcajce::provider::asymmetric::util::BaseDeterministicOrRandomSignature
use std::security

class HashSignatureSpi {

    public func verifyInit(publicKey: PublicKey) {
    if (publicKey instanceof BCSLHDSAPublicKey)         {
             BCSLHDSAPublicKey key = (BCSLHDSAPublicKey)publicKey;

             this.keyParams = key.getKeyParams() {
    }
    else         {
             throw new InvalidKeyException("unknown public key passed to SLH-DSA");
         }
    }

    public func signInit(privateKey: PrivateKey, random: SecureRandom) {
    this.appRandom = random
    if (privateKey instanceof BCSLHDSAPrivateKey)         {
             BCSLHDSAPrivateKey key = (BCSLHDSAPrivateKey)privateKey;

             this.keyParams = key.getKeyParams() {
    }
    else         {
             throw new InvalidKeyException("unknown private key passed to SLH-DSA");
         }
    }

    public func updateEngine(b: Int8) {
    signer.update(b)
    }

    public func engineSign(): Array<Int8> {
    let param: CipherParameters = keyParams
    if (!(param instanceof SLHDSAPrivateKeyParameters))         {
             throw new SignatureException("engine initialized for verification") {
    }
    try         {
             byte[] sig = signer.generateSignature();

             return sig;
         }
    catch (Exception e)         {
             throw new SignatureException(e.toString());
         }
    finally         {
             this.isInitState = true;
         }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let param: CipherParameters = keyParams
    if (!(param instanceof SLHDSAPublicKeyParameters))         {
             throw new SignatureException("engine initialized for signing") {
    }
    try         {
             return signer.verifySignature(sigBytes);
         }
    finally         {
             this.isInitState = true;
         }
    }

    public func reInitialize(forSigning: Bool, params: CipherParameters) {
    signer.init(forSigning, params)
    }

}