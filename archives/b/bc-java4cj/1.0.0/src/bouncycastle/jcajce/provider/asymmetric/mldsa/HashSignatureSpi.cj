// HashSignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mldsa.HashSignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mldsa

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::signers::HashMLDSASigner
use bouncycastle::jcajce::provider::asymmetric::util::BaseDeterministicOrRandomSignature
use bouncycastle::jcajce::spec::MLDSAParameterSpec
use std::io
use std::security

class HashSignatureSpi {

    public func verifyInit(publicKey: PublicKey) {
    if (publicKey instanceof BCMLDSAPublicKey)        {
            BCMLDSAPublicKey key = (BCMLDSAPublicKey)publicKey;

            this.keyParams = key.getKeyParams();

            if (parameters != null)
            {
                String canonicalAlg = MLDSAParameterSpec.fromName(parameters.name).getName();
                if (!canonicalAlg == key.getAlgorithm())
                {
                    throw new InvalidKeyException("signature configured for " + canonicalAlg) {
        ;
                }
            }
    }
    else        {
            throw new InvalidKeyException("unknown public key passed to ML-DSA");
        }
    }

    public func signInit(privateKey: PrivateKey, random: SecureRandom) {
    this.appRandom = random
    if (privateKey instanceof BCMLDSAPrivateKey)        {
            BCMLDSAPrivateKey key = (BCMLDSAPrivateKey)privateKey;

            this.keyParams = key.getKeyParams();

            if (parameters != null)
            {
                String canonicalAlg = MLDSAParameterSpec.fromName(parameters.name).getName();
                if (!canonicalAlg == key.getAlgorithm())
                {
                    throw new InvalidKeyException("signature configured for " + canonicalAlg) {
        ;
                }
            }
    }
    else        {
            throw new InvalidKeyException("unknown private key passed to ML-DSA");
        }
    }

    public func updateEngine(b: Int8) {
    signer.update(b)
    }

    public func engineSign(): Array<Int8> {
    try        {
            return signer.generateSignature();
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    return signer.verifySignature(sigBytes)
    }

    public func reInitialize(forSigning: Bool, params: CipherParameters) {
    signer.init(forSigning, params)
    }

}