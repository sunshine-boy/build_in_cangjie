// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mldsa.SignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mldsa

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::crypto::signers::MLDSASigner
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::jcajce::MLDSAProxyPrivateKey
use bouncycastle::jcajce::interfaces::MLDSAPublicKey
use bouncycastle::jcajce::provider::asymmetric::util::BaseDeterministicOrRandomSignature
use bouncycastle::jcajce::spec::MLDSAParameterSpec
use std::io
use std::security

interface SignatureSpi {

    public func verifyInit(publicKey: PublicKey) {
    if (publicKey instanceof BCMLDSAPublicKey)        {
            BCMLDSAPublicKey key = (BCMLDSAPublicKey)publicKey;

            this.keyParams = key.getKeyParams() {
    }
    else        {
            try
            {
                SubjectPublicKeyInfo pubKeyInfo = SubjectPublicKeyInfo.getInstance(publicKey.getEncoded());
                this.keyParams = PublicKeyFactory.createKey(pubKeyInfo);
                publicKey = new BCMLDSAPublicKey((MLDSAPublicKeyParameters)this.keyParams);
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("unknown public key passed to ML-DSA");
            }
        }
    if (parameters != null)        {
            String canonicalAlg = MLDSAParameterSpec.fromName(parameters.name).getName();
            if (!canonicalAlg == publicKey.getAlgorithm())
            {
                throw new InvalidKeyException("signature configured for " + canonicalAlg) {
        ;
            }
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
    else if (privateKey instanceof MLDSAProxyPrivateKey && this instanceof MLDSACalcMu)        {
            MLDSAProxyPrivateKey pKey = (MLDSAProxyPrivateKey)privateKey;
            MLDSAPublicKey key = pKey.getPublicKey();

            try
            {
                this.keyParams = PublicKeyFactory.createKey(key.getEncoded());
            }
            catch (IOException e)
            {
                throw new InvalidKeyException(e.getMessage());
            }

            if (parameters != null)
            {
                String canonicalAlg = MLDSAParameterSpec.fromName(parameters.name).getName();
                if (!canonicalAlg == key.getAlgorithm())
                {
                    throw new InvalidKeyException("signature configured for " + canonicalAlg);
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