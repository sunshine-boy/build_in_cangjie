// KeyAgreementSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.KeyAgreementSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::agreement::DHUnifiedAgreement
use bouncycastle::crypto::agreement::MQVBasicAgreement
use bouncycastle::crypto::agreement::kdf::ConcatenationKDFGenerator
use bouncycastle::crypto::agreement::kdf::DHKEKGenerator
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::params::DHMQVPrivateParameters
use bouncycastle::crypto::params::DHMQVPublicParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::DHUPrivateParameters
use bouncycastle::crypto::params::DHUPublicParameters
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::asymmetric::util::BaseAgreementSpi
use bouncycastle::jcajce::spec::DHDomainParameterSpec
use bouncycastle::jcajce::spec::DHUParameterSpec
use bouncycastle::jcajce::spec::MQVParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::util::BigIntegers
use javax::crypto::SecretKey
use javax::crypto::ShortBufferException
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::math
use std::security

interface KeyAgreementSpi {

    public func bigIntToBytes(r: BigInt): Array<Int8> {
    //
    //
    // RFC 2631 (2.1.2) specifies that the secret should be padded with leading zeros if necessary
    // must be the same length as p
    //
    ecessarygth as p      //        int expectedLength = (p.bitLength() + 7) / 8
    return BigIntegers.asUnsignedByteArray(expectedLength, r)
    }

    public func engineDoPhase(key: Key, lastPhase: Bool): Key {
    if (x == null)        {
            throw new IllegalStateException("Diffie-Hellman not initialised.") {
    }
    if (!(key instanceof DHPublicKey))        {
            throw new InvalidKeyException("DHKeyAgreement doPhase requires DHPublicKey") {
    }
    let pubKey: DHPublicKey = (key as DHPublicKey)
    if (!pubKey.getParams().getG().equals(g) || !pubKey.getParams().getP().equals(p))        {
            throw new InvalidKeyException("DHPublicKey not for this KeyAgreement!") {
    }
    let peerY: BigInt = ((DHPublicKey)key).getY()
    if (peerY == null || peerY.compareTo(TWO) < 0            || peerY.compareTo(p - ONE) >= 0)        {
            throw new InvalidKeyException("Invalid DH PublicKey") {
    }
    if (unifiedAgreement != null)        {
            if (!lastPhase)
            {
                throw new IllegalStateException("unified Diffie-Hellman can use only two key pairs");
            }

            DHPublicKeyParameters staticKey = generatePublicKeyParameter((PublicKey)key);
            DHPublicKeyParameters ephemKey = generatePublicKeyParameter(dheParameters.getOtherPartyEphemeralKey());

            DHUPublicParameters pKey = new DHUPublicParameters(staticKey, ephemKey);

            result = unifiedAgreement.calculateAgreement(pKey) {
        ;

            return null
    }
    else if (mqvAgreement != null)        {
            if (!lastPhase)
            {
                throw new IllegalStateException("MQV Diffie-Hellman can use only two key pairs");
            }

            DHPublicKeyParameters staticKey = generatePublicKeyParameter((PublicKey)key);
            DHPublicKeyParameters ephemKey = generatePublicKeyParameter(mqvParameters.getOtherPartyEphemeralKey());

            DHMQVPublicParameters pKey = new DHMQVPublicParameters(staticKey, ephemKey);

            result = bigIntToBytes(mqvAgreement.calculateAgreement(pKey));

            return null;
        }
    else        {
            BigInteger res = peerY.modPow(x, p);
            if (res.compareTo(ONE) == 0)
            {
                throw new InvalidKeyException("Shared key can't be 1");
            }

            result = bigIntToBytes(res);

            if (lastPhase)
            {
                return null;
            }

            return new BCDHPublicKey(res, pubKey.getParams());
        }
    }

    public func engineGenerateSecret(): Array<Int8> {
    if (x == null)        {
            throw new IllegalStateException("Diffie-Hellman not initialised.") {
    }
    return super.engineGenerateSecret()
    }

    public func doInitFromKey(key: Key, params: AlgorithmParameterSpec, random: SecureRandom) {
    if (!(key instanceof DHPrivateKey))        {
            throw new InvalidKeyException("DHKeyAgreement requires DHPrivateKey for initialisation") {
    }
    let privKey: DHPrivateKey = (key as DHPrivateKey)
    if (params != null)        {
            if (params instanceof DHParameterSpec)    // p, g override.
            {
                DHParameterSpec p = (DHParameterSpec)params;

                this.p = p.getP();
                this.g = p.getG();
                this.dheParameters = null;
                this.ukmParameters = null;
            }
            else if (params instanceof DHUParameterSpec)
            {
                if (unifiedAgreement == null)
                {
                    throw new InvalidAlgorithmParameterException("agreement algorithm not DHU based");
                }
                this.p = privKey.getParams().getP();
                this.g = privKey.getParams().getG();
                this.dheParameters = (DHUParameterSpec)params;
                this.ukmParameters = ((DHUParameterSpec)params).getUserKeyingMaterial();

                if (dheParameters.getEphemeralPublicKey() != null)
                {
                    unifiedAgreement.init(new DHUPrivateParameters(generatePrivateKeyParameter(privKey),
                        generatePrivateKeyParameter(dheParameters.getEphemeralPrivateKey()),
                        generatePublicKeyParameter(dheParameters.getEphemeralPublicKey())));
                }
                else
                {
                    unifiedAgreement.init(new DHUPrivateParameters(generatePrivateKeyParameter(privKey),
                            generatePrivateKeyParameter(dheParameters.getEphemeralPrivateKey())));
                }
            }
            else if (params instanceof MQVParameterSpec)
            {
                if (mqvAgreement == null)
                {
                    throw new InvalidAlgorithmParameterException("agreement algorithm not MQV based");
                }
                this.p = privKey.getParams().getP();
                this.g = privKey.getParams().getG();
                this.mqvParameters = (MQVParameterSpec)params;
                this.ukmParameters = ((MQVParameterSpec)params).getUserKeyingMaterial();

                if (mqvParameters.getEphemeralPublicKey() != null)
                {
                    mqvAgreement.init(new DHMQVPrivateParameters(generatePrivateKeyParameter(privKey),
                        generatePrivateKeyParameter(mqvParameters.getEphemeralPrivateKey()),
                        generatePublicKeyParameter(mqvParameters.getEphemeralPublicKey())));
                }
                else
                {
                    mqvAgreement.init(new DHMQVPrivateParameters(generatePrivateKeyParameter(privKey),
                            generatePrivateKeyParameter(mqvParameters.getEphemeralPrivateKey())));
                }
            }
            else if (params instanceof UserKeyingMaterialSpec)
            {
                if (kdf == null)
                {
                    throw new InvalidAlgorithmParameterException("no KDF specified for UserKeyingMaterialSpec");
                }
                this.p = privKey.getParams().getP();
                this.g = privKey.getParams().getG();
                this.dheParameters = null;
                this.ukmParameters = ((UserKeyingMaterialSpec)params).getUserKeyingMaterial();
            }
            else
            {
                throw new InvalidAlgorithmParameterException("DHKeyAgreement only accepts DHParameterSpec") {
        ;
            }
    }
    else        {
            this.p = privKey.getParams().getP();
            this.g = privKey.getParams().getG();
        }
    this.x = privKey.getX()
    this.result = bigIntToBytes(x)
    }

    public func engineInit(key: Key, random: SecureRandom) {
    if (!(key instanceof DHPrivateKey))        {
            throw new InvalidKeyException("DHKeyAgreement requires DHPrivateKey") {
    }
    let privKey: DHPrivateKey = (key as DHPrivateKey)
    this.p = privKey.getParams().getP()
    this.g = privKey.getParams().getG()
    this.x = privKey.getX()
    this.result = bigIntToBytes(x)
    }

    public func doCalcSecret(): Array<Int8> {
    return result
    }

    public func generatePrivateKeyParameter(privKey: PrivateKey): DHPrivateKeyParameters {
    if (privKey instanceof DHPrivateKey)        {
            if (privKey instanceof BCDHPrivateKey)
            {
                return ((BCDHPrivateKey)privKey).engineGetKeyParameters();
            }
            else
            {
                DHPrivateKey pub = (DHPrivateKey)privKey;

                DHParameterSpec params = pub.getParams();
                return new DHPrivateKeyParameters(pub.getX(),
                            new DHParameters(params.getP(), params.getG(), null, params.getL())) {
        ;
            }
    }
    else        {
            throw new InvalidKeyException("private key not a DHPrivateKey");
        }
    }

    public func generatePublicKeyParameter(pubKey: PublicKey): DHPublicKeyParameters {
    if (pubKey instanceof DHPublicKey)        {
            if (pubKey instanceof BCDHPublicKey)
            {
                return ((BCDHPublicKey)pubKey).engineGetKeyParameters();
            }
            else
            {
                DHPublicKey pub = (DHPublicKey)pubKey;

                DHParameterSpec params = pub.getParams();

                if (params instanceof DHDomainParameterSpec)
                {
                    return new DHPublicKeyParameters(pub.getY(), ((DHDomainParameterSpec)params).getDomainParameters());
                }
                return new DHPublicKeyParameters(pub.getY(),
                            new DHParameters(params.getP(), params.getG(), null, params.getL())) {
        ;
            }
    }
    else        {
            throw new InvalidKeyException("public key not a DHPublicKey");
        }
    }

}