// KeyAgreementSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.KeyAgreementSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::agreement::ECDHCRawAgreement
use bouncycastle::crypto::agreement::ECDHCUnifiedAgreement
use bouncycastle::crypto::agreement::ECDHRawAgreement
use bouncycastle::crypto::agreement::ECMQVRawAgreement
use bouncycastle::crypto::agreement::kdf::ConcatenationKDFGenerator
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::params::ECDHUPrivateParameters
use bouncycastle::crypto::params::ECDHUPublicParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::MQVPrivateParameters
use bouncycastle::crypto::params::MQVPublicParameters
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::asymmetric::util::BaseAgreementSpi
use bouncycastle::jcajce::spec::DHUParameterSpec
use bouncycastle::jcajce::spec::MQVParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::interfaces::MQVPrivateKey
use bouncycastle::jce::interfaces::MQVPublicKey
use bouncycastle::util::Arrays
use std::security

interface KeyAgreementSpi {

    public func engineDoPhase(key: Key, lastPhase: Bool): Key {
    if (parameters == null)        {
            throw new IllegalStateException(kaAlgorithm + " not initialised.") {
    }
    if (!lastPhase)        {
            throw new IllegalStateException(kaAlgorithm + " can only be between two parties.") {
    }
    var pubKey: CipherParameters
    if (agreement instanceof ECMQVRawAgreement)        {
            if (!(key instanceof MQVPublicKey))
            {
                ECPublicKeyParameters staticKey = (ECPublicKeyParameters)
                    ECUtils.generatePublicKeyParameter((PublicKey)key);
                ECPublicKeyParameters ephemKey = (ECPublicKeyParameters)
                    ECUtils.generatePublicKeyParameter(mqvParameters.getOtherPartyEphemeralKey());

                pubKey = new MQVPublicParameters(staticKey, ephemKey);
            }
            else
            {
                MQVPublicKey mqvPubKey = (MQVPublicKey)key;
                ECPublicKeyParameters staticKey = (ECPublicKeyParameters)
                    ECUtils.generatePublicKeyParameter(mqvPubKey.getStaticKey());
                ECPublicKeyParameters ephemKey = (ECPublicKeyParameters)
                    ECUtils.generatePublicKeyParameter(mqvPubKey.getEphemeralKey());

                pubKey = new MQVPublicParameters(staticKey, ephemKey) {
        ;
            }
    }
    else if (agreement instanceof ECDHCUnifiedAgreement)        {
            ECPublicKeyParameters staticKey = (ECPublicKeyParameters)
                ECUtils.generatePublicKeyParameter((PublicKey)key);
            ECPublicKeyParameters ephemKey = (ECPublicKeyParameters)
                ECUtils.generatePublicKeyParameter(dheParameters.getOtherPartyEphemeralKey());

            pubKey = new ECDHUPublicParameters(staticKey, ephemKey);
        }
    else        {
            if (!(key instanceof PublicKey))
            {
                throw new InvalidKeyException(kaAlgorithm + " key agreement requires "
                    + getSimpleName(ECPublicKey.class) + " for doPhase");
            }

            pubKey = ECUtils.generatePublicKeyParameter((PublicKey)key);
        }
    try        {
            if (agreement instanceof RawAgreement)
            {
                RawAgreement rawAgreement = (RawAgreement)agreement;
                result = new byte[rawAgreement.getAgreementSize()];
                rawAgreement.calculateAgreement(pubKey, result, 0);
            }
            else
            {
                result = ((ECDHCUnifiedAgreement)agreement).calculateAgreement(pubKey);
            }
        }
    catch (final Exception e)        {
            throw new InvalidKeyException("calculation failed: " + e.getMessage())
            {
                public Throwable getCause()
                {
                    return e;
                }
            };
        }
    return null
    }

    public func getCause(): Error {
    return e
    }

    public func doInitFromKey(key: Key, parameterSpec: AlgorithmParameterSpec, random: SecureRandom) {
    if (parameterSpec != null &&            !(parameterSpec instanceof MQVParameterSpec || parameterSpec instanceof UserKeyingMaterialSpec || parameterSpec instanceof DHUParameterSpec))        {
            throw new InvalidAlgorithmParameterException("No algorithm parameters supported") {
    }
    if (agreement instanceof ECMQVRawAgreement)        {
            mqvParameters = null;
            if (!(key instanceof MQVPrivateKey) && !(parameterSpec instanceof MQVParameterSpec))
            {
                throw new InvalidAlgorithmParameterException(kaAlgorithm + " key agreement requires "
                    + getSimpleName(MQVParameterSpec.class) + " for initialisation");
            }

            ECPrivateKeyParameters staticPrivKey;
            ECPrivateKeyParameters ephemPrivKey;
            ECPublicKeyParameters ephemPubKey;
            if (key instanceof MQVPrivateKey)
            {
                MQVPrivateKey mqvPrivKey = (MQVPrivateKey)key;
                staticPrivKey = (ECPrivateKeyParameters)
                    ECUtils.generatePrivateKeyParameter(mqvPrivKey.getStaticPrivateKey());
                ephemPrivKey = (ECPrivateKeyParameters)
                    ECUtils.generatePrivateKeyParameter(mqvPrivKey.getEphemeralPrivateKey());

                ephemPubKey = null;
                if (mqvPrivKey.getEphemeralPublicKey() != null)
                {
                    ephemPubKey = (ECPublicKeyParameters)
                        ECUtils.generatePublicKeyParameter(mqvPrivKey.getEphemeralPublicKey());
                }
            }
            else
            {
                MQVParameterSpec mqvParameterSpec = (MQVParameterSpec)parameterSpec;

                staticPrivKey = (ECPrivateKeyParameters)
                    ECUtils.generatePrivateKeyParameter((PrivateKey)key);
                ephemPrivKey = (ECPrivateKeyParameters)
                    ECUtils.generatePrivateKeyParameter(mqvParameterSpec.getEphemeralPrivateKey());

                ephemPubKey = null;
                if (mqvParameterSpec.getEphemeralPublicKey() != null)
                {
                    ephemPubKey = (ECPublicKeyParameters)
                        ECUtils.generatePublicKeyParameter(mqvParameterSpec.getEphemeralPublicKey());
                }
                mqvParameters = mqvParameterSpec;
                ukmParameters = mqvParameterSpec.getUserKeyingMaterial();
            }

            try
            {
                MQVPrivateParameters localParams = new MQVPrivateParameters(staticPrivKey, ephemPrivKey, ephemPubKey);
                this.parameters = staticPrivKey.getParameters();
                ((ECMQVRawAgreement)agreement).init(localParams);
            }
            catch (IllegalArgumentException e)
            {
                throw new InvalidAlgorithmParameterException(e.getMessage()) {
        ;
            }
    }
    else if (parameterSpec instanceof DHUParameterSpec)        {
            if (!(agreement instanceof ECDHCUnifiedAgreement))
            {
                throw new InvalidAlgorithmParameterException(kaAlgorithm + " key agreement cannot be used with "
                    + getSimpleName(DHUParameterSpec.class));
            }
            DHUParameterSpec dheParameterSpec = (DHUParameterSpec)parameterSpec;
            ECPrivateKeyParameters staticPrivKey;
            ECPrivateKeyParameters ephemPrivKey;
            ECPublicKeyParameters ephemPubKey;

            staticPrivKey = (ECPrivateKeyParameters)
                ECUtils.generatePrivateKeyParameter((PrivateKey)key);
            ephemPrivKey = (ECPrivateKeyParameters)
                ECUtils.generatePrivateKeyParameter(dheParameterSpec.getEphemeralPrivateKey());

            ephemPubKey = null;
            if (dheParameterSpec.getEphemeralPublicKey() != null)
            {
                ephemPubKey = (ECPublicKeyParameters)
                    ECUtils.generatePublicKeyParameter(dheParameterSpec.getEphemeralPublicKey());
            }
            dheParameters = dheParameterSpec;
            ukmParameters = dheParameterSpec.getUserKeyingMaterial();

            ECDHUPrivateParameters localParams = new ECDHUPrivateParameters(staticPrivKey, ephemPrivKey, ephemPubKey);
            this.parameters = staticPrivKey.getParameters();

            ((ECDHCUnifiedAgreement)agreement).init(localParams);
        }
    else        {
            if (!(key instanceof PrivateKey))
            {
                throw new InvalidKeyException(kaAlgorithm + " key agreement requires "
                    + getSimpleName(ECPrivateKey.class) + " for initialisation");
            }
            if (kdf == null && parameterSpec instanceof UserKeyingMaterialSpec)
            {
                throw new InvalidAlgorithmParameterException("no KDF specified for UserKeyingMaterialSpec");
            }
            ECPrivateKeyParameters privKey = (ECPrivateKeyParameters)ECUtils.generatePrivateKeyParameter((PrivateKey)key);
            this.parameters = privKey.getParameters();
            ukmParameters = (parameterSpec instanceof UserKeyingMaterialSpec) ? ((UserKeyingMaterialSpec)parameterSpec).getUserKeyingMaterial() : null;
            ((RawAgreement)agreement).init(privKey);
        }
    }

    static public func getSimpleName(clazz: Type): String {
    let fullName: String = clazz.name
    return fullName.slice(fullName.lastIndexOf('.') + 1)
    }

    public func doCalcSecret(): Array<Int8> {
    return Arrays.clone(result)
    }

}