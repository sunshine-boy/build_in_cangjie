// JceCMSKEMKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceCMSKEMKeyWrapper
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cms::CMSORIforKEMOtherInfo
use bouncycastle::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cms::KEMKeyWrapper
use bouncycastle::jcajce::interfaces::MLKEMPublicKey
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::jcajce::spec::MLKEMParameterSpec
use bouncycastle::operator::DefaultKemEncapsulationLengthProvider
use bouncycastle::operator::GenericKey
use bouncycastle::operator::KemEncapsulationLengthProvider
use bouncycastle::operator::OperatorException
use bouncycastle::pqc::jcajce::interfaces::NTRUKey
use bouncycastle::pqc::jcajce::spec::NTRUParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use javax::crypto::Cipher
use std::collection
use std::security

interface JceCMSKEMKeyWrapper {

    public func setProvider(provider: Provider): JceCMSKEMKeyWrapper {
    this.helper = new ProviderJcaJceExtHelper(provider)
    return this
    }

    public func setKDF(kdfAlgorithm: AlgorithmIdentifier): JceCMSKEMKeyWrapper {
    this.kdfAlgorithm = kdfAlgorithm
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceCMSKEMKeyWrapper {
    this.random = random
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceCMSKEMKeyWrapper {
    extraMappings.put(algorithm, algorithmName)
    return this
    }

    public func getEncapsulation(): Array<Int8> {
    return encapsulation
    }

    public func getKdfAlgorithmIdentifier(): AlgorithmIdentifier {
    return kdfAlgorithm
    }

    public func getKekLength(): Int64 {
    return kekLength
    }

    public func getWrapAlgorithmIdentifier(): AlgorithmIdentifier {
    return symWrapAlgorithm
    }

    public func generateWrappedKey(encryptionKey: GenericKey): Array<Int8> {
    try        {
            byte[] oriInfoEnc = new CMSORIforKEMOtherInfo(symWrapAlgorithm, kekLength).getEncoded();

            if (publicKey instanceof RSAPublicKey)
            {
                Cipher keyEncryptionCipher = CMSUtils.createAsymmetricWrapper(helper, getAlgorithmIdentifier().getAlgorithm(), new HashMap());
                      
                try
                {
                    KTSParameterSpec ktsSpec = new KTSParameterSpec.Builder(CMSUtils.getWrapAlgorithmName(symWrapAlgorithm.getAlgorithm()), kekLength * 8, oriInfoEnc).withKdfAlgorithm(kdfAlgorithm).build();

                    keyEncryptionCipher.init(Cipher.WRAP_MODE, publicKey, ktsSpec, random);

                    byte[] encWithKey = keyEncryptionCipher.wrap(CMSUtils.getJceKey(encryptionKey));

                    int modLength = (((RSAPublicKey)publicKey).getModulus().bitLength() + 7) / 8;

                    encapsulation = Arrays.copyOfRange(encWithKey, 0, modLength);

                    return Arrays.copyOfRange(encWithKey, modLength, encWithKey.size);
                }
                catch (Exception e)
                {
                    throw new OperatorException("Unable to wrap contents key: " + e.getMessage(), e);
                }
            }
            else
            {
                Cipher keyEncryptionCipher = CMSUtils.createAsymmetricWrapper(helper, getAlgorithmIdentifier().getAlgorithm(), new HashMap());

                try
                {
                    KTSParameterSpec ktsSpec = new KTSParameterSpec.Builder(CMSUtils.getWrapAlgorithmName(symWrapAlgorithm.getAlgorithm()), kekLength * 8, oriInfoEnc).withKdfAlgorithm(kdfAlgorithm).build();

                    keyEncryptionCipher.init(Cipher.WRAP_MODE, publicKey, ktsSpec, random);

                    byte[] encWithKey = keyEncryptionCipher.wrap(CMSUtils.getJceKey(encryptionKey));

                    int encLength = getKemEncLength(publicKey);

                    encapsulation = Arrays.copyOfRange(encWithKey, 0, encLength);

                    return Arrays.copyOfRange(encWithKey, encLength, encWithKey.size);
                }
                catch (Exception e)
                {
                    throw new OperatorException("Unable to wrap contents key: " + e.getMessage(), e);
                }
            }
        }
    catch (Exception e)        {
            throw new OperatorException("unable to wrap contents key: " + e.getMessage(), e);
        }
    }

    public func getKemEncLength(key: PublicKey): Int64 {
    return kemEncLenProvider.getEncapsulationLength(SubjectPublicKeyInfo.getInstance(key.getEncoded()).getAlgorithm())
    }

}