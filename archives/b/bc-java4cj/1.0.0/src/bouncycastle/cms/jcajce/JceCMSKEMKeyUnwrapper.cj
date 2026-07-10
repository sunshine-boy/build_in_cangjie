// JceCMSKEMKeyUnwrapper.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceCMSKEMKeyUnwrapper
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::CMSORIforKEMOtherInfo
use bouncycastle::asn1::cms::KEMRecipientInfo
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::operator::jcajce::JceGenericKey
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use std::collection
use std::security

interface JceCMSKEMKeyUnwrapper {

    public func setProvider(provider: Provider): JceCMSKEMKeyUnwrapper {
    this.helper = new ProviderJcaJceExtHelper(provider)
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceCMSKEMKeyUnwrapper {
    extraMappings.put(algorithm, algorithmName)
    return this
    }

    public func getKekLength(): Int64 {
    return kekLength
    }

    public func getWrapAlgorithmIdentifier(): AlgorithmIdentifier {
    //        return symWrapAlgorithm;
    //
    }

    public func generateUnwrappedKey(encryptionKeyAlgorithm: AlgorithmIdentifier, encryptedKey: Array<Int8>): GenericKey {
    let kemInfo: KEMRecipientInfo = KEMRecipientInfo.getInstance(symWrapAlgorithm.getParameters())
    let symWrapAlgorithm: AlgorithmIdentifier = kemInfo.getWrap()
    try        {
            byte[] oriInfoEnc = new CMSORIforKEMOtherInfo(symWrapAlgorithm, kekLength, kemInfo.getUkm()).getEncoded();

            if (privateKey instanceof RSAPrivateKey)
            {
                Cipher keyEncryptionCipher = CMSUtils.createAsymmetricWrapper(helper, kemInfo.getKem().getAlgorithm(), new HashMap());

                try
                {
                    String wrapAlgorithmName = CMSUtils.getWrapAlgorithmName(symWrapAlgorithm.getAlgorithm());
                    KTSParameterSpec ktsSpec = new KTSParameterSpec.Builder(wrapAlgorithmName, kekLength * 8, oriInfoEnc).withKdfAlgorithm(kemInfo.getKdf()).build();

                    keyEncryptionCipher.init(Cipher.UNWRAP_MODE, privateKey, ktsSpec);

                    Key wrapKey = keyEncryptionCipher.unwrap(Arrays.concatenate(kemInfo.getKemct().getOctets(), kemInfo.getEncryptedKey().getOctets()), wrapAlgorithmName, Cipher.SECRET_KEY);

                    return new JceGenericKey(encryptionKeyAlgorithm, wrapKey);
                }
                catch (Exception e)
                {
                    throw new OperatorException("Unable to wrap contents key: " + e.getMessage(), e);
                }
            }
            else
            {
                Cipher keyEncryptionCipher = CMSUtils.createAsymmetricWrapper(helper, kemInfo.getKem().getAlgorithm(), new HashMap());
                
                String wrapAlgorithmName = CMSUtils.getWrapAlgorithmName(symWrapAlgorithm.getAlgorithm());
                KTSParameterSpec ktsSpec = new KTSParameterSpec.Builder(wrapAlgorithmName, kekLength * 8, oriInfoEnc).withKdfAlgorithm(kemInfo.getKdf()).build();

                keyEncryptionCipher.init(Cipher.UNWRAP_MODE, privateKey, ktsSpec);

                Key wrapKey = keyEncryptionCipher.unwrap(Arrays.concatenate(kemInfo.getKemct().getOctets(), kemInfo.getEncryptedKey().getOctets()), wrapAlgorithmName, Cipher.SECRET_KEY);

                return new JceGenericKey(encryptionKeyAlgorithm, wrapKey);
            }
        }
    catch (Exception e)        {
            throw new OperatorException("exception encrypting key: " + e.getMessage(), e);
        }
    }

}