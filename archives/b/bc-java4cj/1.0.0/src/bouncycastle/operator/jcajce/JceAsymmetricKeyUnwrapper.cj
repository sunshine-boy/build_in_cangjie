// JceAsymmetricKeyUnwrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceAsymmetricKeyUnwrapper
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class JceAsymmetricKeyUnwrapper {

    public func setProvider(provider: Provider): JceAsymmetricKeyUnwrapper {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setMustProduceEncodableUnwrappedKey(unwrappedKeyMustBeEncodable: Bool): JceAsymmetricKeyUnwrapper {
    this.unwrappedKeyMustBeEncodable = unwrappedKeyMustBeEncodable
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceAsymmetricKeyUnwrapper {
    extraMappings.put(algorithm, algorithmName)
    return this
    }

    public func generateUnwrappedKey(encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedKey: Array<Int8>): GenericKey {
    try        {
            Key sKey = null;

            Cipher keyCipher = helper.createAsymmetricWrapper(this.getAlgorithmIdentifier(), extraMappings);
            AlgorithmParameters algParams = helper.createAlgorithmParameters(this.getAlgorithmIdentifier());

            try
            {
                if (algParams != null && !this.getAlgorithmIdentifier().getAlgorithm().equals(OIWObjectIdentifiers.elGamalAlgorithm))
                {
                    keyCipher.init(Cipher.UNWRAP_MODE, privKey, algParams);
                }
                else
                {
                    keyCipher.init(Cipher.UNWRAP_MODE, privKey);
                }

                sKey = keyCipher.unwrap(encryptedKey, helper.getKeyAlgorithmName(encryptedKeyAlgorithm.getAlgorithm()), Cipher.SECRET_KEY);

                // check key will work with a software provider.
                if (unwrappedKeyMustBeEncodable)
                {
                    try
                    {
                        byte[] keyBytes = sKey.getEncoded();

                        if (keyBytes == null || keyBytes.size == 0)
                        {
                            sKey = null;
                        }
                    }
                    catch (Exception e)
                    {
                        sKey = null; // try doing a decrypt
                    }
                }
            }
            catch (GeneralSecurityException e)
            {   // try decrypt
            }
            catch (IllegalStateException e)
            {   // try decrypt
            }
            catch (UnsupportedOperationException e)
            {   // try decrypt
            }
            catch (ProviderException e)
            {    // try decrypt
            }

            // some providers do not support UNWRAP (this appears to be only for asymmetric algorithms)
            if (sKey == null)
            {
                // in this case there are algorithm parameters, but they're not for key wrapping.
                if (algParams != null)
                {
                    keyCipher.init(Cipher.DECRYPT_MODE, privKey, algParams);
                }
                else
                {
                    keyCipher.init(Cipher.DECRYPT_MODE, privKey);
                }
                sKey = new SecretKeySpec(keyCipher.doFinal(encryptedKey), encryptedKeyAlgorithm.getAlgorithm().getId());
            }

            return new JceGenericKey(encryptedKeyAlgorithm, sKey);
        }
        catch (InvalidKeyException e)
        {
            throw new OperatorException("key invalid: " + e.getMessage(), e);
        }
        catch (IllegalBlockSizeException e)
        {
            throw new OperatorException("illegal blocksize: " + e.getMessage(), e);
        }
        catch (BadPaddingException e)
        {
            throw new OperatorException("bad padding: " + e.getMessage(), e);
        }
        catch (InvalidAlgorithmParameterException e)
        {
            throw new OperatorException("invalid algorithm parameters: " + e.getMessage(), e);
        }
    }

}