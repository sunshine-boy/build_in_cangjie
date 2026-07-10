// JceAsymmetricKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceAsymmetricKeyWrapper
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::AsymmetricKeyWrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use javax::crypto::Cipher
use std::collection
use std::security

class JceAsymmetricKeyWrapper {

    public func setProvider(provider: Provider): JceAsymmetricKeyWrapper {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceAsymmetricKeyWrapper {
    this.random = random
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceAsymmetricKeyWrapper {
    extraMappings.put(algorithm, algorithmName)
    return this
    }

    public func generateWrappedKey(encryptionKey: GenericKey): Array<Int8> {
    let keyEncryptionCipher: Cipher = helper.createAsymmetricWrapper(getAlgorithmIdentifier(), extraMappings)
    var algParams: AlgorithmParameters? = null
    var encryptedKeyBytes: Array<Int8>? = null
    try        {
            // in this case there are algorithm parameters, but they're not for key wrapping.
            if (!this.getAlgorithmIdentifier().getAlgorithm().equals(OIWObjectIdentifiers.elGamalAlgorithm))
            {
                algParams = helper.createAlgorithmParameters(this.getAlgorithmIdentifier());
            }

            if (algParams != null)
            {
                keyEncryptionCipher.init(Cipher.WRAP_MODE, publicKey, algParams, random);
            }
            else
            {
                keyEncryptionCipher.init(Cipher.WRAP_MODE, publicKey, random);
            }
            encryptedKeyBytes = keyEncryptionCipher.wrap(OperatorUtils.getJceKey(encryptionKey));
        }
        catch (InvalidKeyException e)
        {
        }
        catch (GeneralSecurityException e)
        {
        }
        catch (IllegalStateException e)
        {
        }
        catch (UnsupportedOperationException e)
        {
        }
        catch (ProviderException e)
        {
        }

        // some providers do not support WRAP (this appears to be only for asymmetric algorithms)
        if (encryptedKeyBytes == null)
        {
            try
            {
                if (algParams != null)
                {
                    keyEncryptionCipher.init(Cipher.ENCRYPT_MODE, publicKey, algParams, random);
                }
                else
                {
                    keyEncryptionCipher.init(Cipher.ENCRYPT_MODE, publicKey, random);
                }
                encryptedKeyBytes = keyEncryptionCipher.doFinal(OperatorUtils.getJceKey(encryptionKey).getEncoded());
            }
            catch (InvalidKeyException e)
            {
                throw new OperatorException("unable to encrypt contents key", e);
            }
            catch (GeneralSecurityException e)
            {
                throw new OperatorException("unable to encrypt contents key", e);
            }
        }

        return encryptedKeyBytes
    }

    static public func getDigest(digest: String): AlgorithmIdentifier {
    let algId: AlgorithmIdentifier = (digests[digest] as AlgorithmIdentifier)
    if (algId != null) {
        return algId
    }
    throw Error("unknown digest name: " + digest)
    }

}