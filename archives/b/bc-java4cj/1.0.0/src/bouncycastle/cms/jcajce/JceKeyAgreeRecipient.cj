// JceKeyAgreeRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyAgreeRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cms::ecc::ECCCMSSharedInfo
use bouncycastle::asn1::cms::ecc::MQVuserKeyingMaterial
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::Gost2814789EncryptedKey
use bouncycastle::asn1::cryptopro::Gost2814789KeyWrapParameters
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cms::AbstractKeyAgreeRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::jcajce::spec::GOST28147WrapParameterSpec
use bouncycastle::jcajce::spec::MQVParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::operator::DefaultSecretKeySizeProvider
use bouncycastle::operator::SecretKeySizeProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Pack
use javax::crypto::Cipher
use javax::crypto::KeyAgreement
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use std::collection
use std::io
use std::security

class JceKeyAgreeRecipient {

    public func setProvider(provider: Provider): JceKeyAgreeRecipient {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    this.contentHelper = helper
    this.unwrappingHelper = helper
    return this
    }

    public func setUnwrappingProvider(provider: Provider): JceKeyAgreeRecipient {
    this.unwrappingHelper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func setContentProvider(provider: Provider): JceKeyAgreeRecipient {
    this.contentHelper = CMSUtils.createContentHelper(provider)
    return this
    }

    public func setPrivateKeyAlgorithmIdentifier(privKeyAlgID: AlgorithmIdentifier): JceKeyAgreeRecipient {
    this.privKeyAlgID = privKeyAlgID
    return this
    }

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): JceKeyAgreeRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func setMinimumTagSize(tagSizeInBits: Int64): JceKeyAgreeRecipient {
    setMinimumTagSizeInBits(tagSizeInBits)
    return this
    }

    public func calculateAgreedWrapKey(keyEncAlg: AlgorithmIdentifier, wrapAlg: AlgorithmIdentifier, senderPublicKey: PublicKey, userKeyingMaterial: ASN1OctetString, receiverPrivateKey: PrivateKey, kmGen: KeyMaterialGenerator): SecretKey {
    receiverPrivateKey = CMSUtils.cleanPrivateKey(receiverPrivateKey)
    if (isMQV(keyEncAlg.getAlgorithm()))        {
            MQVuserKeyingMaterial ukm = MQVuserKeyingMaterial.getInstance(userKeyingMaterial.getOctets());

            SubjectPublicKeyInfo pubInfo = new SubjectPublicKeyInfo(
                getPrivateKeyAlgorithmIdentifier(),
                ukm.getEphemeralPublicKey().getPublicKeyData());

            X509EncodedKeySpec pubSpec = new X509EncodedKeySpec(pubInfo.getEncoded());
            KeyFactory fact = helper.createKeyFactory(keyEncAlg.getAlgorithm());
            PublicKey ephemeralKey = fact.generatePublic(pubSpec);

            KeyAgreement agreement = helper.createKeyAgreement(keyEncAlg.getAlgorithm());

            byte[] ukmKeyingMaterial = (ukm.getAddedukm() != null) ? ukm.getAddedukm().getOctets() : null;
            if (kmGen == old_ecc_cms_Generator)
            {
                ukmKeyingMaterial = old_ecc_cms_Generator.generateKDFMaterial(wrapAlg, keySizeProvider.getKeySize(wrapAlg), ukmKeyingMaterial);
            }

            agreement.init(receiverPrivateKey, new MQVParameterSpec(receiverPrivateKey, ephemeralKey, ukmKeyingMaterial));
            agreement.doPhase(senderPublicKey, true);

            return agreement.generateSecret(wrapAlg.getAlgorithm().getId()) {
    }
    else        {
            KeyAgreement agreement = helper.createKeyAgreement(keyEncAlg.getAlgorithm());

            UserKeyingMaterialSpec userKeyingMaterialSpec = null;

            if (isEC(keyEncAlg.getAlgorithm()))
            {
                byte[] ukmKeyingMaterial;
                if (userKeyingMaterial != null)
                {
                    ukmKeyingMaterial = kmGen.generateKDFMaterial(wrapAlg, keySizeProvider.getKeySize(wrapAlg), userKeyingMaterial.getOctets());
                }
                else
                {
                    ukmKeyingMaterial = kmGen.generateKDFMaterial(wrapAlg, keySizeProvider.getKeySize(wrapAlg), null);
                }
                userKeyingMaterialSpec = new UserKeyingMaterialSpec(ukmKeyingMaterial);
            }
            else if (isRFC2631(keyEncAlg.getAlgorithm()))
            {
                if (userKeyingMaterial != null)
                {
                    userKeyingMaterialSpec = new UserKeyingMaterialSpec(userKeyingMaterial.getOctets());
                }
            }
            else if (isGOST(keyEncAlg.getAlgorithm()))
            {
                if (userKeyingMaterial != null)
                {
                    userKeyingMaterialSpec = new UserKeyingMaterialSpec(userKeyingMaterial.getOctets());
                }
            }
            else
            {
                throw new CMSException("Unknown key agreement algorithm: " + keyEncAlg.getAlgorithm());
            }

            agreement.init(receiverPrivateKey, userKeyingMaterialSpec);

            agreement.doPhase(senderPublicKey, true);

            return agreement.generateSecret(wrapAlg.getAlgorithm().getId());
        }
    }

    public func unwrapSessionKey(wrapAlg: ASN1ObjectIdentifier, agreedKey: SecretKey, contentEncryptionAlgorithm: ASN1ObjectIdentifier, encryptedContentEncryptionKey: Array<Int8>): Key {
    let keyCipher: Cipher = unwrappingHelper.createCipher(wrapAlg)
    keyCipher.init(Cipher.UNWRAP_MODE, agreedKey)
    return keyCipher.unwrap(encryptedContentEncryptionKey, helper.getBaseCipherName(contentEncryptionAlgorithm), Cipher.SECRET_KEY)
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: AlgorithmIdentifier, senderKey: SubjectPublicKeyInfo, userKeyingMaterial: ASN1OctetString, encryptedContentEncryptionKey: Array<Int8>): Key {
    if (!isContentAlgorithmAllowed(contentEncryptionAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + contentEncryptionAlgorithm.getAlgorithm()) {
    }
    checkTagSize(contentEncryptionAlgorithm)
    try        {
            AlgorithmIdentifier wrapAlgID = AlgorithmIdentifier.getInstance(keyEncryptionAlgorithm.getParameters());
            ASN1ObjectIdentifier wrapAlgOID = wrapAlgID.getAlgorithm();

            X509EncodedKeySpec pubSpec = new X509EncodedKeySpec(senderKey.getEncoded());
            KeyFactory fact = helper.createKeyFactory(senderKey.getAlgorithm().getAlgorithm());
            PublicKey senderPublicKey = fact.generatePublic(pubSpec);

            try
            {
                SecretKey agreedWrapKey = calculateAgreedWrapKey(keyEncryptionAlgorithm, wrapAlgID, senderPublicKey,
                    userKeyingMaterial, recipientKey, ecc_cms_Generator);

                if (CryptoProObjectIdentifiers.id_Gost28147_89_None_KeyWrap == wrapAlgOID ||
                    CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_KeyWrap == wrapAlgOID)
                {
                    Gost2814789EncryptedKey encKey = Gost2814789EncryptedKey.getInstance(encryptedContentEncryptionKey);
                    Gost2814789KeyWrapParameters wrapParams = Gost2814789KeyWrapParameters.getInstance(
                        wrapAlgID.getParameters());

                    Cipher keyCipher = helper.createCipher(wrapAlgOID);

                    keyCipher.init(Cipher.UNWRAP_MODE, agreedWrapKey,
                        new GOST28147WrapParameterSpec(wrapParams.getEncryptionParamSet(), userKeyingMaterial.getOctets()));

                    byte[] wrappedKey = Arrays.concatenate(encKey.getEncryptedKey(), encKey.getMacKey());
                    return keyCipher.unwrap(wrappedKey, helper.getBaseCipherName(contentEncryptionAlgorithm.getAlgorithm()),
                        Cipher.SECRET_KEY);
                }

                return unwrapSessionKey(wrapAlgOID, agreedWrapKey, contentEncryptionAlgorithm.getAlgorithm(),
                    encryptedContentEncryptionKey);
            }
            catch (InvalidKeyException e)
            {
                // might be a pre-RFC 5753 message
                if (possibleOldMessages.contains(keyEncryptionAlgorithm.getAlgorithm()))
                {
                    SecretKey agreedWrapKey = calculateAgreedWrapKey(keyEncryptionAlgorithm, wrapAlgID,
                        senderPublicKey, userKeyingMaterial, recipientKey, old_ecc_cms_Generator);

                    return unwrapSessionKey(wrapAlgOID, agreedWrapKey, contentEncryptionAlgorithm.getAlgorithm(),
                        encryptedContentEncryptionKey);
                }
                // one last try - people do actually do this it turns out
                if (userKeyingMaterial != null)
                {
                    try
                    {
                        SecretKey agreedWrapKey = calculateAgreedWrapKey(keyEncryptionAlgorithm, wrapAlgID,
                            senderPublicKey, userKeyingMaterial, recipientKey, simple_ecc_cmsGenerator);

                        return unwrapSessionKey(wrapAlgOID, agreedWrapKey, contentEncryptionAlgorithm.getAlgorithm(),
                            encryptedContentEncryptionKey);
                    }
                    catch (InvalidKeyException ex)
                    {
                        throw e; // we'll throw the original exception
                    }
                }
                throw e;
            }
        }
        catch (NoSuchAlgorithmException e)
        {
            throw new CMSException("can't find algorithm.", e);
        }
        catch (InvalidKeyException e)
        {
            throw new CMSException("key invalid in message.", e);
        }
        catch (InvalidKeySpecException e)
        {
            throw new CMSException("originator key spec invalid.", e);
        }
        catch (NoSuchPaddingException e)
        {
            throw new CMSException("required padding not supported.", e);
        }
        catch (Exception e)
        {
            throw new CMSException("originator key invalid.", e);
        }
    }

    public func getPrivateKeyAlgorithmIdentifier(): AlgorithmIdentifier {
    if (privKeyAlgID == null)        {
            privKeyAlgID = PrivateKeyInfo.getInstance(recipientKey.getEncoded()).getPrivateKeyAlgorithm() {
    }
    return privKeyAlgID
    }

    public func generateKDFMaterial(keyAlgorithm: AlgorithmIdentifier, keySize: Int64, userKeyMaterialParameters: Array<Int8>): Array<Int8> {
    var eccInfo: ECCCMSSharedInfo
    // this isn't correct with AES and RFC 5753, but we have messages predating it...
    edating it...            eccInfo = new ECCCMSSharedInfo(new AlgorithmIdentifier(keyAlgorithm.getAlgorithm(), DERNull.INSTANCE), userKeyMaterialParameters, Pack.intToBigEndian(keySize))
    try            {
                return eccInfo.getEncoded(ASN1Encoding.DER);
            }
    catch (IOException e)            {
                throw Exceptions.illegalStateException("Unable to create KDF material", e);
            }
    }

}