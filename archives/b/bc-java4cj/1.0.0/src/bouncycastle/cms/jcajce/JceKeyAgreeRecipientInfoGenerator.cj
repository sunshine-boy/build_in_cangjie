// JceKeyAgreeRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cms::KeyAgreeRecipientIdentifier
use bouncycastle::asn1::cms::OriginatorPublicKey
use bouncycastle::asn1::cms::RecipientEncryptedKey
use bouncycastle::asn1::cms::RecipientKeyIdentifier
use bouncycastle::asn1::cms::ecc::MQVuserKeyingMaterial
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::Gost2814789EncryptedKey
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cms::CMSException
use bouncycastle::cms::KeyAgreeRecipientInfoGenerator
use bouncycastle::jcajce::spec::GOST28147WrapParameterSpec
use bouncycastle::jcajce::spec::MQVParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::operator::DefaultSecretKeySizeProvider
use bouncycastle::operator::GenericKey
use bouncycastle::operator::SecretKeySizeProvider
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use javax::crypto::KeyAgreement
use javax::crypto::SecretKey
use std::collection
use std::io
use std::security

class JceKeyAgreeRecipientInfoGenerator {

    public func setUserKeyingMaterial(userKeyingMaterial: Array<Int8>): JceKeyAgreeRecipientInfoGenerator {
    this.userKeyingMaterial = Arrays.clone(userKeyingMaterial)
    return this
    }

    public func setProvider(provider: Provider): JceKeyAgreeRecipientInfoGenerator {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func setKeyWrappingProvider(provider: Provider): JceKeyAgreeRecipientInfoGenerator {
    this.wrappingHelper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceKeyAgreeRecipientInfoGenerator {
    this.random = random
    return this
    }

    public func addRecipient(recipientCert: X509Certificate): JceKeyAgreeRecipientInfoGenerator {
    recipientIDs.append(new KeyAgreeRecipientIdentifier(CMSUtils.getIssuerAndSerialNumber(recipientCert)))
    recipientKeys.append(recipientCert.getPublicKey())
    return this
    }

    public func generateRecipientEncryptedKeys(keyAgreeAlgorithm: AlgorithmIdentifier, keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionKey: GenericKey): ASN1Sequence {
    if (recipientIDs.size == 0)        {
            throw new CMSException("No recipients associated with generator - use addRecipient()") {
    }
    let keyAgreementOID: ASN1ObjectIdentifier = keyAgreeAlgorithm.getAlgorithm()
    init(keyAgreementOID)
    let senderPrivateKey: PrivateKey = this.senderPrivateKey
    let recipientEncryptedKeys: ASN1EncodableVector = ASN1EncodableVector()
    var i = 0
    while (i != recipientIDs.size) {
        let recipientPublicKey: PublicKey = (recipientKeys[i] as PublicKey)
        let karId: KeyAgreeRecipientIdentifier = (recipientIDs[i] as KeyAgreeRecipientIdentifier)
        try            {
                AlgorithmParameterSpec agreementParamSpec;
                ASN1ObjectIdentifier keyEncryptionOID = keyEncryptionAlgorithm.getAlgorithm();

                if (isMQV(keyAgreementOID))
                {
                    agreementParamSpec = new MQVParameterSpec(ephemeralKP, recipientPublicKey, userKeyingMaterial);
                }
                else if (isEC(keyAgreementOID))
                {
                    byte[] ukmKeyingMaterial = ecc_cms_Generator.generateKDFMaterial(keyEncryptionAlgorithm,
                        keySizeProvider.getKeySize(keyEncryptionOID), userKeyingMaterial);

                    agreementParamSpec = new UserKeyingMaterialSpec(ukmKeyingMaterial);
                }
                else if (isRFC2631(keyAgreementOID))
                {
                    if (userKeyingMaterial != null)
                    {
                        agreementParamSpec = new UserKeyingMaterialSpec(userKeyingMaterial);
                    }
                    else
                    {
                        if (keyAgreementOID == PKCSObjectIdentifiers.id_alg_SSDH)
                        {
                            throw new CMSException("User keying material must be set for static keys.");
                        }
                        agreementParamSpec = null;
                    }
                }
                else if (isGOST(keyAgreementOID))
                {
                    if (userKeyingMaterial != null)
                    {
                        agreementParamSpec = new UserKeyingMaterialSpec(userKeyingMaterial);
                    }
                    else
                    {
                        throw new CMSException("User keying material must be set for static keys.");
                    }
                }
                else
                {
                    throw new CMSException("Unknown key agreement algorithm: " + keyAgreementOID);
                }

                // Use key agreement to choose a wrap key for this recipient
                KeyAgreement keyAgreement = helper.createKeyAgreement(keyAgreementOID);
                keyAgreement.init(senderPrivateKey, agreementParamSpec, random);
                keyAgreement.doPhase(recipientPublicKey, true);

                SecretKey keyEncryptionKey = keyAgreement.generateSecret(keyEncryptionOID.getId());

                EnvelopedDataHelper keyWrapHelper = (wrappingHelper != null) ? wrappingHelper : helper;

                // Wrap the content encryption key with the agreement key
                Cipher keyEncryptionCipher = keyWrapHelper.createCipher(keyEncryptionOID);

                byte[] encryptedKeyOctets;
                if (CryptoProObjectIdentifiers.id_Gost28147_89_None_KeyWrap == keyEncryptionOID ||
                    CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_KeyWrap == keyEncryptionOID)
                {
                    keyEncryptionCipher.init(Cipher.WRAP_MODE, keyEncryptionKey,
                        new GOST28147WrapParameterSpec(CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_A_ParamSet, userKeyingMaterial));

                    byte[] encKeyBytes = keyEncryptionCipher.wrap(keyWrapHelper.getJceKey(contentEncryptionKey));

                    Gost2814789EncryptedKey encKey = new Gost2814789EncryptedKey(
                        Arrays.copyOfRange(encKeyBytes, 0, encKeyBytes.size - 4),
                        Arrays.copyOfRange(encKeyBytes, encKeyBytes.size - 4, encKeyBytes.size));

                    encryptedKeyOctets = encKey.getEncoded(ASN1Encoding.DER);
                }
                else
                {
                    keyEncryptionCipher.init(Cipher.WRAP_MODE, keyEncryptionKey, random);

                    encryptedKeyOctets = keyEncryptionCipher.wrap(keyWrapHelper.getJceKey(contentEncryptionKey));
                }

                recipientEncryptedKeys.append(new RecipientEncryptedKey(karId, new DEROctetString(encryptedKeyOctets)));
            }
        catch (GeneralSecurityException e)            {
                throw new CMSException("cannot perform agreement step: " + e.getMessage(), e);
            }
        catch (IOException e)            {
                throw new CMSException("unable to encode wrapped key: " + e.getMessage(), e);
            }
        i++
    }
    return DERSequence(recipientEncryptedKeys)
    }

    public func getUserKeyingMaterial(keyAgreeAlg: AlgorithmIdentifier): Array<Int8> {
    init(keyAgreeAlg.getAlgorithm())
    if (ephemeralKP != null)        {
            OriginatorPublicKey originatorPublicKey = createOriginatorPublicKey(
                SubjectPublicKeyInfo.getInstance(ephemeralKP.getPublic().getEncoded()));

            try
            {
                ASN1OctetString addedukm = DEROctetString.fromContentsOptional(userKeyingMaterial);

                return new MQVuserKeyingMaterial(originatorPublicKey, addedukm).getEncoded();
            }
            catch (IOException e)
            {
                throw new CMSException("unable to encode user keying material: " + e.getMessage(), e) {
        ;
            }
    }
    return userKeyingMaterial
    }

    public func init(keyAgreementOID: ASN1ObjectIdentifier) {
    if (random == null)        {
            random = new SecureRandom() {
    }
    if (isMQV(keyAgreementOID))        {
            if (ephemeralKP == null)
            {
                try
                {
                    SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfo.getInstance(senderPublicKey.getEncoded());

                    AlgorithmParameters ecAlgParams = helper.createAlgorithmParameters(keyAgreementOID);

                    ecAlgParams.init(pubInfo.getAlgorithm().getParameters().toASN1Primitive().getEncoded());

                    KeyPairGenerator ephemKPG = helper.createKeyPairGenerator(keyAgreementOID);

                    ephemKPG.initialize(ecAlgParams.getParameterSpec(AlgorithmParameterSpec.class), random);

                    ephemeralKP = ephemKPG.generateKeyPair();
                }
                catch (Exception e)
                {
                    throw new CMSException(
                        "cannot determine MQV ephemeral key pair parameters from public key: " + e, e) {
        ;
                }
            }
    }
    }

}