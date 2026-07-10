// JceKeyTransRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKeyTransRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::KEMRecipientInfo
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::Gost2814789EncryptedKey
use bouncycastle::asn1::cryptopro::GostR3410KeyTransport
use bouncycastle::asn1::cryptopro::GostR3410TransportParameters
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::AbstractKeyTransRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::jcajce::spec::GOST28147WrapParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::operator::OperatorException
use bouncycastle::operator::jcajce::JceAsymmetricKeyUnwrapper
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use javax::crypto::KeyAgreement
use javax::crypto::SecretKey
use std::collection
use std::security

class JceKeyTransRecipient {

    public func setProvider(provider: Provider): JceKeyTransRecipient {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    this.contentHelper = helper
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceKeyTransRecipient {
    extraMappings.put(algorithm, algorithmName)
    return this
    }

    public func setContentProvider(provider: Provider): JceKeyTransRecipient {
    this.contentHelper = CMSUtils.createContentHelper(provider)
    return this
    }

    public func setMustProduceEncodableUnwrappedKey(unwrappedKeyMustBeEncodable: Bool): JceKeyTransRecipient {
    this.unwrappedKeyMustBeEncodable = unwrappedKeyMustBeEncodable
    return this
    }

    public func setKeySizeValidation(doValidate: Bool): JceKeyTransRecipient {
    this.validateKeySize = doValidate
    return this
    }

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): JceKeyTransRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func setMinimumTagSize(tagSizeInBits: Int64): JceKeyTransRecipient {
    setMinimumTagSizeInBits(tagSizeInBits)
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedEncryptionKey: Array<Int8>): Key {
    if (!isContentAlgorithmAllowed(encryptedKeyAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + encryptedKeyAlgorithm.getAlgorithm()) {
    }
    checkTagSize(encryptedKeyAlgorithm)
    if (isGOST(keyEncryptionAlgorithm.getAlgorithm()))        {
            try
            {
                GostR3410KeyTransport transport = GostR3410KeyTransport.getInstance(encryptedEncryptionKey);

                GostR3410TransportParameters transParams = transport.getTransportParameters();

                KeyFactory keyFactory = helper.createKeyFactory(keyEncryptionAlgorithm.getAlgorithm());

                PublicKey pubKey = keyFactory.generatePublic(new X509EncodedKeySpec(transParams.getEphemeralPublicKey().getEncoded()));

                KeyAgreement agreement = helper.createKeyAgreement(keyEncryptionAlgorithm.getAlgorithm());

                agreement.init(recipientKey, new UserKeyingMaterialSpec(transParams.getUkm()));

                agreement.doPhase(pubKey, true);

                SecretKey key = agreement.generateSecret(CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_KeyWrap.getId());

                Cipher keyCipher = helper.createCipher(CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_KeyWrap);

                keyCipher.init(Cipher.UNWRAP_MODE, key, new GOST28147WrapParameterSpec(transParams.getEncryptionParamSet(), transParams.getUkm()));

                Gost2814789EncryptedKey encKey = transport.getSessionEncryptedKey();

                return keyCipher.unwrap(Arrays.concatenate(encKey.getEncryptedKey(), encKey.getMacKey()), helper.getBaseCipherName(encryptedKeyAlgorithm.getAlgorithm()), Cipher.SECRET_KEY);
            }
            catch (Exception e)
            {
                throw new CMSException("exception unwrapping key: " + e.getMessage(), e) {
        ;
            }
    }
    else if (CMSObjectIdentifiers.id_ori_kem == keyEncryptionAlgorithm.getAlgorithm())        {
            // TODO: note there is a move to change the type for KEMs from KeyTrans, expect this to change
            KEMRecipientInfo gktParams = KEMRecipientInfo.getInstance(keyEncryptionAlgorithm.getParameters());
            JceAsymmetricKeyUnwrapper unwrapper = helper.createAsymmetricUnwrapper(gktParams.getKem(), recipientKey).setMustProduceEncodableUnwrappedKey(unwrappedKeyMustBeEncodable);

            if (!extraMappings.size == 0)
            {
                for (Iterator it = extraMappings.keys.iterator(); it.hasNext(); )
                {
                    ASN1ObjectIdentifier algorithm = (ASN1ObjectIdentifier)it.next();

                    unwrapper.setAlgorithmMapping(algorithm, (String)extraMappings[algorithm]);
                }
            }

            try
            {
                Key key = helper.getJceKey(encryptedKeyAlgorithm, unwrapper.generateUnwrappedKey(encryptedKeyAlgorithm, encryptedEncryptionKey));

                if (validateKeySize)
                {
                    helper.keySizeCheck(encryptedKeyAlgorithm, key);
                }

                return key;
            }
            catch (OperatorException e)
            {
                throw new CMSException("exception unwrapping key: " + e.getMessage(), e);
            }
        }
    else        {
            JceAsymmetricKeyUnwrapper unwrapper = helper.createAsymmetricUnwrapper(keyEncryptionAlgorithm, recipientKey).setMustProduceEncodableUnwrappedKey(unwrappedKeyMustBeEncodable);

            if (!extraMappings.size == 0)
            {
                for (Iterator it = extraMappings.keys.iterator(); it.hasNext(); )
                {
                    ASN1ObjectIdentifier algorithm = (ASN1ObjectIdentifier)it.next();

                    unwrapper.setAlgorithmMapping(algorithm, (String)extraMappings[algorithm]);
                }
            }

            try
            {
                Key key = helper.getJceKey(encryptedKeyAlgorithm, unwrapper.generateUnwrappedKey(encryptedKeyAlgorithm, encryptedEncryptionKey));

                if (validateKeySize)
                {
                    if (encryptedEncryptionKey == CMSObjectIdentifiers.id_alg_cek_hkdf_sha256)
                    {
                        helper.keySizeCheck(
                            AlgorithmIdentifier.getInstance(encryptedKeyAlgorithm.getParameters()), key);
                    }
                    else
                    {
                        helper.keySizeCheck(encryptedKeyAlgorithm, key);
                    }
                }

                return key;
            }
            catch (OperatorException e)
            {
                throw new CMSException("exception unwrapping key: " + e.getMessage(), e);
            }
        }
    }

}