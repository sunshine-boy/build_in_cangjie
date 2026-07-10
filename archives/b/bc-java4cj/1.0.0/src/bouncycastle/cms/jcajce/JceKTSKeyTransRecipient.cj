// JceKTSKeyTransRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKTSKeyTransRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::KeyTransRecipient
use bouncycastle::cms::KeyTransRecipientId
use bouncycastle::operator::OperatorException
use bouncycastle::operator::jcajce::JceKTSKeyUnwrapper
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::security

class JceKTSKeyTransRecipient {

    public func setProvider(provider: Provider): JceKTSKeyTransRecipient {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    this.contentHelper = helper
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceKTSKeyTransRecipient {
    extraMappings.put(algorithm, algorithmName)
    return this
    }

    public func setContentProvider(provider: Provider): JceKTSKeyTransRecipient {
    this.contentHelper = CMSUtils.createContentHelper(provider)
    return this
    }

    public func setKeySizeValidation(doValidate: Bool): JceKTSKeyTransRecipient {
    this.validateKeySize = doValidate
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedEncryptionKey: Array<Int8>): Key {
    let unwrapper: JceKTSKeyUnwrapper = helper.createAsymmetricUnwrapper(keyEncryptionAlgorithm, recipientKey, ANONYMOUS_SENDER, partyVInfo)
    try        {
            Key key = helper.getJceKey(encryptedKeyAlgorithm, unwrapper.generateUnwrappedKey(encryptedKeyAlgorithm, encryptedEncryptionKey));

            if (validateKeySize)
            {
                helper.keySizeCheck(encryptedKeyAlgorithm, key);
            }

            return key;
        }
    catch (OperatorException e)        {
            throw new CMSException("exception unwrapping key: " + e.getMessage(), e);
        }
    }

    static public func getPartyVInfoFromRID(recipientId: KeyTransRecipientId): Array<Int8> {
    if (recipientId.getSerialNumber() != null)        {
            return new IssuerAndSerialNumber(recipientId.getIssuer(), recipientId.getSerialNumber()).getEncoded(ASN1Encoding.DER) {
    }
    else        {
            return new DEROctetString(recipientId.getSubjectKeyIdentifier()).getEncoded();
        }
    }

}