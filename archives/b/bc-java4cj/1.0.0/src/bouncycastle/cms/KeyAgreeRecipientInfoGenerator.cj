// KeyAgreeRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.KeyAgreeRecipientInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::KeyAgreeRecipientInfo
use bouncycastle::asn1::cms::OriginatorIdentifierOrKey
use bouncycastle::asn1::cms::OriginatorPublicKey
use bouncycastle::asn1::cms::RecipientInfo
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::Gost2814789KeyWrapParameters
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::GenericKey

class KeyAgreeRecipientInfoGenerator {

    public func generate(contentEncryptionKey: GenericKey): RecipientInfo {
    let originatorPublicKey: OriginatorPublicKey = createOriginatorPublicKey(originatorKeyInfo)
    let originator: OriginatorIdentifierOrKey = OriginatorIdentifierOrKey(originatorPublicKey)
    var keyEncAlgParams: ASN1Encodable? = null
    if (CMSUtils.isDES(keyEncryptionOID) || PKCSObjectIdentifiers.id_alg_CMSRC2wrap == keyEncryptionOID) {
        keyEncAlgParams = DERNull.INSTANCE
    }
    else if (CMSUtils.isGOST(keyAgreementOID))        {
            keyEncAlgParams = new Gost2814789KeyWrapParameters(CryptoProObjectIdentifiers.id_Gost28147_89_CryptoPro_A_ParamSet);
        }
    let keyEncAlgorithm: AlgorithmIdentifier = AlgorithmIdentifier(keyEncryptionOID, keyEncAlgParams)
    let keyAgreeAlgorithm: AlgorithmIdentifier = AlgorithmIdentifier(keyAgreementOID, keyEncAlgorithm)
    let recipients: ASN1Sequence = generateRecipientEncryptedKeys(keyAgreeAlgorithm, keyEncAlgorithm, contentEncryptionKey)
    let ukm: ASN1OctetString = DEROctetString.fromContentsOptional(getUserKeyingMaterial(keyAgreeAlgorithm))
    return new RecipientInfo(new KeyAgreeRecipientInfo(originator, ukm, keyAgreeAlgorithm, recipients))
    }

    public func createOriginatorPublicKey(originatorKeyInfo: SubjectPublicKeyInfo): OriginatorPublicKey {
    return new OriginatorPublicKey(originatorKeyInfo.getAlgorithm(), originatorKeyInfo.getPublicKeyData())
    }

    public func isEC(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isEC(algorithmOID)
    }

    public func isMQV(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isMQV(algorithmOID)
    }

    public func isRFC2631(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isRFC2631(algorithmOID)
    }

    public func isGOST(algorithmOID: ASN1ObjectIdentifier): Bool {
    return CMSUtils.isGOST(algorithmOID)
    }

}