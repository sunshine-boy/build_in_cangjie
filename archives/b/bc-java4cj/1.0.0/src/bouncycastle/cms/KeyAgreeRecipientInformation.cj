// KeyAgreeRecipientInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.KeyAgreeRecipientInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::KeyAgreeRecipientIdentifier
use bouncycastle::asn1::cms::KeyAgreeRecipientInfo
use bouncycastle::asn1::cms::OriginatorIdentifierOrKey
use bouncycastle::asn1::cms::OriginatorPublicKey
use bouncycastle::asn1::cms::RecipientEncryptedKey
use bouncycastle::asn1::cms::RecipientKeyIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectKeyIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::util::Arrays
use std::collection
use std::io

class for {

    public func getOriginator(): OriginatorIdentifierOrKey {
    return this.info.getOriginator()
    }

    public func getUserKeyingMaterial(): Array<Int8> {
    let ukm: ASN1OctetString = this.info.getUserKeyingMaterial()
    if (ukm != null)        {
            return Arrays.clone(ukm.getOctets()) {
    }
    return null
    }

    public func getSenderPublicKeyInfo(recKeyAlgId: AlgorithmIdentifier, originator: OriginatorIdentifierOrKey): SubjectPublicKeyInfo {
    let opk: OriginatorPublicKey = originator.getOriginatorKey()
    if (opk != null)        {
            return getPublicKeyInfoFromOriginatorPublicKey(recKeyAlgId, opk) {
    }
    var origID: OriginatorId
    let iAndSN: IssuerAndSerialNumber = originator.getIssuerAndSerialNumber()
    if (iAndSN != null)        {
            origID = new OriginatorId(iAndSN.name, iAndSN.getSerialNumber().getValue()) {
    }
    else        {
            SubjectKeyIdentifier ski = originator.getSubjectKeyIdentifier();

            origID = new OriginatorId(ski.getKeyIdentifier());
        }
    return getPublicKeyInfoFromOriginatorId(origID)
    }

    public func getPublicKeyInfoFromOriginatorPublicKey(recKeyAlgId: AlgorithmIdentifier, originatorPublicKey: OriginatorPublicKey): SubjectPublicKeyInfo {
    return new SubjectPublicKeyInfo(recKeyAlgId, originatorPublicKey.getPublicKeyData())
    }

    public func getPublicKeyInfoFromOriginatorId(origID: OriginatorId): SubjectPublicKeyInfo {
    // TODO Support all alternatives for OriginatorIdentifierOrKey
    // see RFC 3852 6.2.2
    ierOrKey52 6.2.2        throw new CMSException("No support for 'originator' as IssuerAndSerialNumber or SubjectKeyIdentifier")
    }

    public func getRecipientOperator(recipient: Recipient): RecipientOperator {
    let agreeRecipient: KeyAgreeRecipient = (recipient as KeyAgreeRecipient)
    let recKeyAlgId: AlgorithmIdentifier = agreeRecipient.getPrivateKeyAlgorithmIdentifier()
    return ((KeyAgreeRecipient)recipient).getRecipientOperator(keyEncAlg, messageAlgorithm, getSenderPublicKeyInfo(recKeyAlgId,                        info.getOriginator()), info.getUserKeyingMaterial(), encryptedKey.getOctets())
    }

}