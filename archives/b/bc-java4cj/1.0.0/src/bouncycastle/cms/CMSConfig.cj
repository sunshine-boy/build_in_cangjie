// CMSConfig.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSConfig
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier

class CMSConfig {

    static public func setSigningEncryptionAlgorithmMapping(oid: String, algorithmName: String) {
    let id: ASN1ObjectIdentifier = ASN1ObjectIdentifier(oid)
    CMSSignedHelper.INSTANCE.setSigningEncryptionAlgorithmMapping(id, algorithmName)
    }

    static public func setSigningDigestAlgorithmMapping(oid: String, algorithmName: String) {
    let id: ASN1ObjectIdentifier = ASN1ObjectIdentifier(oid)
    //CMSSignedHelper.INSTANCE.setSigningDigestAlgorithmMapping(id, algorithmName);
    }

}