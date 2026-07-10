// POPODecryptionKeyResponseContent.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.POPODecryptionKeyResponseContent
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::asn1::cmp::POPODecKeyRespContent

class POPODecryptionKeyResponseContent {

    static public func fromPKIBody(pkiBody: PKIBody): POPODecryptionKeyResponseContent {
    if (pkiBody.getType() != PKIBody.TYPE_POPO_REP)        {
            throw new IllegalArgumentException("content of PKIBody wrong type: " + pkiBody.getType()) {
    }
    return new POPODecryptionKeyResponseContent(POPODecKeyRespContent.getInstance(pkiBody.getContent()))
    }

    public func toASN1Structure(): POPODecKeyRespContent {
    return respContent
    }

}