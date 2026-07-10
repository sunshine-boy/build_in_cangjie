// POPODecryptionKeyResponseContentBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.POPODecryptionKeyResponseContentBuilder
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::POPODecKeyRespContent
use std::math

class POPODecryptionKeyResponseContentBuilder {

    public func addChallengeResponse(response: Array<Int8>): POPODecryptionKeyResponseContentBuilder {
    v.append(new ASN1Integer(BigInt(response)))
    return this
    }

    public func build(): POPODecryptionKeyResponseContent {
    return new POPODecryptionKeyResponseContent(POPODecKeyRespContent.getInstance(new DERSequence(v)))
    }

}