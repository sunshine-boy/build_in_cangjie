// QCStatement.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.qualified.QCStatement
// 模块: bouncycastle::asn1::x509::qualified

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class QCStatement {

    static public func getInstance(obj: Any): QCStatement {
    if (obj instanceof QCStatement)        {
            return (QCStatement) {
        obj
    }
    if (obj != null)        {
            return new QCStatement(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getStatementId(): ASN1ObjectIdentifier {
    return qcStatementId
    }

    public func getStatementInfo(): ASN1Encodable {
    return qcStatementInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: ASN1EncodableVector = ASN1EncodableVector(2)
    seq.append(qcStatementId)
    if (qcStatementInfo != null)        {
            seq.add(qcStatementInfo) {
    }
    return DERSequence(seq)
    }

}