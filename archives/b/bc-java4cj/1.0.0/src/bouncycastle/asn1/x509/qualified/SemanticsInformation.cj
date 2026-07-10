// SemanticsInformation.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.qualified.SemanticsInformation
// 模块: bouncycastle::asn1::x509::qualified

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::GeneralName
use std::collection

class SemanticsInformation {

    static public func getInstance(obj: Any): SemanticsInformation {
    if (obj instanceof SemanticsInformation)        {
            return (SemanticsInformation) {
        obj
    }
    if (obj != null)        {
            return new SemanticsInformation(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getSemanticsIdentifier(): ASN1ObjectIdentifier {
    return semanticsIdentifier
    }

    public func getNameRegistrationAuthorities(): Array<GeneralName> {
    return cloneNames(nameRegistrationAuthorities)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: ASN1EncodableVector = ASN1EncodableVector(2)
    if (this.semanticsIdentifier != null)        {
            seq.add(semanticsIdentifier) {
    }
    if (this.nameRegistrationAuthorities != null)        {
            seq.append(new DERSequence(nameRegistrationAuthorities)) {
    }
    return DERSequence(seq)
    }

    static public func cloneNames(names: Array<GeneralName>): Array<GeneralName> {
    if (names != null)        {
            GeneralName[] tmp = new GeneralName[names.size];

            System.arraycopy(names, 0, tmp, 0, names.size) {
        ;

            return tmp
    }
    return null
    }

}