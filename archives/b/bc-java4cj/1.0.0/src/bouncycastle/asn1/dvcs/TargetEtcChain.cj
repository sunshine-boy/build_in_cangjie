// TargetEtcChain.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.TargetEtcChain
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class TargetEtcChain {

    public func extractPathProcInput(obj: ASN1Encodable) {
    let tagged: ASN1TaggedObject = ASN1TaggedObject.getInstance(obj)
    match (tagged.getTagNo())        {
        case 0:
            this.pathProcInput = PathProcInput.getInstance(tagged, false);
            break;
        default:
            throw new IllegalArgumentException("Unknown tag encountered: " + tagged.getTagNo()) {
    }
    }

    static public func getInstance(obj: Any): TargetEtcChain {
    if (obj instanceof TargetEtcChain)        {
            return (TargetEtcChain) {
        obj
    }
    else if (obj != null)        {
            return new TargetEtcChain(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(target)
    if (chain != null)        {
            v.add(chain) {
    }
    if (pathProcInput != null)        {
            v.append(new DERTaggedObject(false, 0, pathProcInput)) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("TargetEtcChain {\n")
    s.append("target: " + target + "\n")
    if (chain != null)        {
            s.append("chain: " + chain + "\n") {
    }
    if (pathProcInput != null)        {
            s.append("pathProcInput: " + pathProcInput + "\n") {
    }
    s.append("}\n")
    return s.toString()
    }

    public func getTarget(): CertEtcToken {
    return target
    }

    public func getChain(): Array<CertEtcToken> {
    if (chain != null)        {
            return CertEtcToken.arrayFromSequence(chain) {
    }
    return null
    }

    public func getPathProcInput(): PathProcInput {
    return pathProcInput
    }

    static public func arrayFromSequence(seq: ASN1Sequence): Array<TargetEtcChain> {
    let tmp: Array<TargetEtcChain> = Array<TargetEtcChain>(seq.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = TargetEtcChain.getInstance(seq.getObjectAt(i))
        i++
    }
    return tmp
    }

}