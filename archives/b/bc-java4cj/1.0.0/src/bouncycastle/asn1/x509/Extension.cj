// Extension.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Extension
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::io

class Extension {

    static public func create(extnId: ASN1ObjectIdentifier, critical: Bool, value: ASN1Encodable): Extension {
    return new Extension(extnId, critical, new DEROctetString(value.toASN1Primitive().getEncoded()))
    }

    static public func getInstance(obj: Any): Extension {
    if (obj instanceof Extension)        {
            return (Extension) {
        obj
    }
    else if (obj != null)        {
            return new Extension(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getExtnId(): ASN1ObjectIdentifier {
    return extnId
    }

    public func isCritical(): Bool {
    return critical
    }

    public func getExtnValue(): ASN1OctetString {
    return value
    }

    public func getParsedValue(): ASN1Encodable {
    return convertValueToObject(this)
    }

    public func hashCode(): Int64 {
    if (this.isCritical())        {
            return this.getExtnValue().hashCode() ^ this.getExtnId().hashCode() {
    }
    return ~(this.getExtnValue().hashCode() ^ this.getExtnId().hashCode())
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof Extension)) {
        return false
    }
    let other: Extension = (o as Extension)
    return other.getExtnId().equals(this.getExtnId())            && other.getExtnValue().equals(this.getExtnValue())            && (other.isCritical() == this.isCritical())
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(extnId)
    if (critical)        {
            v.append(ASN1Boolean.getInstance(true)) {
    }
    v.append(value)
    return DERSequence(v)
    }

    static public func convertValueToObject(ext: Extension): ASN1Primitive {
    try        {
            return ASN1Primitive.fromByteArray(ext.getExtnValue().getOctets());
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("can't convert extension: " +  e);
        }
    }

}