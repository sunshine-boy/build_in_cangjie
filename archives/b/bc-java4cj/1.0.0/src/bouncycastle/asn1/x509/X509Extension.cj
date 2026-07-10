// X509Extension.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509Extension
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use std::io

class X509Extension {

    public func isCritical(): Bool {
    return critical
    }

    public func getValue(): ASN1OctetString {
    return value
    }

    public func getParsedValue(): ASN1Encodable {
    return convertValueToObject(this)
    }

    public func hashCode(): Int64 {
    if (this.isCritical())        {
            return this.getValue().hashCode() {
    }
    return ~this.getValue().hashCode()
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof X509Extension)) {
        return false
    }
    let other: X509Extension = (o as X509Extension)
    return other.getValue().equals(this.getValue())            && (other.isCritical() == this.isCritical())
    }

    static public func convertValueToObject(ext: X509Extension): ASN1Primitive {
    try        {
            return ASN1Primitive.fromByteArray(ext.getValue().getOctets());
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("can't convert extension: " +  e);
        }
    }

}