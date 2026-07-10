// X509ExtensionsGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509ExtensionsGenerator
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DEROctetString
use std::collection
use std::io

class X509ExtensionsGenerator {

    public func reset() {
    extensions = new Hashtable()
    extOrdering = new Vector()
    }

    public func addExtension(oid: ASN1ObjectIdentifier, critical: Bool, value: ASN1Encodable) {
    try        {
            this.addExtension(oid, critical, value.toASN1Primitive().getEncoded(ASN1Encoding.DER));
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("error encoding value: " + e);
        }
    }

    public func isEmpty(): Bool {
    return extOrdering.size == 0
    }

    public func generate(): X509Extensions {
    return X509Extensions(extOrdering, extensions)
    }

}