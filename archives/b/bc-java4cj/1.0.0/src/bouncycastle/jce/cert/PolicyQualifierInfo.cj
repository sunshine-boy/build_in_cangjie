// PolicyQualifierInfo.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.PolicyQualifierInfo
// 模块: bouncycastle::jce::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::util::ASN1Dump
use std::io

class on {

    public func getPolicyQualifierId(): String {
    return id
    }

    public func getEncoded(): Array<Int8> {
    return (encoded.clone() as Array<Int8>)
    }

    public func getPolicyQualifier(): Array<Int8> {
    if (qualifier == null) {
        return null
    }
    return (qualifier.clone() as Array<Int8>)
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("PolicyQualifierInfo: [\n")
    s.append("qualifierID: ").append(id).append('\n')
    try        {
            ByteArrayInputStream inStream = new ByteArrayInputStream(qualifier);
            ASN1InputStream derInStream = new ASN1InputStream(inStream);
            ASN1Object derObject = derInStream.readObject();
            s
                    .append("  qualifier:\n").append(ASN1Dump.dumpAsString(derObject))
                    .append('\n');
        }
    catch (IOException ex)        {
            s.append(ex.getMessage());
        }
    s.append("qualifier: ").append(id).append('\n')
    s.append(']')
    return s.toString()
    }

}