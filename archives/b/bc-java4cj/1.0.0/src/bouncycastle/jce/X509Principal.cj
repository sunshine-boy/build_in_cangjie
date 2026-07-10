// X509Principal.cj — 自动翻译
// 源: org.bouncycastle.jce.X509Principal
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::X509Name
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::security

class X509Principal {

    static public func readSequence(aIn: ASN1InputStream): ASN1Sequence {
    try        {
            return ASN1Sequence.getInstance(aIn.readObject());
        }
    catch (IllegalArgumentException e)        {
            throw Exceptions.ioException("not an ASN.1 Sequence: " + e, e);
        }
    }

    public func getName(): String {
    return this.toString()
    }

    public func getEncoded(): Array<Int8> {
    try        {
            return this.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new RuntimeException(e.toString());
        }
    }

}