// ExternalPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.ExternalPublicKey
// 模块: bouncycastle::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::bc::ExternalValue
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::util::MessageDigestUtils
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io
use std::security

class which {

    public func getAlgorithm(): String {
    return "ExternalKey"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            return new SubjectPublicKeyInfo(
                new AlgorithmIdentifier(BCObjectIdentifiers.external_value),
                    new ExternalValue(location, digestAlg, digest)).getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("unable to encode composite key", e);
        }
    }

}