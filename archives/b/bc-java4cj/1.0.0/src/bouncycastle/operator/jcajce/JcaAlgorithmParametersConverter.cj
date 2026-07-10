// JcaAlgorithmParametersConverter.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JcaAlgorithmParametersConverter
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSAESOAEPparams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use std::io
use std::security

class JcaAlgorithmParametersConverter {

    public func getAlgorithmIdentifier(algId: ASN1ObjectIdentifier, parameters: AlgorithmParameters): AlgorithmIdentifier {
    try        {
            ASN1Encodable params = ASN1Primitive.fromByteArray(parameters.getEncoded());

            return new AlgorithmIdentifier(algId, params);
        }
    catch (IOException e)        {
            throw new InvalidAlgorithmParameterException("unable to encode parameters object: " + e.getMessage());
        }
    }

}