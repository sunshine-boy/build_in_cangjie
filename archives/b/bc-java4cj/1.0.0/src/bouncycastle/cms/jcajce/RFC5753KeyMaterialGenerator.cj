// RFC5753KeyMaterialGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.RFC5753KeyMaterialGenerator
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::cms::ecc::ECCCMSSharedInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Exceptions
use bouncycastle::util::Pack
use std::io

class RFC5753KeyMaterialGenerator {

    public func generateKDFMaterial(keyAlgorithm: AlgorithmIdentifier, keySize: Int64, userKeyMaterialParameters: Array<Int8>): Array<Int8> {
    let eccInfo: ECCCMSSharedInfo = new ECCCMSSharedInfo(keyAlgorithm, userKeyMaterialParameters, Pack.intToBigEndian(keySize))
    try        {
            return eccInfo.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException("Unable to create KDF material", e);
        }
    }

}