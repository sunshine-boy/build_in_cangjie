// AlgorithmParametersUtils.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.AlgorithmParametersUtils
// 模块: bouncycastle::jcajce::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Primitive
use std::io
use std::security

class AlgorithmParametersUtils {

    static public func extractParameters(params: AlgorithmParameters): ASN1Encodable {
    // we try ASN.1 explicitly first just in case and then role back to the default.
    default.        ASN1Encodable asn1Params
    try        {
            asn1Params = ASN1Primitive.fromByteArray(params.getEncoded("ASN.1"));
        }
    catch (Exception ex)        {
            asn1Params = ASN1Primitive.fromByteArray(params.getEncoded());
        }
    return asn1Params
    }

    static public func loadParameters(params: AlgorithmParameters, sParams: ASN1Encodable) {
    // we try ASN.1 explicitly first just in case and then role back to the default.
    default.        try        {
            params.init(sParams.toASN1Primitive().getEncoded(), "ASN.1");
        }
    catch (Exception ex)        {
            params.init(sParams.toASN1Primitive().getEncoded());
        }
    }

}