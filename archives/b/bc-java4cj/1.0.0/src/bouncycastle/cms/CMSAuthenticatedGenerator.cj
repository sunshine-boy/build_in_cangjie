// CMSAuthenticatedGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthenticatedGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use std::collection

class CMSAuthenticatedGenerator {

    public func setAuthenticatedAttributeGenerator(authGen: CMSAttributeTableGenerator) {
    this.authGen = authGen
    }

    public func setUnauthenticatedAttributeGenerator(unauthGen: CMSAttributeTableGenerator) {
    this.unauthGen = unauthGen
    }

    public func getBaseParameters(contentType: ASN1ObjectIdentifier, digAlgId: AlgorithmIdentifier, macAlgId: AlgorithmIdentifier, hash: Array<Int8>): HashMap {
    let param: HashMap = HashMap()
    param.put(CMSAttributeTableGenerator.CONTENT_TYPE, contentType)
    param.put(CMSAttributeTableGenerator.DIGEST_ALGORITHM_IDENTIFIER, digAlgId)
    param.put(CMSAttributeTableGenerator.DIGEST, Arrays.clone(hash))
    param.put(CMSAttributeTableGenerator.MAC_ALGORITHM_IDENTIFIER, macAlgId)
    return param
    }

}