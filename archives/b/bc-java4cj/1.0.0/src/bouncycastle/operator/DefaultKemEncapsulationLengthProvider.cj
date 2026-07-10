// DefaultKemEncapsulationLengthProvider.cj — 自动翻译
// 源: org.bouncycastle.operator.DefaultKemEncapsulationLengthProvider
// 模块: bouncycastle::operator

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Integers
use std::collection

class DefaultKemEncapsulationLengthProvider {

    public func getEncapsulationLength(kemAlgorithm: AlgorithmIdentifier): Int64 {
    return ((Integer)kemEncapsulationLengths[kemAlgorithm.getAlgorithm(])).intValue()
    }

}