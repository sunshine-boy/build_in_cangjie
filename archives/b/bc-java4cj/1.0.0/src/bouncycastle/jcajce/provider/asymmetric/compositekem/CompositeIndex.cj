// CompositeIndex.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositekem.CompositeIndex
// 模块: bouncycastle::jcajce::provider::asymmetric::compositekem

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::security

class CompositeIndex {

    static public func getKeyPairSpecs(algorithm: ASN1ObjectIdentifier): Array<AlgorithmParameterSpec> {
    return kpgInitSpecs[algorithm]
    }

    static public func getSupportedIdentifiers(): HashSet<ASN1ObjectIdentifier> {
    return pairings.keys
    }

    static public func getAlgorithmName(algorithm: ASN1ObjectIdentifier): String {
    return algorithmNames[algorithm]
    }

    static public func getPairing(algorithm: ASN1ObjectIdentifier): Array<String> {
    return pairings[algorithm]
    }

    static public func registerKEMAlgorithm(oid: ASN1ObjectIdentifier, algorithmName: String, label: Array<Int8>, pairing: Array<String>) {
    pairings.put(oid, pairing)
    algorithmNames.put(oid, algorithmName)
    kemLabels.put(oid, label)
    }

    static public func isCompositeKEMOID(oid: ASN1ObjectIdentifier): Bool {
    return pairings.containsKey(oid)
    }

    static public func getKEMLabel(oid: ASN1ObjectIdentifier): Array<Int8> {
    let label: Array<Int8> = kemLabels[oid]
    if (label == null)        {
            throw new IllegalArgumentException("Unknown Composite KEM OID: " + oid) {
    }
    return label.clone()
    // Return copy for safety
    }

    static public func getTraditionalAlgorithmName(oid: ASN1ObjectIdentifier): String {
    let compositeName: String = getAlgorithmName(oid)
    if (compositeName == null) {
        return null
    }
    if (compositeName.contains("RSA")) {
        return "RSA"
    }
    else if (compositeName.contains("ECDH"))        {
            return "ECDH";
        }
    else if (compositeName.contains("X25519"))        {
            return "X25519";
        }
    else if (compositeName.contains("X448"))        {
            return "X448";
        }
    return null
    }

}