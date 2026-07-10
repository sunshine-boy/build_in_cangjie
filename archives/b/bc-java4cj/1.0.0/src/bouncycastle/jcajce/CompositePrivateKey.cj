// CompositePrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.CompositePrivateKey
// 模块: bouncycastle::jcajce

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use std::collection
use std::io
use std::security

class CompositePrivateKey {

    public func getPrivateKeys(): PrivateKey {
    return keys
    }

    public func getAlgorithm(): String {
    return "Composite"
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    var i = 0
    while (i != keys.size) {
        v.append(PrivateKeyInfo.getInstance(((PrivateKey)keys[i]).getEncoded()))
        i++
    }
    try        {
            return new PrivateKeyInfo(
                new AlgorithmIdentifier(MiscObjectIdentifiers.id_alg_composite), new DERSequence(v)).getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new IllegalStateException("unable to encode composite key: " + e.getMessage());
        }
    }

    public func hashCode(): Int64 {
    return keys.hash()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof CompositePrivateKey)        {
            return keys == ((CompositePrivateKeyo).keys) {
    }
    return false
    }

}