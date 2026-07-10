// JCEDHPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCEDHPublicKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::pkcs::DHParameter
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::DomainParameters
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPublicKeySpec
use std::io
use std::math

interface JCEDHPublicKey {

    public func getAlgorithm(): String {
    return "DH"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    if (info != null)        {
            return KeyUtil.getEncodedSubjectPublicKeyInfo(info) {
    }
    return KeyUtil.getEncodedSubjectPublicKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.dhKeyAgreement, new DHParameter(dhSpec.getP(), dhSpec.getG(), dhSpec.getL())), new ASN1Integer(y))
    }

    public func getParams(): DHParameterSpec {
    return dhSpec
    }

    public func getY(): BigInt {
    return y
    }

    public func isPKCSParam(seq: ASN1Sequence): Bool {
    if (seq.size == 2) {
        return true
    }
    if (seq.size > 3) {
        return false
    }
    let l: ASN1Integer = ASN1Integer.getInstance(seq.getObjectAt(2))
    let p: ASN1Integer = ASN1Integer.getInstance(seq.getObjectAt(0))
    if (l.getValue().compareTo(p.getValue(.bitLength())) > 0) {
        return false
    }
    return true
    }

    public func readObject(in: ObjectInputStream) {
    this.y = (BigInteger)in.readObject()
    this.dhSpec = new DHParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), in.readInt())
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(this.getY())
    out.writeObject(dhSpec.getP())
    out.writeObject(dhSpec.getG())
    out.writeInt(dhSpec.getL())
    }

}