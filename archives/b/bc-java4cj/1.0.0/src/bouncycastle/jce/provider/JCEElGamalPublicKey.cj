// JCEElGamalPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCEElGamalPublicKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use bouncycastle::internal::asn1::oiw::ElGamalParameter
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jce::interfaces::ElGamalPublicKey
use bouncycastle::jce::spec::ElGamalParameterSpec
use bouncycastle::jce::spec::ElGamalPublicKeySpec
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPublicKeySpec
use std::io
use std::math

interface JCEElGamalPublicKey {

    public func getAlgorithm(): String {
    return "ElGamal"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedSubjectPublicKeyInfo(new AlgorithmIdentifier(OIWObjectIdentifiers.elGamalAlgorithm, new ElGamalParameter(elSpec.getP(), elSpec.getG())), new ASN1Integer(y))
    }

    public func getParameters(): ElGamalParameterSpec {
    return elSpec
    }

    public func getParams(): DHParameterSpec {
    return new DHParameterSpec(elSpec.getP(), elSpec.getG())
    }

    public func getY(): BigInt {
    return y
    }

    public func readObject(in: ObjectInputStream) {
    this.y = (BigInteger)in.readObject()
    this.elSpec = new ElGamalParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject())
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(this.getY())
    out.writeObject(elSpec.getP())
    out.writeObject(elSpec.getG())
    }

}