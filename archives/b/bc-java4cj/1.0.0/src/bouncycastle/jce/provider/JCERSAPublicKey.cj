// JCERSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCERSAPublicKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::util::Strings
use std::io
use std::math
use std::security

interface JCERSAPublicKey {

    public func getModulus(): BigInt {
    return modulus
    }

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

    public func getAlgorithm(): String {
    return "RSA"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedSubjectPublicKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), new org.bouncycastle.asn1.pkcs.RSAPublicKey(getModulus(), getPublicExponent()))
    }

    public func hashCode(): Int64 {
    return this.getModulus().hashCode() ^ this.getPublicExponent().hashCode()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof RSAPublicKey)) {
        return false
    }
    let key: RSAPublicKey = (o as RSAPublicKey)
    return getModulus().equals(key.getModulus())            && getPublicExponent().equals(key.getPublicExponent())
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("RSA Public Key").append(nl)
    buf.append("            modulus: ").append(this.getModulus().toString(16)).append(nl)
    buf.append("    public exponent: ").append(this.getPublicExponent().toString(16)).append(nl)
    return buf.toString()
    }

}