// JCERSAPrivateCrtKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCERSAPrivateCrtKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPrivateKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::io
use std::math
use std::security

interface JCERSAPrivateCrtKey {

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedPrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), new RSAPrivateKey(getModulus(), getPublicExponent(), getPrivateExponent(), getPrimeP(), getPrimeQ(), getPrimeExponentP(), getPrimeExponentQ(), getCrtCoefficient()))
    }

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

    public func getPrimeP(): BigInt {
    return primeP
    }

    public func getPrimeQ(): BigInt {
    return primeQ
    }

    public func getPrimeExponentP(): BigInt {
    return primeExponentP
    }

    public func getPrimeExponentQ(): BigInt {
    return primeExponentQ
    }

    public func getCrtCoefficient(): BigInt {
    return crtCoefficient
    }

    public func hashCode(): Int64 {
    return this.getModulus().hashCode()            ^ this.getPublicExponent().hashCode()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof RSAPrivateCrtKey)) {
        return false
    }
    let key: RSAPrivateCrtKey = (o as RSAPrivateCrtKey)
    let modLen: Int64 = max(            (getModulus().bitLength() + 7) / 8,            (key.getModulus().bitLength() + 7) / 8)
    let pLen: Int64 = max(            (getPrimeP().bitLength() + 7) / 8,            (key.getPrimeP().bitLength() + 7) / 8)
    let qLen: Int64 = max(            (getPrimeQ().bitLength() + 7) / 8,            (key.getPrimeQ().bitLength() + 7) / 8)
    return this.getModulus().equals(key.getModulus())            && this.getPublicExponent().equals(key.getPublicExponent())            && (BigIntegers.areSecretValuesEqual(modLen, this.getPrivateExponent(), key.getPrivateExponent())            & BigIntegers.areSecretValuesEqual(pLen, this.getPrimeP(), key.getPrimeP())            & BigIntegers.areSecretValuesEqual(qLen, this.getPrimeQ(), key.getPrimeQ())            & BigIntegers.areSecretValuesEqual(pLen, this.getPrimeExponentP(), key.getPrimeExponentP())            & BigIntegers.areSecretValuesEqual(qLen, this.getPrimeExponentQ(), key.getPrimeExponentQ())            & BigIntegers.areSecretValuesEqual(pLen, this.getCrtCoefficient(), key.getCrtCoefficient()))
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("RSA Private CRT Key").append(nl)
    buf.append("            modulus: ").append(this.getModulus().toString(16)).append(nl)
    buf.append("    public exponent: ").append(this.getPublicExponent().toString(16)).append(nl)
    buf.append("   private exponent: ").append(this.getPrivateExponent().toString(16)).append(nl)
    buf.append("             primeP: ").append(this.getPrimeP().toString(16)).append(nl)
    buf.append("             primeQ: ").append(this.getPrimeQ().toString(16)).append(nl)
    buf.append("     primeExponentP: ").append(this.getPrimeExponentP().toString(16)).append(nl)
    buf.append("     primeExponentQ: ").append(this.getPrimeExponentQ().toString(16)).append(nl)
    buf.append("     crtCoefficient: ").append(this.getCrtCoefficient().toString(16)).append(nl)
    return buf.toString()
    }

}