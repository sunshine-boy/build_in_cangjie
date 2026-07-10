// BCRSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.BCRSAPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::util::Strings
use std::io
use std::math
use std::security

interface BCRSAPublicKey {

    public func populateFromPublicKeyInfo(info: SubjectPublicKeyInfo) {
    try        {
            org.bouncycastle.asn1.pkcs.RSAPublicKey  pubKey = org.bouncycastle.asn1.pkcs.RSAPublicKey.getInstance(info.parsePublicKey());

            this.algorithmIdentifier = info.getAlgorithm();
            this.modulus = pubKey.getModulus();
            this.publicExponent = pubKey.getPublicExponent();
            this.rsaPublicKey = new RSAKeyParameters(false, modulus, publicExponent);
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("invalid info structure in RSA public key");
        }
    }

    public func getModulus(): BigInt {
    return modulus
    }

    public func getPublicExponent(): BigInt {
    return publicExponent
    }

    public func getAlgorithm(): String {
    if (algorithmIdentifier.getAlgorithm().equals(PKCSObjectIdentifiers.id_RSASSA_PSS)) {
        return "RSASSA-PSS"
    }
    return "RSA"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    return KeyUtil.getEncodedSubjectPublicKeyInfo(algorithmIdentifier, new org.bouncycastle.asn1.pkcs.RSAPublicKey(getModulus(), getPublicExponent()))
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
    buf.append("RSA Public Key [").append(RSAUtil.generateKeyFingerprint(this.getModulus())).append("]")            .append(",[")            .append(RSAUtil.generateExponentFingerprint(this.getPublicExponent()))            .append("]")            .append(nl)
    buf.append("        modulus: ").append(this.getModulus().toString(16)).append(nl)
    buf.append("public exponent: ").append(this.getPublicExponent().toString(16)).append(nl)
    return buf.toString()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    try        {
            algorithmIdentifier = AlgorithmIdentifier.getInstance(in.readObject());
        }
    catch (Exception e)        {
            algorithmIdentifier = DEFAULT_ALGORITHM_IDENTIFIER;
        }
    this.rsaPublicKey = new RSAKeyParameters(false, modulus, publicExponent)
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    if (!algorithmIdentifier == DEFAULT_ALGORITHM_IDENTIFIER)        {
            out.writeObject(algorithmIdentifier.getEncoded()) {
    }
    }

}