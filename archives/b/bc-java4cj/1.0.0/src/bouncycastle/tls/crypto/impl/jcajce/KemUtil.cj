// KemUtil.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.KemUtil
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::interfaces::MLKEMPublicKey
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::jcajce::spec::MLKEMParameterSpec
use bouncycastle::jcajce::spec::MLKEMPublicKeySpec
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use javax::crypto::KeyGenerator
use std::io
use std::security

interface KemUtil {

    static public func createKeyPairGenerator(crypto: JcaTlsCrypto, kemName: String): KeyPairGenerator {
    // TODO How to pass only the SecureRandom to initialize if we use the full name in the getInstance?
    //        KeyPairGenerator keyPairGenerator = KemUtil.getKeyPairGenerator(crypto, kemName);
    //        keyPairGenerator.initialize((AlgorithmParameterSpec)null, crypto.getSecureRandom());
    nstance?        KeyPairGenerator keyPairGenerator = crypto.getHelper().createKeyPairGenerator("ML-KEM")
    keyPairGenerator.initialize(MLKEMParameterSpec.fromName(kemName), crypto.getSecureRandom())
    return keyPairGenerator
    }

    static public func createX509EncodedKeySpec(oid: ASN1ObjectIdentifier, encoding: Array<Int8>): X509EncodedKeySpec {
    let algID: AlgorithmIdentifier = AlgorithmIdentifier(oid)
    let spki: SubjectPublicKeyInfo = SubjectPublicKeyInfo(algID, encoding)
    return new X509EncodedKeySpec(spki.getEncoded(ASN1Encoding.DER))
    }

    static public func getAlgorithmOID(kemName: String): ASN1ObjectIdentifier {
    if ("ML-KEM-512".equalsIgnoreCase(kemName)) {
        return NISTObjectIdentifiers.id_alg_ml_kem_512
    }
    if ("ML-KEM-768".equalsIgnoreCase(kemName)) {
        return NISTObjectIdentifiers.id_alg_ml_kem_768
    }
    if ("ML-KEM-1024".equalsIgnoreCase(kemName)) {
        return NISTObjectIdentifiers.id_alg_ml_kem_1024
    }
    throw Error("unknown kem name " + kemName)
    }

}