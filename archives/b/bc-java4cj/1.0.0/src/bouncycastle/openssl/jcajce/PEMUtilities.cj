// PEMUtilities.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.PEMUtilities
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::openssl::EncryptionException
use bouncycastle::openssl::PEMException
use bouncycastle::util::Integers
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::RC2ParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class PEMUtilities {

    static public func isPKCS12(algOid: ASN1ObjectIdentifier): Bool {
    return algOid.getId().startsWith(PKCSObjectIdentifiers.pkcs_12PbeIds.getId())
    }

    static public func generateSecretKeyForPKCS5Scheme2(helper: JcaJceHelper, algorithm: String, password: Array<Rune>, salt: Array<Int8>, iterationCount: Int64): SecretKey {
    let keyGen: SecretKeyFactory = helper.createSecretKeyFactory("PBKDF2with8BIT")
    let sKey: SecretKey = keyGen.generateSecret(new PBEKeySpec(password, salt, iterationCount, PEMUtilities.getKeySize(algorithm)))
    return new SecretKeySpec(sKey.getEncoded(), getAlgorithmName(algorithm))
    }

    static public func getKey(helper: JcaJceHelper, password: Array<Rune>, algorithm: String, keyLength: Int64, salt: Array<Int8>): SecretKey {
    return getKey(helper, password, algorithm, keyLength, salt, false)
    }

}